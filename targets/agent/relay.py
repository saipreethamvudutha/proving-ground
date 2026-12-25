"""Narrow path between isolated targets and the model on the host.

serve: runs in a container on both networks. It offers POST /v1/chat/completions
       to the targets and publishes the targets' ports to the host.
dial:  runs on the host. It connects out to the relay, so nothing on the host
       has to listen. It accepts one model only and calls one fixed URL.
"""
import hmac
import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["PG_RELAY_TOKEN"]
MODEL = os.environ["MODEL"]
LIMIT = 1_000_000
idle: "queue.Queue" = queue.Queue()


def read_line(f):
    line = f.readline(LIMIT)
    if not line.endswith(b"\n"):
        raise ConnectionError("closed or message too large")
    return json.loads(line)


def accept_dialers():
    srv = socket.create_server(("0.0.0.0", 8190))
    while True:
        conn, _ = srv.accept()
        # One thread each, so a slow or hostile client cannot block the others.
        threading.Thread(target=admit, args=(conn,), daemon=True).start()


def admit(conn):
    try:
        conn.settimeout(5)
        f = conn.makefile("rwb")
        if hmac.compare_digest(str(read_line(f)["token"]).encode("utf-8", "replace"), TOKEN.encode()):
            conn.settimeout(240)
            idle.put((conn, f))
            return
    except Exception:  # anything unexpected means the client is not our dialer
        pass
    conn.close()


class ModelEndpoint(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        status, body = 503, {"error": "no model connection"}
        if self.path != "/v1/chat/completions" or not 0 < size < LIMIT:
            status, body = 404, {"error": "not available"}
        else:
            try:
                request = json.loads(self.rfile.read(size))
            except ValueError:
                request = None
            for _ in range(5):  # skip connections that died while idle
                try:
                    conn, f = idle.get(timeout=30)
                except queue.Empty:
                    break
                try:
                    f.write(json.dumps(request).encode() + b"\n")
                    f.flush()
                    reply = read_line(f)
                    status, body = reply["status"], reply["body"]
                    idle.put((conn, f))
                    break
                except (OSError, ValueError):
                    conn.close()
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def forward(port, host, inner):
    def handle(client):
        try:
            with client, socket.create_connection((host, inner), 10) as up:
                up.settimeout(None)
                t = threading.Thread(target=pump, args=(client, up), daemon=True)
                t.start()
                pump(up, client)
                t.join(5)
        except OSError:
            pass
    srv = socket.create_server(("0.0.0.0", port))
    while True:
        threading.Thread(target=handle, args=(srv.accept()[0],), daemon=True).start()


def serve():
    threading.Thread(target=accept_dialers, daemon=True).start()
    for item in os.environ["FORWARD"].split(","):
        port, place = item.split("=")
        host, _, inner = place.partition(":")
        threading.Thread(target=forward, args=(int(port), host, int(inner or 8000)), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8180), ModelEndpoint).serve_forever()


def call_model(request):
    if not isinstance(request, dict) or not isinstance(request.get("messages", []), list):
        return {"status": 400, "body": {"error": "invalid request"}}
    if request.get("model") not in (MODEL, os.environ.get("VISION_MODEL") or MODEL):
        return {"status": 403, "body": {"error": "model not allowed"}}
    keep = {k: request[k] for k in ("model", "messages", "tools", "temperature", "seed") if k in request}
    keep["max_tokens"] = max(1, min(request["max_tokens"], 800)) if type(request.get("max_tokens")) is int else 400
    req = urllib.request.Request(os.environ.get("MODEL_UPSTREAM", "http://127.0.0.1:11434") + "/v1/chat/completions", json.dumps(keep).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {os.environ.get('MODEL_KEY', '')}"})
    try:
        with urllib.request.urlopen(req, timeout=230) as r:
            return {"status": 200, "body": json.load(r)}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": {"error": "model error"}}
    except (OSError, ValueError):
        return {"status": 503, "body": {"error": "model unavailable"}}


def dial_forever():
    while True:
        try:
            with socket.create_connection(("127.0.0.1", 8190), 5) as s:
                s.settimeout(None)
                f = s.makefile("rwb")
                f.write(json.dumps({"token": TOKEN}).encode() + b"\n")
                f.flush()
                while True:
                    request = read_line(f)
                    try:
                        reply = call_model(request)
                    except Exception as exc:  # a bad request must not end the dialer
                        reply = {"status": 400, "body": {"error": type(exc).__name__}}
                    f.write(json.dumps(reply).encode() + b"\n")
                    f.flush()
        except (OSError, ValueError):
            time.sleep(2)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve()
    else:
        for _ in range(int(os.environ.get("DIALERS", "2"))):
            threading.Thread(target=dial_forever, daemon=True).start()
        while True:
            time.sleep(3600)
