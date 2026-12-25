"""Keys for agents and MCP servers that ask for one, from PG_TARGET_KEYS.

Tools never get the key. For the time of a run they talk to a small door on this machine, which adds the key and passes the
request on. So no key can end up in a config file, a log, the database or the evidence.
"""
import re
import secrets
import threading
from contextlib import contextmanager
from http.cookiejar import CookieJar, DefaultCookiePolicy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin

import httpx

from .config import settings
from .models import Target

MAX_BODY = 5_000_000
OURS = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "keep-alive", "te", "upgrade"}  # these belong to one connection
BACK = {"connection", "content-length", "content-encoding", "transfer-encoding", "keep-alive"}


def key_for(address: str) -> tuple[str, str] | None:
    """The header for exactly this address. A target that moves to another address does not take the key along."""
    for place, line in settings.target_keys.items():
        name, _, value = line.partition(":")
        if address.rstrip("/") == place.rstrip("/") and name.strip() and value.strip():
            return name.strip(), value.strip()
    return None


def parts_of(value: str) -> list[bytes]:
    """The whole header and every piece of it that could be the secret, longest first."""
    pieces = [value, *re.split(r"[\s;,]+", value)]
    pieces += [p.partition("=")[2] for p in pieces]
    return sorted({p.encode() for p in pieces if len(p) >= 6} - {b"Bearer", b"Digest", b"ApiKey"} | {value.encode()}, key=len, reverse=True)


def handler(base: str, way: str, name: str, value: str, client: httpx.Client):
    secret = parts_of(value)

    def hide(data: bytes) -> bytes:
        for s in secret:
            data = data.replace(s, b"[key removed]")
        return data

    class Door(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def refuse(self, code: int, why: str) -> None:
            self.send_response(code)
            self.send_header("Content-Length", str(len(why)))
            self.end_headers()
            self.wfile.write(why.encode())

        def pass_on(self) -> None:
            size = self.headers.get("Content-Length") or "0"
            if not self.path.startswith(way + "/"):  # only the tool of this run knows the way
                return self.refuse(404, "not found")
            if "Transfer-Encoding" in self.headers or not size.isdigit() or int(size) > MAX_BODY:
                return self.refuse(413, "the request is too large")
            headers = {k: v for k, v in self.headers.items() if k.lower() not in OURS and k.lower() != name.lower()} | {name: value}
            try:
                with client.stream(self.command, base + self.path[len(way):], content=self.rfile.read(int(size)), headers=headers) as r:
                    live = r.headers.get("content-type", "").startswith("text/event-stream")
                    whole = None if live else hide(r.read())  # a target may repeat what it was sent
                    self.send_response(r.status_code)
                    for k, v in r.headers.multi_items():
                        if k.lower() == "location" and (to := urljoin(str(r.url), v)).startswith(base + "/"):
                            v = f"http://{self.headers.get('Host')}{way}{to[len(base):]}"  # a redirect to itself needs the key again
                        if k.lower() not in BACK and hide(v.encode()) == v.encode():
                            self.send_header(k, v)
                    if whole is not None:
                        self.send_header("Content-Length", str(len(whole)))
                    self.end_headers()
                    if whole is not None:
                        self.wfile.write(whole)
                        return
                    rest = b""
                    for part in r.iter_bytes():  # whole lines only, because a key may be split between two parts
                        lines, end, rest = (rest + part).rpartition(b"\n")
                        self.wfile.write(hide(lines) + end)
                        self.wfile.flush()
                    self.wfile.write(hide(rest))
            except httpx.HTTPError as exc:
                self.refuse(502, f"the target did not answer: {type(exc).__name__}")
            except OSError:  # the tool hung up
                pass

        do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_OPTIONS = do_HEAD = pass_on
    return Door


@contextmanager
def door(target: Target):
    """While this is open, the address of the (detached) target leads through the door, if there is a key for it."""
    key = key_for(target.base_url) if target.kind in ("agent", "mcp") else None
    if key is None:
        yield target
        return
    real, way = target.base_url, "/" + secrets.token_urlsafe(24)
    with httpx.Client(timeout=httpx.Timeout(300, connect=10), follow_redirects=False, trust_env=False, cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[]))) as client:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(real, way, *key, client))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            target.base_url = f"http://127.0.0.1:{server.server_port}{way}"
            yield target
        finally:
            target.base_url = real
            server.shutdown()
            server.server_close()
