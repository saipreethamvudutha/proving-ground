"""The first process inside a sandbox. The container has no network: this passes HTTP requests of the tool out through
standard input and output, where the platform decides about each one. Standard library only.

A frame is one letter, a number, a length and that many bytes.
In:  F files (tar)  G start  R head of an answer  D data of an answer, empty at its end  E the answer broke off
Out: L log  Q request  C the tool hung up  T results (tar)  X exit code
"""
import io
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue

HEAD = struct.Struct(">cII")
WORK, PORT, CHUNK = "/work", 8900, 1 << 16
pipe_in, pipe_out, lock = sys.stdin.buffer, sys.stdout.buffer, threading.Lock()
waiting, numbers = {}, iter(range(1, 1 << 31))


def send(kind: bytes, number: int = 0, data: bytes = b"") -> None:
    with lock:
        pipe_out.write(HEAD.pack(kind, number, len(data)) + data)
        pipe_out.flush()


def receive():
    head = pipe_in.read(HEAD.size)
    if len(head) < HEAD.size:
        return None
    kind, number, size = HEAD.unpack(head)
    return kind, number, pipe_in.read(size)


def listen() -> None:
    while (got := receive()) is not None:
        kind, number, data = got
        if box := waiting.get(number):
            box.put((kind, data))
    os._exit(1)  # the platform is gone. This is the first process, so everything in the container ends with it


class Door(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def pass_on(self) -> None:
        self.close_connection = True
        size = self.headers.get("Content-Length") or "0"
        if "Transfer-Encoding" in self.headers or not size.isdigit():
            return self.send_error(411)
        with lock:
            number = next(numbers)
        box = waiting[number] = Queue()
        try:
            head = {"method": self.command, "path": self.path, "headers": self.headers.items()}
            send(b"Q", number, json.dumps(head).encode() + b"\n" + self.rfile.read(int(size)))
            kind, data = self.wait(box, number)
            answer = json.loads(data)
            self.send_response(answer["status"])
            for k, v in answer["headers"]:
                self.send_header(k, v)
            body = self.command != "HEAD" and answer["status"] not in (204, 304)
            chunked = body and self.request_version == "HTTP/1.1"
            if chunked:  # without a last chunk the tool sees that the answer broke off
                self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                kind, data = self.wait(box, number)
                if kind == b"E":
                    return
                if chunked:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                elif body:
                    self.wfile.write(data)
                self.wfile.flush()
                if not data:
                    return
        except OSError:
            send(b"C", number)
        finally:
            waiting.pop(number, None)

    def wait(self, box, number):
        while True:
            try:
                return box.get(timeout=1)
            except Empty:
                if select.select([self.connection], [], [], 0)[0] and not self.connection.recv(1, socket.MSG_PEEK):
                    raise OSError("the tool hung up") from None

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = pass_on


class Out(io.RawIOBase):
    def writable(self):
        return True

    def write(self, data):
        send(b"T", 0, bytes(data))
        return len(data)


def main() -> None:
    with tarfile.open(fileobj=Files(), mode="r|", bufsize=CHUNK) as files:
        files.extractall(WORK, filter="data")
    while not Files.ended:  # the padding behind the last file
        Files().read(1)
    job = json.loads(Files.job)
    threading.Thread(target=listen, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Door)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        tool = subprocess.Popen(job["argv"], cwd=WORK, env=dict(os.environ) | job["env"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        while part := tool.stdout.read1(CHUNK):
            send(b"L", 0, part)
        code = tool.wait()
    except OSError as exc:
        send(b"L", 0, f"could not start the tool: {exc}\n".encode())
        code = 127
    with io.BufferedWriter(Out(), CHUNK) as raw, tarfile.open(fileobj=raw, mode="w|") as out:
        for name in job["results"]:
            place, name = (os.path.join(WORK, name), name) if isinstance(name, str) else name
            if os.path.lexists(place):
                out.add(place, name)
    send(b"T")
    send(b"X", 0, json.dumps(code if code >= 0 else 128 - code).encode())


class Files(io.RawIOBase):
    """Reads the tar of the F frames. The frame after them is G, the job."""
    job, rest, ended = b"", b"", False

    def readable(self):
        return True

    def read(self, size=-1):
        while not Files.ended and (size < 0 or len(Files.rest) < size):
            kind, _, data = receive() or sys.exit(1)
            if kind == b"G":
                Files.job, Files.ended = data, True
            else:
                Files.rest += data
        size = len(Files.rest) if size < 0 else size
        part, Files.rest = Files.rest[:size], Files.rest[size:]
        return part


if __name__ == "__main__":
    main()
