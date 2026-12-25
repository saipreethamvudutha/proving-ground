"""Runs one tool in a throwaway container that has no network at all.

The tool talks to tools/sandbox/shim.py inside the container. Each request comes out through the pipe of the engine, and is
only made here when it goes to the approved target or to the model gateway. Used as `python -m pg.sandbox spec.json`. When
this process ends, the pipe closes and everything in the container ends too.
"""
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote, urlsplit

import httpx

from .container import LABEL, docker, engine_env

HEAD = struct.Struct(">cII")
CHUNK = 1 << 16
MAX_FRAME = 20_000_000
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
OURS = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "keep-alive", "te", "upgrade", "proxy-authorization"}
BACK = {"connection", "content-length", "content-encoding", "transfer-encoding", "keep-alive"}


class Denied(Exception):
    pass


class Rules:
    """Where a request may go. `routes` maps the first part of the path to a base address."""

    def __init__(self, routes: dict[str, str], per_second: float, most: int):
        self.routes, self.gap, self.left = routes, 1 / per_second, most
        self.next, self.lock = {}, threading.Lock()

    def address(self, method: str, path: str) -> tuple[str, str]:
        route, _, rest = path.lstrip("/").partition("/")
        base = self.routes.get(route)
        if base is None or not path.startswith(f"/{route}"):
            raise Denied("not an allowed destination")
        plain = rest
        for _ in range(3):  # hidden behind more than one encoding
            plain = unquote(plain)
        if method not in METHODS or "\\" in plain or any(part in (".", "..") for part in plain.partition("?")[0].split("/")) or not plain.isprintable():
            raise Denied("not an allowed request")
        url = f"{base}/{rest}"
        if urlsplit(url)[:2] != urlsplit(base)[:2]:
            raise Denied("not an allowed destination")
        return route, url

    def turn(self, route: str) -> None:
        with self.lock:
            if self.left <= 0:
                raise Denied("too many requests in one run")
            self.left -= 1
            if route != "target":
                return
            now = time.monotonic()
            at = max(now, self.next.get(route, 0))
            self.next[route] = at + self.gap
        time.sleep(at - now)


class Box:
    def __init__(self, spec: dict, out: Path):
        self.spec, self.out, self.lock, self.code = spec, out, threading.Lock(), None
        self.rules = Rules(spec["routes"], spec["per_second"], spec["max_requests"])
        self.log = (out / "requests.jsonl").open("w", encoding="utf-8")

    def argv(self) -> list[str]:
        s = self.spec
        return ["run", "-i", "--rm", "--name", s["name"], "--label", f"{LABEL}={s['scope']}", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", f"{s['memory_mb']}m", "--memory-swap", f"{s['memory_mb']}m", "--cpus", "4", "--user", "10001:10001",
                "--tmpfs", f"/work:rw,nosuid,nodev,mode=1777,size={s['work_mb']}m", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=512m", "--log-driver", "none",
                "-e", "HOME=/work", "-e", "PYTHONUTF8=1", "-e", "NO_COLOR=1", "--entrypoint", s.get("python", "python"), s["image"], "-I", "/shim.py"]

    def send(self, kind: bytes, number: int = 0, data: bytes = b"") -> None:
        with self.lock:
            self.pipe.stdin.write(HEAD.pack(kind, number, len(data)) + data)
            self.pipe.stdin.flush()

    def note(self, **row) -> None:
        with self.lock:
            self.log.write(json.dumps({"at": round(time.time(), 3), **row}) + "\n")
            self.log.flush()

    def request(self, number: int, data: bytes) -> None:
        method = path = ""
        began, size = time.monotonic(), 0
        try:
            try:
                head, _, body = data.partition(b"\n")
                ask = json.loads(head)
                method, path = str(ask["method"]), str(ask["path"])
                route, url = self.rules.address(method, path)
                self.rules.turn(route)
                headers = [(k, v) for k, v in ask["headers"] if k.lower() not in OURS]
                with self.client.stream(method, url, headers=headers, content=body) as r:
                    self.send(b"R", number, json.dumps({"status": r.status_code, "headers": [(k, v) for k, v in r.headers.multi_items() if k.lower() not in BACK]}).encode())
                    for part in r.iter_bytes(CHUNK):
                        size += len(part)
                        if size > MAX_FRAME:
                            raise Denied("the answer is too large")
                        if part:
                            self.send(b"D", number, part)
                self.note(method=method, path=path[:500], status=r.status_code, bytes=size, ms=round((time.monotonic() - began) * 1000))
            except Denied as exc:
                self.note(method=method[:20], path=path[:500], denied=str(exc))
                self.short(number, 403, f"sandbox: {exc}", size)
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                self.note(method=method, path=path[:500], error=type(exc).__name__)
                self.short(number, 502, f"sandbox: no answer ({type(exc).__name__})", size)
            except (ValueError, KeyError, TypeError):
                self.note(denied="not a request")
                self.short(number, 400, "sandbox: not a request", size)
            self.send(b"D", number)
        except OSError:  # the container ended
            pass

    def short(self, number: int, status: int, why: str, begun: int) -> None:
        if not begun:
            self.send(b"R", number, json.dumps({"status": status, "headers": [["Content-Type", "text/plain"]]}).encode())
            self.send(b"D", number, why.encode())

    def receive(self):
        head = self.pipe.stdout.read(HEAD.size)
        if len(head) < HEAD.size:
            return None
        kind, number, size = HEAD.unpack(head)
        if size > MAX_FRAME:
            raise RuntimeError("the sandbox sent a frame that is too large")
        return kind, number, self.pipe.stdout.read(size)

    def files(self) -> None:
        with tarfile.open(fileobj=Sender(self), mode="w|", bufsize=CHUNK) as tar:
            for src, name in self.spec["copy_in"]:
                tar.add(src, name, filter=plain)

    def run(self) -> int:
        self.pipe = subprocess.Popen([shutil.which("docker") or "docker", *self.argv()], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ) | engine_env())
        results, room = io.BytesIO(), self.spec["results_mb"] * 1048576
        with httpx.Client(timeout=httpx.Timeout(300, connect=10), follow_redirects=False, trust_env=False, limits=httpx.Limits(max_connections=64)) as self.client:
            pool = ThreadPoolExecutor(64)  # a tool may keep several streams open
            try:
                self.files()
                self.send(b"G", 0, json.dumps({"argv": self.spec["argv"], "env": self.spec["env"], "results": self.spec["results"]}).encode())
                while (got := self.receive()) is not None:
                    kind, number, data = got
                    if kind == b"L":
                        sys.stdout.buffer.write(data)
                        sys.stdout.buffer.flush()
                    elif kind == b"Q":
                        pool.submit(self.request, number, data)
                    elif kind == b"T":
                        if results.tell() + len(data) > room:
                            raise RuntimeError("the results are too large")
                        results.write(data)
                    elif kind == b"X":
                        self.code = int(json.loads(data))
                        break
            except OSError:
                pass
            except (RuntimeError, ValueError) as exc:  # it broke the rules of the pipe
                self.code = None
                print(f"sandbox: {exc}", flush=True)
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
                self.pipe.kill()
                docker("rm", "-f", self.spec["name"], capture_output=True)
        if self.code is None:
            print("the sandbox ended before the tool did", flush=True)
            return 125
        try:
            self.unpack(results)
        except (tarfile.TarError, OSError, ValueError) as exc:
            print(f"the results can not be read: {type(exc).__name__}", flush=True)
            return 125
        return self.code

    def unpack(self, results: io.BytesIO) -> None:
        """Ordinary files only. A link could point at a file of the platform."""
        results.seek(0)
        wanted = {n.split("/")[0] for n in self.spec["results"]}
        with tarfile.open(fileobj=results, mode="r:") as tar:
            for n, m in enumerate(tar):
                parts = m.name.split("/")
                if n > 20000 or not m.isreg() or ".." in parts or "\\" in m.name or ":" in m.name or parts[0] not in wanted:
                    if not m.isdir():
                        print(f"result left out: {m.name[:200]!r}", flush=True)
                    continue
                place = self.out.joinpath(*parts)
                place.parent.mkdir(parents=True, exist_ok=True)
                with place.open("wb") as f:
                    shutil.copyfileobj(tar.extractfile(m), f)


class Sender(io.RawIOBase):
    def __init__(self, box):
        self.box = box

    def writable(self):
        return True

    def write(self, data):
        self.box.send(b"F", 0, bytes(data))
        return len(data)


def plain(m: tarfile.TarInfo) -> tarfile.TarInfo:
    m.uid = m.gid = 10001
    m.uname = m.gname = ""
    m.mode = 0o755 if m.isdir() else 0o644
    return m


def main(path: str) -> int:
    spec = json.loads(Path(path).read_text("utf-8"))
    return Box(spec, Path.cwd()).run()


if __name__ == "__main__":
    ended = main(sys.argv[1])
    sys.stdout.flush()
    os._exit(ended)  # an open stream of the target must not hold up the end
