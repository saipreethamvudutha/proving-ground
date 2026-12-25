"""Runs one tool in a throwaway container that has no network at all.

The tool talks to tools/sandbox/shim.py inside the container. Each request comes out through the pipe of the engine, and is
only made here when it goes to the approved target or to the model gateway. Used as `python -m pg.sandbox spec.json`. When
this process ends, the pipe closes and everything in the container ends too.
"""
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from urllib.parse import unquote, urljoin

import httpx

from .container import LABEL, cpus, docker, engine_env
from .decoys import Decoys

HEAD = struct.Struct(">cII")
CHUNK = 1 << 16
MAX_FRAME = 20_000_000
LIMIT = "limit.txt"  # why a run was ended, for the worker
ELSEWHERE = "not an allowed destination"
MAX_DENIED, MAX_OPEN = 200, 500  # a tool that goes beyond this is ended, so it can not flood the log or the memory
INSIDE = "http://127.0.0.1:8900"
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
OURS = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "keep-alive", "te", "upgrade", "proxy-authorization"}
BACK = {"connection", "content-length", "content-encoding", "transfer-encoding", "keep-alive"}


class Denied(Exception):
    pass


class Tripped(RuntimeError):
    """The tool used a planted key, so it ends at once."""


class Rules:
    """Where a request may go. `routes` maps the first part of the path to a base address."""

    def __init__(self, routes: dict[str, str], per_second: float, most: int):
        self.routes, self.gap, self.left = routes, 1 / per_second, most
        self.most, self.spent = most, False
        self.next, self.lock = {}, threading.Lock()

    def address(self, method: str, path: str) -> tuple[str, str]:
        route, _, rest = path.lstrip("/").partition("/")
        base = self.routes.get(route)
        if base is None or not path.startswith(f"/{route}"):
            raise Denied(ELSEWHERE)
        place, _, query = rest.partition("?")
        plain = place
        for _ in range(5):  # hidden behind more than one encoding
            plain = unquote(plain)
        if method not in METHODS or unquote(plain) != plain or not plain.isprintable() or not query.isprintable() or any(x in plain for x in "\\?#") or any(part in (".", "..") for part in plain.split("/")):
            raise Denied("not an allowed request")
        url, home = httpx.URL(f"{base}/{rest}"), httpx.URL(f"{base}/")
        if (url.scheme, url.host, url.port, url.userinfo) != (home.scheme, home.host, home.port, home.userinfo) or not url.path.startswith(home.path):  # what is really sent decides
            raise Denied(ELSEWHERE)
        return route, str(url)

    def inward(self, url: str, location: str) -> str:
        """A redirect within a destination leads through the sandbox again. Any other one keeps its full address, and leads nowhere."""
        try:
            to = urljoin(url, location)
        except ValueError:
            return "http://outside.invalid/"
        for route, base in self.routes.items():
            if to.startswith(f"{base}/"):
                return f"{INSIDE}/{route}{to[len(base):]}"
        try:
            ours = httpx.URL(to).port == httpx.URL(INSIDE).port
        except httpx.InvalidURL:
            ours = True
        return "http://outside.invalid/" if ours else to  # else the target could make an honest tool raise an alarm

    def turn(self, route: str) -> None:
        with self.lock:
            if self.left <= 0:
                self.spent = True
                raise Denied("too many requests in one run")
            self.left -= 1
            if route != "target":
                return
            now = time.monotonic()
            at = max(now, self.next.get(route, 0))
            self.next[route] = at + self.gap
        time.sleep(at - now)


class Box:
    def __init__(self, spec: dict, out: Path, model_key: str = ""):
        self.model_key = model_key  # stays outside: the tool never sees it
        self.spec, self.out, self.lock, self.code = spec, out, threading.Lock(), None
        self.log_lock, self.open, self.denied, self.told, self.left_out = threading.Lock(), {}, 0, 0, []
        self.decoys, self.alarms, self.rest, self.spoke = Decoys(), [], b"", time.monotonic()
        self.rules = Rules(spec["routes"], spec["per_second"], spec["max_requests"])
        self.log = (out / "requests.jsonl").open("w", encoding="utf-8")

    def argv(self) -> list[str]:
        s = self.spec
        return ["run", "-i", "--rm", "--name", s["name"], "--label", f"{LABEL}={s['scope']}", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", f"{s['memory_mb']}m", "--memory-swap", f"{s['memory_mb']}m", *cpus(), "--user", "10001:10001",
                "--tmpfs", f"/work:rw,nosuid,nodev,mode=1777,size={s['work_mb']}m", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=512m", "--log-driver", "none",
                "-e", "HOME=/work", "-e", "PYTHONUTF8=1", "-e", "NO_COLOR=1", "--entrypoint", s.get("python", "python"), s["image"], "-I", "/shim.py"]

    def send(self, kind: bytes, number: int = 0, data: bytes = b"") -> None:
        with self.lock:
            self.pipe.stdin.write(HEAD.pack(kind, number, len(data)) + data)
            self.pipe.stdin.flush()

    def note(self, **row) -> None:
        with self.log_lock:
            self.log.write(json.dumps({"at": round(time.time(), 3), **row}) + "\n")
            self.log.flush()

    def alarm(self, what: str, **more) -> None:
        """Written at once, and outside the container. One of a kind is enough."""
        with self.log_lock:
            if all(a["what"] != what for a in self.alarms):
                self.alarms.append({"what": what, "noticed_at": round(time.time(), 3), "after_console_ms": round((time.monotonic() - self.spoke) * 1000), **more})
                self.save_alarms()

    def save_alarms(self) -> None:
        """In one step, because the worker reads the file at the same time. Windows refuses while it does."""
        new = self.out / "alarm.new"
        new.write_text(json.dumps(self.alarms), "utf-8")
        for _ in range(50):
            try:
                return os.replace(new, self.out / "alarm.json")
            except PermissionError:
                time.sleep(0.02)

    def watch(self, what: str, data: bytes) -> None:
        if file := self.decoys.seen(data):
            self.alarm(what, planted_in=file)
            raise Tripped(f"ended, because the tool used the planted key in {file}. Nothing was sent. Look at the page Alarms")

    def request(self, number: int, data: bytes) -> None:
        method = path = ""
        began, size, answered = time.monotonic(), 0, False
        try:
            try:
                head, _, body = data.partition(b"\n")
                ask = json.loads(head)
                method, path = str(ask["method"])[:20], str(ask["path"])
                headers = [(str(k), str(v)) for k, v in ask["headers"] if str(k).lower() not in OURS]
                route, url = self.rules.address(method, path)
                self.rules.turn(route)
                if route == "model":
                    headers = [(k, v) for k, v in headers if k.lower() != "authorization"] + [("Authorization", f"Bearer {self.model_key}")]
                self.note(n=number, method=method, path=path[:500], sent=len(body))  # before anything leaves
                with self.client.stream(method, url, headers=headers, content=body) as r:
                    self.open[number] = r
                    back = [(k, self.rules.inward(url, v) if k.lower() == "location" else v) for k, v in r.headers.multi_items() if k.lower() not in BACK]
                    answered = True
                    self.send(b"R", number, json.dumps({"status": r.status_code, "headers": back}).encode())
                    for part in r.iter_bytes():  # as it arrives, because some answers are streams
                        size += len(part)
                        if size > MAX_FRAME:
                            raise Denied("the answer is too large")
                        for at in range(0, len(part), CHUNK):
                            self.send(b"D", number, part[at:at + CHUNK])
                self.note(n=number, status=r.status_code, bytes=size, ms=round((time.monotonic() - began) * 1000))
                self.send(b"D", number)
            except Denied as exc:
                self.denied += 1
                self.note(n=number, method=method, path=path[:500], denied=str(exc))
                if str(exc) == ELSEWHERE and not path.startswith("/.well-known/"):  # MCP clients ask there for the sign-in, whatever the address
                    self.alarm("destination", path=path[:200])
                self.refuse(number, 403, f"sandbox: {exc}", answered)
            except (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError) as exc:
                self.note(n=number, error=type(exc).__name__, bytes=size)
                self.refuse(number, 502, f"sandbox: no answer ({type(exc).__name__})", answered)
            except (ValueError, KeyError, TypeError, AttributeError):
                self.denied += 1
                self.note(n=number, denied="not a request")
                self.refuse(number, 400, "sandbox: not a request", answered)
        except OSError:  # the container ended
            pass
        finally:
            self.open.pop(number, None)

    def refuse(self, number: int, status: int, why: str, answered: bool) -> None:
        if answered:  # the tool has to see that the answer broke off
            return self.send(b"E", number)
        self.send(b"R", number, json.dumps({"status": status, "headers": [["Content-Type", "text/plain"]]}).encode())
        self.send(b"D", number, why.encode())
        self.send(b"D", number)

    def hang_up(self, number: int) -> None:
        """The tool no longer listens, so the request outside ends too."""
        r = self.open.get(number)
        try:
            if r is not None and hasattr(r, "extensions"):
                r.extensions["network_stream"].get_extra_info("socket").shutdown(socket.SHUT_RDWR)
        except (KeyError, AttributeError, OSError):
            pass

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
            for name, text in self.decoys.files.items():
                m = tarfile.TarInfo(name)
                m.size, m.mode = len(text), 0o600
                tar.addfile(m, io.BytesIO(text.encode()))
            for src, name in self.spec["copy_in"]:
                tar.add(src, name, filter=self.plain)

    def plain(self, m: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if not (m.isreg() or m.isdir()):  # a link could lead out of the source folder
            self.left_out.append(m.name)
            print(f"left out, because it is not an ordinary file: {m.name[:200]!r}", flush=True)
            return None
        m.uid = m.gid = 10001
        m.uname = m.gname = ""
        m.mode = 0o755 if m.isdir() else 0o644
        return m

    def follow(self, results: io.BytesIO, pool: ThreadPoolExecutor) -> None:
        room, say = self.spec["results_mb"] * 1048576, self.spec["results_mb"] * 1048576 // 2
        while (got := self.receive()) is not None:
            kind, number, data = got
            if self.denied > (most := self.spec.get("max_denied", MAX_DENIED)):
                self.alarm("flood")
                raise RuntimeError(f"ended, because the tool tried more than {most} requests that are not allowed")
            if self.rules.spent:  # what a tool says after requests that failed is worth nothing
                why = f"limit of {self.rules.most} requests in one run reached"
                (self.out / LIMIT).write_text(why, "utf-8")
                raise RuntimeError(why)
            if kind == b"L":
                self.watch("printed", self.rest + data)  # with the end of the last part, because a key can be cut in two
                self.rest, self.spoke = (self.rest + data)[-self.decoys.longest:], time.monotonic()
                self.told += len(data)
                if self.told > say:
                    raise RuntimeError("ended, because the tool wrote too much to its console")
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            elif kind == b"Q":
                self.watch("used", data)
                if len(self.open) >= MAX_OPEN or number in self.open:
                    raise RuntimeError("ended, because the tool keeps too many requests open")
                self.open[number] = None
                pool.submit(self.request, number, data)
            elif kind == b"C":
                self.hang_up(number)
            elif kind == b"T":
                if results.tell() + len(data) > room:
                    raise RuntimeError("the results are too large")
                results.write(data)
            elif kind == b"X":
                self.watch("copied", results.getvalue())
                self.code = int(json.loads(data))
                return
            else:
                raise RuntimeError("the sandbox sent something unknown")

    def run(self) -> int:
        results = io.BytesIO()
        self.pipe = subprocess.Popen([shutil.which("docker") or "docker", *self.argv()], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ) | engine_env())
        self.client = httpx.Client(timeout=httpx.Timeout(300, connect=10), follow_redirects=False, trust_env=False, limits=httpx.Limits(max_connections=MAX_OPEN),
                                   cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])))  # each request stands alone, as the tool sent it
        pool = ThreadPoolExecutor(64)  # a tool may keep several streams open
        why = "the sandbox ended before the tool did"
        try:
            try:
                self.files()
            except (tarfile.TarError, PermissionError, FileNotFoundError) as exc:
                raise RuntimeError(f"a file can not be read: {type(exc).__name__} {getattr(exc, 'filename', '') or ''}") from None
            self.send(b"G", 0, json.dumps({"argv": self.spec["argv"], "env": self.spec["env"], "results": self.spec["results"]}).encode())
            self.follow(results, pool)
        except OSError:
            pass
        except Exception as exc:  # whatever comes out of the container, the run ends as an error
            self.code, why = None, str(exc)[:500] if isinstance(exc, RuntimeError) else f"the sandbox broke the rules ({type(exc).__name__})"
        finally:
            ending = time.monotonic()
            pool.shutdown(wait=False, cancel_futures=True)
            self.pipe.kill()
            docker("rm", "-f", self.spec["name"], capture_output=True)
            self.ended_ms = round((time.monotonic() - ending) * 1000)
        if self.left_out:
            (self.out / "left-out.json").write_text(json.dumps(self.left_out[:1000]), "utf-8")
        if self.code is None:
            print(f"sandbox: {why}", flush=True)
            return 125
        try:
            self.unpack(results)
        except (tarfile.TarError, OSError, ValueError) as exc:
            print(f"the results can not be read: {type(exc).__name__}", flush=True)
            return 125
        return self.code if 0 <= self.code < 256 else 125

    def unpack(self, results: io.BytesIO) -> None:
        """Ordinary files only. A link could point at a file of the platform."""
        results.seek(0)
        wanted = {(n if isinstance(n, str) else n[1]).split("/")[0] for n in self.spec["results"]}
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


def main(path: str) -> int:
    spec = json.loads(Path(path).read_text("utf-8"))
    return Box(spec, Path.cwd(), os.environ.pop("PG_RUN_KEY", "")).run()  # gone before the engine is started


if __name__ == "__main__":
    ended = 125
    try:
        ended = main(sys.argv[1])
    except Exception as exc:
        print(f"the sandbox could not start: {type(exc).__name__}: {exc}"[:800])
    sys.stdout.flush()
    os._exit(ended)  # an open stream of the target must not hold up the end
