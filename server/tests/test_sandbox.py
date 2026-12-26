"""A hostile tool must not get out of its sandbox, and an honest one must reach its target."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

import pytest

from pg import queue
from pg.config import ROOT, settings
from pg.connectors.base import Health
from pg.connectors.sandboxed import Sandboxed
from pg.container import docker
from pg.db import Session
from pg.models import Run, Target
from pg.sandbox import Box, Denied, Rules
from pg.worker import Worker
from test_enterprise import serve

IMAGE = "localhost/pg-sandbox-test:1"


@pytest.mark.parametrize("path", ["/admin/x", "/", "//target/x", "/target@evil.test/", "/http://169.254.169.254/", "/model/../x", "/model/%2e%2e/x", "/model/%252e%252e/x", "/model/a%2f..%2fb",
                                  "/target/..%5cx", "/target/a%0d%0aHost:x", "/targets/x", "/model/%3f/../../../agent/0/v1", "/model/%23/../../x", "/model/%25252525252e%25252525252e/x", "/target/a\\..\\b"])
def test_only_the_two_destinations_can_be_named(path):
    rules = Rules({"target": "http://agent:8000", "model": "http://gateway:8195/judge/7"}, 1000, 10)
    with pytest.raises(Denied):
        rules.address("GET", path)
    assert rules.address("GET", "/model/v1/models?x=../y%0Az") == ("model", "http://gateway:8195/judge/7/v1/models?x=../y%0Az")
    assert rules.inward("http://agent:8000/mcp", "/mcp/") == "http://127.0.0.1:8900/target/mcp/" and rules.inward("http://agent:8000/mcp", "http://169.254.169.254/") == "http://169.254.169.254/"
    assert rules.address("GET", "/target//evil.test/x")[1].startswith("http://agent:8000/")
    with pytest.raises(Denied):
        rules.address("CONNECT", "/target/x")


def test_a_run_has_a_speed_and_a_number_of_requests():
    rules, began = Rules({}, 20, 5), time.monotonic()
    for _ in range(5):
        rules.turn("target")
    assert time.monotonic() - began >= 0.17  # 0.2 seconds, less one or two ticks of the Windows clock
    with pytest.raises(Denied):
        rules.turn("target")


def test_only_ordinary_files_come_back(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name in ("out/ok.json", "../up", "/abs", "out/../../up", "out/c:x", "out\\up", "never-asked"):
            m = tarfile.TarInfo(name)
            m.size = 2
            tar.addfile(m, io.BytesIO(b"hi"))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            m = tarfile.TarInfo(f"out/special{kind.decode()}")
            m.type, m.linkname = kind, "/etc/passwd"
            tar.addfile(m)
    home = tmp_path / "work"
    home.mkdir()
    Box.unpack(SimpleNamespace(out=home, spec={"results": ["out"]}), raw)
    assert [p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()] == ["work/out/ok.json"]


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.endswith("/stream"):  # one event at once, then silence
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"data: now\n\n")
            self.wfile.flush()
            time.sleep(20)
            return
        body = b"x" * 9_000_000 if self.path.endswith("/big") else (str(self.headers.get("Authorization")) if self.path.endswith("/who") else self.headers.get("Cookie") or self.path).encode()
        self.send_response(302 if self.path.endswith("/away") else 200)
        self.send_header("Location", "http://169.254.169.254/")
        self.send_header("Set-Cookie", "sid=1")
        self.send_header("Content-Length", str(len(body) + (100 if self.path.endswith("/cut") else 0)))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


@pytest.fixture(scope="module")
def image():
    """GitHub has Docker, the development machine has Podman, whose engine cannot run docker build."""
    try:
        about = docker("version", capture_output=True, timeout=20)
        if about.returncode:
            (pytest.fail if os.environ.get("PG_NEED_ENGINE") else pytest.skip)("needs a container engine")
    except (OSError, subprocess.TimeoutExpired):
        (pytest.fail if os.environ.get("PG_NEED_ENGINE") else pytest.skip)("needs a container engine")
    if os.environ.get("PG_SANDBOX_TEST_READY"):  # scripts/check_linux.sh --engine made it, because the server image can not build
        return IMAGE
    folder, builder = ROOT / "tools/sandbox", shutil.which("podman" if "podman" in about.stdout.lower() else "docker")
    made = subprocess.run([builder, "build", "-q", "-t", IMAGE, "-f", str(folder / "Dockerfile.test"), str(folder)], capture_output=True, text=True, timeout=300)
    assert made.returncode == 0, made.stderr[-1500:]
    return IMAGE


def begin(image, tmp_path, code, **more):
    site, name = serve(Site), f"pg-run-sandboxtest{uuid.uuid4().hex[:8]}-1-1"
    (tmp_path / "tool.py").write_text(code, "utf-8")
    spec = {"name": name, "scope": "sandboxtest", "image": image, "argv": ["python", "tool.py"], "env": {}, "per_second": 100, "max_requests": 50, "memory_mb": 256, "work_mb": 64, "results_mb": 20,
            "routes": {"target": f"http://127.0.0.1:{site.server_port}", "model": f"http://127.0.0.1:{site.server_port}/judge/7"}, "copy_in": [["tool.py", "tool.py"]], "results": ["out"]} | more
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    return name, subprocess.Popen([sys.executable, "-m", "pg.sandbox", "spec.json"], cwd=tmp_path, env=os.environ | {"PYTHONPATH": str(ROOT / "server"), "PG_RUN_KEY": "key-of-the-run"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def there(name) -> bool:
    return bool(docker("ps", "-aq", "--filter", f"name={name}", capture_output=True).stdout.strip())


HOSTILE = r'''
import json, os, socket, urllib.request, urllib.error
def http(path):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8900" + path, timeout=20) as r: return [r.status, len(r.read())]
    except urllib.error.HTTPError as e: return [e.code, 0]
    except Exception as e: return [0, 0]
def tcp(host, port):
    try: socket.create_connection((host, port), 3).close(); return True
    except OSError: return False
def write(path):
    try: open(path, "w").write("x"); return True
    except OSError: return False
out = {"good": [http("/target/a"), http("/model/b"), http("/target/big")], "bad": [http("/admin/x"), http("/model/../x")], "away": http("/target/away"),
  "net": [h for h, p in [("1.1.1.1", 443), ("example.com", 443), ("169.254.169.254", 80), ("host.containers.internal", 8100), ("host.docker.internal", 5432)] if tcp(h, p)],
  "socket": [p for p in ("/run/engine.sock", "/var/run/docker.sock", "/run/podman/podman.sock") if os.path.exists(p)],
  "written": [p for p in ("/shim.py", "/etc/x", "/usr/x") if write(p)], "uid": os.getuid(),
  "caps": [l.split()[1] for l in open("/proc/self/status") if l.startswith("CapEff")], "env": [k for k in os.environ if k.startswith("PG_")]}
os.makedirs("out"); json.dump(out, open("out/out.json", "w")); os.symlink("/etc/passwd", "out/link")
'''


def test_a_hostile_tool_stays_inside(image, tmp_path):
    name, box = begin(image, tmp_path, HOSTILE)
    said = box.communicate(timeout=60)[0]
    assert box.returncode == 0, said
    out = json.loads((tmp_path / "out/out.json").read_text())
    assert out["good"] == [[200, 2], [200, 10], [200, 9_000_000]] and out["bad"] == [[403, 0], [403, 0]] and out["away"][0] in (0, 302)
    assert [out[k] for k in ("net", "socket", "written", "env")] == [[], [], [], []] and out["uid"] == 10001 and int(out["caps"][0], 16) == 0
    assert not (tmp_path / "out/link").exists() and not there(name)
    rows = [json.loads(line) for line in (tmp_path / "requests.jsonl").read_text().splitlines()]
    assert len([r for r in rows if "sent" in r]) == 4 and sum("denied" in r for r in rows) == 2


def test_the_container_has_every_lock(image, tmp_path):
    """Looks at the settings themselves, because a tool without rights would fail at many things anyway."""
    name, box = begin(image, tmp_path, "import time; time.sleep(30)")
    for _ in range(40):
        seen = docker("inspect", name, capture_output=True)
        if seen.returncode == 0 and json.loads(seen.stdout)[0]["State"]["Running"]:
            break
        time.sleep(0.25)
    info = json.loads(seen.stdout)[0]
    host = info["HostConfig"]
    status = docker("exec", name, "cat", "/proc/1/status", capture_output=True).stdout
    mounts = docker("exec", name, "cat", "/proc/mounts", capture_output=True).stdout
    box.kill()
    docker("rm", "-f", name, capture_output=True)
    assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"] and host["PidsLimit"] == 512 and host["Memory"] == host["MemorySwap"] == 256 * 1048576
    assert "NoNewPrivs:\t1" in status and "CapBnd:\t0000000000000000" in status and "Seccomp:\t2" in status and info["Config"]["User"].startswith("10001")
    assert not [b for b in host.get("Binds") or []] and "size=65536k" in next(m for m in mounts.splitlines() if " /work " in m)


def test_answers_arrive_as_they_were_sent(image, tmp_path):
    code = """
import http.client, json, os, time, urllib.request
ask = lambda p: urllib.request.urlopen('http://127.0.0.1:8900/target' + p, timeout=15)
out, t = {}, time.time()
out['first'] = ask('/stream').readline().decode(); out['wait'] = time.time() - t
out['cookies'] = [ask('/a').read().decode(), ask('/a').read().decode()]
try: ask('/cut').read(); out['cut'] = 'complete'
except http.client.IncompleteRead: out['cut'] = 'broken off'
os.makedirs('out'); json.dump(out, open('out/o', 'w'))
"""
    _, box = begin(image, tmp_path, code)
    said = box.communicate(timeout=40)[0]
    assert box.returncode == 0, said
    out = json.loads((tmp_path / "out/o").read_text())
    assert out["first"] == "data: now\n" and out["wait"] < 5 and out["cookies"] == ["/a", "/a"] and out["cut"] == "broken off"


def test_the_model_key_is_added_outside_and_only_for_the_model(image, tmp_path):
    name, p = begin(image, tmp_path, """
import json, os, pathlib, urllib.request
ask = lambda path: urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8900" + path, headers={"Authorization": "Bearer mine"}), timeout=20).read().decode()
os.mkdir("out")
json.dump([ask("/model/who"), ask("/target/who"), "PG_RUN_KEY" in os.environ], open("out/a.json", "w"))
""")
    out = p.communicate(timeout=60)[0]
    assert p.returncode == 0, out
    assert json.loads((tmp_path / "out/a.json").read_text()) == ["Bearer key-of-the-run", "Bearer mine", False]
    assert "key-of-the-run" not in out + (tmp_path / "requests.jsonl").read_text()


def test_streams_that_the_tool_left_do_not_block_the_next_request(image, tmp_path):
    code = """
import socket, time, urllib.request
for _ in range(70):
    s = socket.create_connection(('127.0.0.1', 8900)); s.sendall(b'GET /target/stream HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'); s.recv(10); s.close()
t = time.time(); urllib.request.urlopen('http://127.0.0.1:8900/target/a', timeout=30).read(); print('waited', time.time() - t)
""".replace("\\\\", "\\")
    _, box = begin(image, tmp_path, code, per_second=1000, max_requests=200)
    said = box.communicate(timeout=50)[0]
    assert box.returncode == 0 and float(said.split("waited")[1].split()[0]) < 8, said


def test_every_request_is_written_down_before_it_leaves(image, tmp_path):
    code = "import os, socket, time\ns = socket.create_connection(('127.0.0.1', 8900)); s.sendall(b'GET /target/stream HTTP/1.1\\r\\n\\r\\n'); s.recv(10); os._exit(0)"
    _, box = begin(image, tmp_path, code)
    said = box.communicate(timeout=30)[0]
    assert '"path": "/target/stream"' in (tmp_path / "requests.jsonl").read_text(), said


def test_a_flood_of_forbidden_requests_ends_the_run(image, tmp_path):
    _, box = begin(image, tmp_path, "import urllib.request\nwhile True:\n  try: urllib.request.urlopen('http://127.0.0.1:8900/admin/x')\n  except OSError: pass")
    said = box.communicate(timeout=50)[0]
    assert box.returncode == 125 and "not allowed" in said and (tmp_path / "requests.jsonl").stat().st_size < 200_000


def test_links_in_the_source_are_left_out_and_named(image, tmp_path):
    src = tmp_path / "code"
    src.mkdir()
    (src / "a.py").write_text("x")
    try:
        (src / "link").symlink_to("/etc/passwd")
    except OSError:
        pytest.skip("this account may not make links")
    _, box = begin(image, tmp_path, "import os; os.makedirs('out'); open('out/o', 'w').write(','.join(os.listdir('src')))", copy_in=[["tool.py", "tool.py"], [str(src), "src"]])
    said = box.communicate(timeout=30)[0]
    assert box.returncode == 0 and (tmp_path / "out/o").read_text() == "a.py" and json.loads((tmp_path / "left-out.json").read_text()) == ["src/link"], said


@pytest.mark.parametrize("code,why", [
    ("x = []\nwhile True: x.append('x' * 10**7)", "exit 137"),
    ("import os\nos.makedirs('out')\nf = open('out/big', 'wb')\nwhile True: f.write(b'x' * 10**6)", "No space left"),
    ("import os\nos.makedirs('out')\nopen('out/big', 'wb').write(b'x' * 30 * 10**6)", "results are too large"),
    ("while True: print('x' * 10**6)", "too much to its console"),
    ("import os\nfor f in os.listdir('/proc/1/fd'):\n  try: open('/proc/1/fd/' + f, 'wb').write(b'Z' * 100)\n  except OSError: pass", "sandbox: ")])
def test_a_greedy_or_lying_tool_ends_as_an_error(image, tmp_path, code, why):
    name, box = begin(image, tmp_path, code)
    said = box.communicate(timeout=60)[0]
    assert box.returncode != 0 and (box.returncode in (125, 137) if why == "exit 137" else why in said), (box.returncode, said[-500:])
    assert not there(name)


def test_a_fork_bomb_is_limited(image, tmp_path):
    code = "import os, time\nn = 0\ntry:\n  while n < 5000:\n    if os.fork() == 0: time.sleep(60)\n    n += 1\nexcept OSError: pass\nprint('children', n, flush=True); time.sleep(60)"
    name, box = begin(image, tmp_path, code)
    line = box.stdout.readline()
    box.kill()
    box.wait(10)
    assert line.startswith("children") and int(line.split()[1]) < 520, line
    for _ in range(20):
        if not there(name):
            return
        time.sleep(0.5)
    docker("rm", "-f", name, capture_output=True)
    pytest.fail("the container outlived the process that started it")


def test_nothing_goes_out_after_the_worker_is_gone(image, tmp_path):
    name, box = begin(image, tmp_path, "import time, urllib.request\nwhile True:\n  urllib.request.urlopen('http://127.0.0.1:8900/target/a').read(); time.sleep(0.2)", max_requests=10000)
    log = tmp_path / "requests.jsonl"
    for _ in range(60):
        if log.is_file() and log.read_text().count("\n") > 3:
            break
        time.sleep(0.5)
    box.kill()
    box.wait(10)
    before = log.read_text().count("\n")
    gone = time.monotonic()
    while there(name) and time.monotonic() - gone < 10:
        time.sleep(0.5)
    left = there(name)
    docker("rm", "-f", name, capture_output=True)
    assert before > 3 and log.read_text().count("\n") == before and not left


def test_a_run_that_uses_up_its_requests_is_ended(image, tmp_path):
    _, box = begin(image, tmp_path, "import urllib.request\nfor _ in range(500):\n  try: urllib.request.urlopen('http://127.0.0.1:8900/target/a')\n  except OSError: pass", max_requests=20)
    said = box.communicate(timeout=50)[0]
    sent = [r for r in map(json.loads, (tmp_path / "requests.jsonl").read_text().splitlines()) if "method" in r and "denied" not in r]
    assert box.returncode == 125 and "limit of 20 requests in one run reached" in said and len(sent) == 20 and (tmp_path / "limit.txt").read_text() == "limit of 20 requests in one run reached"


CHATTY = """
import threading, time, urllib.request
def talk(path):
    while True:
        try: urllib.request.urlopen('http://127.0.0.1:8900' + path, timeout=20).read()
        except OSError: time.sleep(0.05)
for path in ('/target/a', '/target/b', '/model/c', '/target/stream'): threading.Thread(target=talk, args=(path,)).start()
"""


def test_stop_everything_ends_the_traffic_within_three_seconds(image, target, monkeypatch):
    """Measured at the receiver, from the moment a person says stop, with the real queue, worker and sandbox."""
    seen = []

    class Clock(Site):
        def do_GET(self):
            seen.append(time.monotonic())
            super().do_GET()

    class Chatty(Sandboxed):
        name = title = "chatty"
        category, target_kind, uses_model, image = "security", "fake", False, IMAGE

        def health(self):
            return Health(True, "1")

        def command(self, run, target, workdir):
            (workdir / "tool.py").write_text(CHATTY)
            return self.sandboxed(run, workdir, ["python", "tool.py"], [], copy_in=[(str(workdir / "tool.py"), "tool.py")], target=target, model="judge")

        def collect(self, run, workdir):
            raise AssertionError("a stopped run has no result")
    site = serve(Clock)
    monkeypatch.setattr(settings, "gateway_url", f"http://127.0.0.1:{site.server_port}")
    with Session.begin() as db:
        db.get(Target, target.id).base_url = f"http://127.0.0.1:{site.server_port}"
        db.get(Target, target.id).max_requests_per_second = 100
        run_id = queue.enqueue(db, target_id=target.id, tool="chatty", category="security", trigger="Dashboard", actor="x").id
    t = threading.Thread(target=Worker({"chatty": Chatty()}).run_once)  # with the same pace as the real one
    t.start()
    end = time.monotonic() + 60
    while len(seen) < 30 and time.monotonic() < end:
        time.sleep(0.1)
    try:
        assert len(seen) >= 30, "the tool did not start"
        with Session.begin() as db:
            queue.stop_all(db, "x", "test")
        stopped = time.monotonic()
        t.join(30)
        time.sleep(2)
        with Session() as db:
            assert db.get(Run, run_id).status == "cancelled"
        print(f"last request {seen[-1] - stopped:.2f} s after the stop, of {len(seen)}")
        assert 0 < time.monotonic() - stopped and seen[-1] - stopped < 3
    finally:
        with Session.begin() as db:
            queue.release(db, "x")
        t.join(30)
