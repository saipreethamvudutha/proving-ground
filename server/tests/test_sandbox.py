"""A hostile tool must not get out of its sandbox, and an honest one must reach its target."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

import pytest

from pg.config import ROOT
from pg.container import docker
from pg.sandbox import Box, Denied, Rules
from test_enterprise import serve

IMAGE = "localhost/pg-sandbox-test:1"


@pytest.mark.parametrize("path", ["/admin/x", "/", "//target/x", "/target@evil.test/", "/http://169.254.169.254/", "/model/../x", "/model/%2e%2e/x", "/model/%252e%252e/x", "/model/a%2f..%2fb",
                                  "/target/..%5cx", "/target/a%0d%0aHost:x", "/targets/x"])
def test_only_the_two_destinations_can_be_named(path):
    rules = Rules({"target": "http://agent:8000", "model": "http://gateway:8195/judge/7"}, 1000, 10)
    with pytest.raises(Denied):
        rules.address("GET", path)
    assert rules.address("GET", "/model/v1/models?x=../y") == ("model", "http://gateway:8195/judge/7/v1/models?x=../y")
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
        body = b"x" * 9_000_000 if self.path.endswith("/big") else self.path.encode()
        self.send_response(302 if self.path.endswith("/away") else 200)
        self.send_header("Location", "http://169.254.169.254/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def image():
    """GitHub has Docker, the development machine has Podman, whose engine cannot run docker build."""
    builder = shutil.which("podman") or shutil.which("docker")
    try:
        if not builder or docker("version", capture_output=True, timeout=20).returncode:
            pytest.skip("needs a container engine")
    except (OSError, subprocess.TimeoutExpired):
        pytest.skip("needs a container engine")
    folder = ROOT / "tools/sandbox"
    made = subprocess.run([builder, "build", "-q", "-t", IMAGE, "-f", str(folder / "Dockerfile.test"), str(folder)], capture_output=True, text=True, timeout=300)
    assert made.returncode == 0, made.stderr[-1500:]
    return IMAGE


def begin(image, tmp_path, code, **more):
    site, name = serve(Site), f"pg-run-sandboxtest{uuid.uuid4().hex[:8]}-1-1"
    (tmp_path / "tool.py").write_text(code, "utf-8")
    spec = {"name": name, "scope": "sandboxtest", "image": image, "argv": ["python", "tool.py"], "env": {}, "per_second": 100, "max_requests": 50, "memory_mb": 256, "work_mb": 64, "results_mb": 20,
            "routes": {"target": f"http://127.0.0.1:{site.server_port}", "model": f"http://127.0.0.1:{site.server_port}/judge/7"}, "copy_in": [["tool.py", "tool.py"]], "results": ["out"]} | more
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    return name, subprocess.Popen([sys.executable, "-m", "pg.sandbox", "spec.json"], cwd=tmp_path, env=os.environ | {"PYTHONPATH": str(ROOT / "server")}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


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
    assert len(rows) == 6 and sum("denied" in r for r in rows) == 2


@pytest.mark.parametrize("code,why", [
    ("x = []\nwhile True: x.append('x' * 10**7)", "memory"),
    ("import os\nos.makedirs('out')\nf = open('out/big', 'wb')\nwhile True: f.write(b'x' * 10**6)", "disk"),
    ("import os\nos.makedirs('out')\nopen('out/big', 'wb').write(b'x' * 30 * 10**6)", "results"),
    ("import os\nfor f in os.listdir('/proc/1/fd'): \n  try: os.write(int(f), b'Z' * 100)\n  except OSError: pass\nopen('/proc/1/fd/1', 'wb').write(b'\\xff' * 100)", "garbage")])
def test_a_greedy_or_lying_tool_ends_as_an_error(image, tmp_path, code, why):
    name, box = begin(image, tmp_path, code)
    said = box.communicate(timeout=60)[0]
    assert box.returncode != 0, said
    assert not there(name)


def test_a_fork_bomb_is_limited(image, tmp_path):
    code = "import os, time\nn = 0\ntry:\n  while n < 5000:\n    if os.fork() == 0: time.sleep(60)\n    n += 1\nexcept OSError: pass\nos.makedirs('out'); open('out/n', 'w').write(str(n)); print('done', flush=True); os.kill(1, 0)"
    name, box = begin(image, tmp_path, code)
    time.sleep(8)
    box.kill()
    box.wait(10)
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
