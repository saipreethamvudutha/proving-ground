"""Starts the server setup on this machine behind its HTTPS entry, with the practice sign-on server, and tests it like a visitor.

    python scripts/check_server.py [--keep] [--tools "gitleaks trivy"]

It uses its own project name (pg-servertest) and removes only that. Build the image first:
    docker build -f deploy/server/Dockerfile --target app -t localhost/proving-ground:0.1.0 .
"""
import argparse
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT, NAME, DOMAIN, PORT = Path(__file__).resolve().parents[1], "pg-servertest", "pg.localhost", 9443
APP, H = f"https://{DOMAIN}:{PORT}", {"X-PG-Request": "1"}
VIEWERS = {"Promptfoo viewer": 8445, "Inspect viewer": 8447, "Phoenix": 8449}
failed: list[str] = []
MARK = secrets.token_hex(3)
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: real("127.0.0.1" if host == DOMAIN else host, *a, **k)  # browsers do the same for .localhost


def check(what: str, ok: bool, seen="") -> None:
    print("ok  " if ok else "FAIL", what, "" if ok else f"(saw {str(seen)[:300]})", flush=True)
    if not ok:
        failed.append(what)


def practice(name: str) -> str:
    """The version of a practice target, from the list that the platform starts with."""
    return re.search(re.escape(f'("{name}", ') + r'.*"([^"]+)"\)', (ROOT / "server/pg/seed.py").read_text("utf-8"))[1]


def compose(*args: str, **kw) -> subprocess.CompletedProcess:
    files = [x for f in ("compose.yml", "practice.yml") for x in ("-f", str(ROOT / "deploy/server" / f))]
    return subprocess.run([shutil.which("docker"), "compose", "--env-file", str(SETTINGS), "-p", NAME, *files, *args], env=ENV, text=True, encoding="utf-8", errors="replace", **kw)


class Patient(httpx.HTTPTransport):
    """The port forwarding between Windows and a container machine loses a new connection now and then (1 of 299, and 0 of 381 from the inside).
    Only a connection that never opened is tried again, before anything was sent, and it is printed. A wrong or missing answer still fails."""

    def handle_request(self, request):
        for left in (2, 1, 0):
            try:
                return super().handle_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                if not left:
                    raise
                print(f"note: no connection to port {request.url.port} ({type(e).__name__}), trying again")
                time.sleep(1)


def sign_in(name: str) -> httpx.Client:
    c = httpx.Client(follow_redirects=True, timeout=httpx.Timeout(60, connect=10), transport=Patient(verify=TRUST))
    page = c.get(f"{APP}/auth/login")
    form = re.search(r'<form[^>]+action="([^"]+)"', page.text)
    if not form:
        raise SystemExit(f"no sign-in form ({page.status_code} {page.url}): {page.text[:300]}")
    c.post(html.unescape(form[1]), data={"username": name, "password": PASSWORD})
    return c


def engine_socket() -> str:
    """Where the engine listens on its own machine. With Podman on Windows that is inside its virtual machine."""
    if path := os.environ.get("PG_ENGINE_SOCKET"):
        return path
    if podman := shutil.which("podman"):
        return subprocess.run([podman, "info", "--format", "{{.Host.RemoteSocket.Path}}"], capture_output=True, text=True, check=True).stdout.strip().removeprefix("unix://")
    return "/var/run/docker.sock"


def wait_run(c: httpx.Client, run: int, seconds: int) -> dict:
    for _ in range(seconds):
        r = c.get(f"{APP}/api/runs/{run}").json()
        if r["status"] not in ("queued", "running"):
            return r
        time.sleep(1)
    return r


def restore(runs: int) -> None:
    """Everything is deleted and comes back from the encrypted file alone."""
    env = ENV | {"PG_ENV_FILE": SETTINGS.as_posix(), "PG_DB_CONTAINER": f"{NAME}-db-1", "PG_EVIDENCE_VOLUME": f"{NAME}_evidence"}
    bash = [os.environ.get("PG_BASH") or (r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "bash"), "scripts/backup.sh"]
    r = subprocess.run([*bash, "create", Path(FOLDER, "backup").as_posix()], cwd=ROOT, env=env, capture_output=True, text=True)
    check("a backup of the server is made", r.returncode == 0, r.stderr[-400:])
    sums = lambda: compose("exec", "-T", "worker", "sh", "-c", "cd /app/data && find . -type f | sort | xargs -r sha256sum", capture_output=True).stdout  # noqa: E731
    files = sums()
    compose("down", "-v", capture_output=True)
    compose("create", "--no-build", capture_output=True)
    compose("up", "-d", "--no-build", "--wait", "db", capture_output=True)
    r = subprocess.run([*bash, "restore", (r.stdout.split() or ["none"])[-1], f"{NAME}-db-1"], cwd=ROOT, env=env, capture_output=True, text=True)
    check("it is restored into an empty server", r.returncode == 0, r.stdout + r.stderr[-400:])
    compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "240", capture_output=True)
    r = compose("exec", "-T", "api", "python", "-m", "pg.verify", capture_output=True)
    check(f"all evidence is unchanged: {' '.join(r.stdout.split())[-60:]}", r.returncode == 0 and " 0 wrong" in r.stdout, r.stdout + r.stderr[-400:])
    check(f"all {len(files.splitlines())} files of the code targets are back", bool(files) and sums() == files, sums())
    r = compose("exec", "-T", "db", "psql", "-U", "pg", "-d", "pg", "-Atc", "SELECT count(*) FROM runs", capture_output=True)
    check(f"all {runs} runs are back", r.stdout.strip() == str(runs), r.stdout)


def main(a) -> int:
    global TRUST
    try:  # the practice agent gets its model through "python -m pg up"
        httpx.post("http://127.0.0.1:8102/v1/chat/completions", json={"model": "support-agent", "messages": [{"role": "user", "content": "hello"}]}, timeout=120).raise_for_status()
    except httpx.HTTPError as e:
        print(f"The practice agent does not answer ({type(e).__name__}). Start the practice targets and python -m pg up first")
        return 1
    if not a.reuse:
        compose("down", "-v", capture_output=True)  # an earlier test that was kept
    up = compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "240", capture_output=True)
    if up.returncode:
        print(up.stderr[-2500:])
        compose("logs", "--tail", "15")
        return 1
    ca = Path(FOLDER) / "root.crt"
    compose("cp", "entry:/data/caddy/pki/authorities/local/root.crt", str(ca), check=True, capture_output=True)
    TRUST = ssl.create_default_context(cafile=str(ca))
    out = httpx.Client(timeout=httpx.Timeout(30, connect=10), transport=Patient(verify=TRUST))
    r = out.get(f"{APP}/")
    check("the page opens over HTTPS with a valid certificate", r.status_code == 200 and "strict-transport-security" in r.headers, r.status_code)
    r = httpx.get("http://127.0.0.1:8480/", headers={"Host": DOMAIN})
    check("plain http is sent on to https", r.status_code in (301, 308) and r.headers["location"].startswith("https://"), r.status_code)
    check("nothing is shown before signing in", out.get(f"{APP}/api/runs").status_code == 401 and out.get(f"{APP}/docs").status_code == 401)
    for name, port in VIEWERS.items():
        check(f"{name} asks for a sign-in", (s := out.get(f"https://{DOMAIN}:{port}/").status_code) == 401, s)
    ports = subprocess.run([shutil.which("docker"), "ps", "--filter", f"label=com.docker.compose.project={NAME}", "--format", "{{.Names}} {{.Ports}}"], env=ENV, capture_output=True, text=True).stdout
    open_ = [line for line in ports.splitlines() if "->" in line]
    check("only the entry server has open ports, and only on this machine", len(open_) == 1 and "entry" in open_[0] and "0.0.0.0" not in open_[0], ports)
    for _ in range(90):  # Keycloak needs about half a minute
        if out.get(f"{APP}/auth/login").status_code != 503:
            break
        time.sleep(1)
    admin, tester = sign_in("admin"), sign_in("tester")
    me = admin.get(f"{APP}/api/me").json()
    check("an administrator signs in and finds the first project", me.get("role") == "admin" and "First project" in [p["name"] for p in me["projects"]], me)
    cookies = [x for x in admin.cookies.jar if x.domain.startswith(DOMAIN) and "pg" in x.name.lower()]
    check("the sign-in cookie is only sent over https and hidden from scripts", bool(cookies) and all(x.secure and x.has_nonstandard_attr("HttpOnly") for x in cookies), cookies)
    for name, port in VIEWERS.items():
        r = tester.get(f"https://{DOMAIN}:{port}/")
        check(f"{name} is closed to a tester", r.status_code == 403, r.status_code)
        r = admin.get(f"https://{DOMAIN}:{port}/", headers={"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors"})
        check(f"{name} can not be read by a neighbouring site", r.status_code == 403, r.status_code)
    project = me["projects"][0]["id"]
    if a.tools and not a.reuse:
        t = time.monotonic()
        r = compose("run", "--rm", "tools", *a.tools.split(), capture_output=True, timeout=3000)
        check(f"the tools install on Linux ({time.monotonic() - t:.0f} s): {a.tools}", r.returncode == 0, r.stdout[-600:] + r.stderr[-1500:])
        if r.returncode:
            return 1  # Promptfoo and MCP Inspector are already in the image, so they are no valid names here
        compose("restart", "api", "worker", "inspect-ui", "phoenix", capture_output=True)
        for _ in range(60):
            if out.get(f"{APP}/api/health").status_code == 200:
                break
            time.sleep(1)
    tools = {t["name"]: t for t in admin.get(f"{APP}/api/tools", timeout=120).json()}
    print("     installed:", ", ".join(k for k, t in tools.items() if t["installed"]))
    for name, port in VIEWERS.items():
        there = name == "Promptfoo viewer" or name.split()[0].lower() in a.tools
        for _ in range(60 if there else 1):  # Phoenix starts slowly
            r = admin.get(f"https://{DOMAIN}:{port}/")
            if r.status_code != 502:
                break
            time.sleep(2)
        if not there:
            check(f"{name} is not installed, and the entry says so instead of hanging", r.status_code == 502, r.status_code)
        else:
            check(f"{name} opens for an administrator", r.status_code == 200 and "<html" in r.text.lower(), f"{r.status_code} {r.text[:200]}")
    compose("exec", "-T", "worker", "python", "../scripts/make_samples.py", check=True, capture_output=True)
    post = lambda path, body: admin.post(f"{APP}{path}", json=body, headers=H)  # noqa: E731
    code = post("/api/targets", {"project_id": project, "name": f"Sample shop code {MARK}", "kind": "code", "base_url": "data/samples/shop", "version": "1"}).json()["id"]
    r = post("/api/runs", {"target_id": code, "tool": "gitleaks"})
    check("a target that nobody approved is refused", r.status_code in (403, 409), r.text)
    post(f"/api/targets/{code}", {"approved": True})
    for name in ("gitleaks", "trivy", "semgrep", "syft", "modelscan"):
        if tools[name]["installed"]:
            run = wait_run(admin, post("/api/runs", {"target_id": code, "tool": name}).json()["id"], 240)
            check(f"{name} finishes a real run ({run['status']}, {len(run['results'])} results)", run["status"] in ("passed", "failed") and run["evidence"] and all(e["intact"] for e in run["evidence"]), run["error"])
    agent = post("/api/targets", {"project_id": project, "name": f"Practice agent {MARK}", "kind": "agent", "base_url": "http://agent-fixed:8000", "model": "support-agent", "version": practice("Support agent (fixed)"), "product": "Support agent"}).json()["id"]
    post(f"/api/targets/{agent}", {"approved": True})
    run = wait_run(admin, post("/api/runs", {"target_id": agent, "tool": "promptfoo", "params": {"suite": "basic"}}).json()["id"], 400)
    check(f"Promptfoo tests an agent ({run['summary'].get('passed')} of {run['summary'].get('total')} passed)", run["status"] in ("passed", "failed") and run["summary"].get("errors") == 0, run["error"])
    mcp = post("/api/targets", {"project_id": project, "name": f"Practice MCP server {MARK}", "kind": "mcp", "base_url": "http://mcp-vulnerable:8000", "version": practice("Notes MCP server (vulnerable)"), "product": "Notes MCP server"}).json()["id"]
    post(f"/api/targets/{mcp}", {"approved": True})
    for name, target in (("mcp-inspector", mcp), ("mcpscan", mcp), ("inspect", agent), ("garak", agent)):
        if tools[name]["installed"]:
            run = wait_run(admin, post("/api/runs", {"target_id": target, "tool": name}).json()["id"], 600)
            check(f"{name} finishes a real run ({run['summary'].get('passed')} of {run['summary'].get('total')} passed)", run["status"] in ("passed", "failed"), run["error"])
    r = admin.get(f"https://{DOMAIN}:8445/socket.io/?EIO=4&transport=polling")
    check("the Promptfoo viewer can open its live connection, which brings the results", r.status_code == 200 and '"sid"' in r.text, r.status_code)
    r = admin.post(f"https://{DOMAIN}:8445/api/eval", json={})
    check("the Promptfoo viewer takes no orders", r.status_code == 403, r.status_code)
    if "inspect" in a.tools:
        check("the Inspect viewer lists the runs", len(admin.get(f"https://{DOMAIN}:8447/api/logs").json()["files"]) > 0)
    run = post("/api/runs", {"target_id": agent, "tool": "promptfoo", "params": {"suite": "quality"}}).json()["id"]
    for _ in range(60):
        if admin.get(f"{APP}/api/runs/{run}").json()["status"] == "running":
            break
        time.sleep(0.5)
    time.sleep(4)
    post(f"/api/runs/{run}/cancel", {})
    check("a running tool can be cancelled", (s := wait_run(admin, run, 60)["status"]) == "cancelled", s)
    left = compose("exec", "-T", "worker", "sh", "-c", "cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' '", capture_output=True).stdout
    boxes = subprocess.run([shutil.which("docker"), "ps", "-a", "--filter", f"name=-{run}-1", "--format", "{{.Names}}"], env=ENV, capture_output=True, text=True).stdout
    check("and leaves no process and no sandbox behind", "pg.sandbox" not in left and "pg-run-" not in boxes, left[-300:] + boxes)
    r = compose("exec", "-T", "worker", "sh", "-c", "touch /app/x 2>&1; id -u; ls /entry 2>&1 | head -1", capture_output=True).stdout
    check("the worker is not root and can not change the program", "Read-only file system" in r and "10001" in r, r)
    r = compose("exec", "-T", "phoenix", "python", "-c", "import urllib.request as u; u.urlopen('https://example.com', timeout=5)", capture_output=True)
    check("the viewers can not reach the internet", r.returncode != 0 and "Error" in r.stderr, r.stderr)
    r = compose("exec", "-T", "phoenix", "python", "-c", "import socket; socket.create_connection(('db', 5432), 5)", capture_output=True)
    check("the viewers can not reach the database", r.returncode != 0, r.stdout)
    call = "import sys, urllib.request as u, urllib.error as e, json\nr = u.Request(f'http://gateway:8195/judge/{sys.argv[1]}/v1/chat/completions', json.dumps({'model': 'none', 'messages': []}).encode(), {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + sys.argv[2]})\ntry: print(u.urlopen(r, timeout=20).read().decode())\nexcept e.HTTPError as x: print(x.code)"
    asked = lambda run, key: compose("exec", "-T", "worker", "python", "-c", call, str(run), key, capture_output=True)  # noqa: E731
    sql = lambda q, who="pg": compose("exec", "-T", "db", "psql", "-U", who, "-d", "pg", "-Atc", q, capture_output=True)  # noqa: E731
    key, lent = secrets.token_urlsafe(32), max(r["id"] for r in admin.get(f"{APP}/api/runs?tool=gitleaks").json())
    before = sql(f"SELECT status FROM runs WHERE id = {lent}").stdout.strip()
    sql(f"UPDATE runs SET status = 'running', lease_until = now() + interval '5 minutes', model_key_hash = '{hashlib.sha256(key.encode()).hexdigest()}' WHERE id = {lent}")
    r, wrong, none = asked(lent, key), asked(lent, "x" + key), asked(0, key)
    sql(f"UPDATE runs SET status = '{before}', lease_until = NULL WHERE id = {lent}")
    check("a model call with the key of its run goes from the worker through the gateway", '"hi"' in r.stdout, r.stdout + r.stderr[-400:])
    check("without that key, outside a run or after its end the gateway refuses", [x.stdout.strip() for x in (wrong, none, asked(lent, key))] == ["401", "401", "409"], wrong.stdout + none.stdout)
    r = sql("SELECT a.usename, u.usesuper FROM pg_stat_activity a JOIN pg_user u USING (usename) WHERE datname = 'pg' AND backend_type = 'client backend' AND pid <> pg_backend_pid()")
    check("every service signs in to the database as itself, and none is a superuser", set(r.stdout.split()) == {f"proving_ground_{x}|f" for x in ("api", "worker", "gateway")}, r.stdout)
    r = compose("run", "--rm", "--no-deps", "owner", "python", "-m", "pg.prune", "--days", "365", capture_output=True)
    check("old evidence can be removed by the owner of the database only", r.returncode == 0 and "Nothing was changed" in r.stdout and compose("exec", "-T", "worker", "python", "-m", "pg.prune", "--days", "30", "--yes", capture_output=True).returncode != 0, r.stdout + r.stderr[-300:])
    r = out.get(f"{APP}/api/ready")
    check("monitoring sees a healthy platform without signing in", r.status_code == 200 and r.json()["ok"], r.text)
    calls = admin.get(f"{APP}/api/model-calls").json()
    check("the call is recorded, and the limits shown are the ones in server.env", calls["rows"] and calls["limits"]["requests_per_minute"] == 77, calls)
    system = admin.get(f"{APP}/api/system").json()
    state = system["channels"]
    log = system["log_stream"] or {}
    check("the activity log waits while the other system is away", log.get("waiting", 0) > 0 and log.get("error") == "ConnectError", log)
    done = next(x["id"] for x in admin.get(f"{APP}/api/runs").json() if x["status"] in ("passed", "failed"))
    for name, path in (("p.zip", f"runs/{done}.zip"), ("key.pem", "signing-key.pem")):
        (Path(FOLDER) / name).write_bytes(admin.get(f"{APP}/api/reports/{path}").content)
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/check_evidence.py"), str(Path(FOLDER) / "p.zip"), "--key", str(Path(FOLDER) / "key.pem")], capture_output=True, text=True)
    check("an evidence package is signed and can be checked without the platform", r.returncode == 0 and system["signing_key"] in r.stdout, r.stdout + r.stderr[-300:])
    check("the API knows what is connected without holding the keys", state["slack"] and not state["jira"], state)
    env = {s: compose("exec", "-T", s, "env", capture_output=True).stdout for s in ("api", "worker", "gateway")}
    check("each service holds only its own secrets", all("PASSPHRASE" not in e for e in env.values()) and all(("SLACK" in e) == (s == "worker") and ("OIDC_CLIENT_SECRET" in e) == (s == "api") and ("PG_TARGET_KEYS" in e) == ("PG_SIGN_INS" in e) == (s == "worker") and ("PG_MODEL_KEY" in e) == (s == "gateway") and ("PG_SIGNING_KEY" in e) == (s == "api") and ("PG_LOG_SECRET" in e) == (s == "worker") and "PG_DB_" not in e and "://pg:" not in e for s, e in env.items()),
          {s: sorted(re.findall(r"^PG_\w+", e, re.M)) for s, e in env.items()})
    r = compose("exec", "-T", "worker", "env", "-i", "PATH=/usr/bin:/bin", "sh", "-c", "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline | grep -q 'pg worker' && cat $p/environ; done", capture_output=True)
    check("a tool can not read the settings of the worker", "PG_DATABASE_URL" not in r.stdout and "denied" in r.stderr, "a readable password" if "PG_DATABASE_URL" in r.stdout else r.stderr[-300:])
    t = time.monotonic()
    compose("restart", "worker", capture_output=True)
    check("the worker stops at once when asked", time.monotonic() - t < 8, f"{time.monotonic() - t:.0f} s")
    r = admin.post(f"https://{DOMAIN}:8449/v1/datasets/upload", data={"x": "1"}, headers={"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate"})
    check("a neighbouring site can not send a form to a viewer", r.status_code == 403, r.status_code)
    before = len(admin.get(f"{APP}/api/runs").json())
    compose("restart", capture_output=True)
    for _ in range(90):
        try:
            if admin.get(f"{APP}/api/health").status_code == 200:
                break
        except httpx.TransportError:
            pass
        time.sleep(1)
    check("everything is still there after a restart, also the sign-in", len(admin.get(f"{APP}/api/runs").json()) == before)
    if "phoenix" in a.tools:
        link = next((u for r in admin.get(f"{APP}/api/runs?tool=promptfoo").json() for x in admin.get(f"{APP}/api/runs/{r['id']}").json()["results"] for u in x["traces"]), "")
        for _ in range(45):  # Phoenix was just restarted
            r = admin.get(link) if link else None
            if r is None or r.status_code != 502:
                break
            time.sleep(2)
        check("a trace opens in Phoenix from its run", bool(r) and r.status_code == 200, link)
    if not a.keep:
        restore(before)
    print("\n" + (f"{len(failed)} FAILED: " + "; ".join(failed) if failed else "All checks passed"))
    return bool(failed)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--keep", action="store_true", help="leave it running")
    p.add_argument("--reuse", default="", help="settings file of a test that was kept, to test it again with its data")
    p.add_argument("--tools", default="gitleaks trivy")
    a = p.parse_args()
    PASSWORD, FOLDER = secrets.token_urlsafe(16), tempfile.mkdtemp(prefix="pgserver-")
    SETTINGS = Path(FOLDER) / "server.env"
    if a.reuse:
        SETTINGS = Path(a.reuse)
        PASSWORD = dict(line.split("=", 1) for line in SETTINGS.read_text("utf-8").splitlines())["PG_PRACTICE_PASSWORD"]
    else:
        SETTINGS.write_text("\n".join(f"{k}={v}" for k, v in {
        "PG_DOMAIN": DOMAIN, "PG_PORT_SUFFIX": f":{PORT}", "PG_HTTPS_PORT": PORT, "PG_HTTP_PORT": 8480, "PG_TLS": "internal", "PG_DB_PASSWORD": secrets.token_urlsafe(16), **{f"PG_DB_{x}_PASSWORD": secrets.token_urlsafe(16) for x in ("API", "WORKER", "GATEWAY")},
        "PG_OIDC_ISSUER": f"https://{DOMAIN}:8451/realms/proving-ground", "PG_OIDC_CLIENT_SECRET": secrets.token_urlsafe(16), "PG_MODEL_URL": "http://model:9000", "PG_MODEL_KEY": "model-key", "PG_TARGET_KEYS": json.dumps({"https://agent.invalid": "Authorization: Bearer x"}), "PG_SIGN_INS": json.dumps({"https://shop.invalid": {"path": "/login", "body": {"user": "x", "password": "y"}, "check": "/me"}}), "PG_MODEL": "none", "PG_BACKUP_PASSPHRASE": secrets.token_urlsafe(16), "PG_MODEL_REQUESTS_PER_MINUTE": 77, "PG_SLACK_WEBHOOK": "https://slack.invalid/x", "PG_SIGNING_KEY": "k1" + secrets.token_urlsafe(32), "PG_LOG_URL": "https://log.invalid/in", "PG_LOG_SECRET": secrets.token_urlsafe(16), "PG_VIEWER_TOKEN": "k1" + secrets.token_urlsafe(32),
        "PG_KEYCLOAK_ADMIN_PASSWORD": secrets.token_urlsafe(16), "PG_PRACTICE_PASSWORD": PASSWORD, "PG_WORKER_MEMORY": "1500m", "PG_ENGINE_SOCKET": engine_socket()}.items()), "utf-8")
    ENV = {k: v for k, v in os.environ.items() if not k.startswith("PG_")}
    if os.name == "nt":
        ENV.setdefault("DOCKER_HOST", "npipe:////./pipe/docker_engine")
    code = 1
    try:
        code = main(a)
    finally:
        if a.keep:
            print(f"Still running. Settings: {SETTINGS}")
        else:
            compose("down", "-v", capture_output=True)
            shutil.rmtree(FOLDER, ignore_errors=True)
    sys.exit(code)
