"""Signs in for real at the local Keycloak with every role, against an API with its own empty database.

Needs the database and deploy/keycloak/compose.yml to be running. No password is printed.
"""
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import psycopg
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
from pg.config import read_env, settings  # noqa: E402
from pg.contain import Contained  # noqa: E402

DB, PORT, H = "pg_signon", 8111, {"X-PG-Request": "1"}
APP, ISSUER = f"http://127.0.0.1:{PORT}", "http://127.0.0.1:8180/realms/proving-ground"
SECRET = read_env()["PG_PRACTICE_PASSWORD"]
url, failed = make_url(settings.database_url), []


def database(create: bool) -> None:
    with psycopg.connect(url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False), autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        if create:
            c.execute(f"CREATE DATABASE {DB}")


def check(what: str, ok: bool, seen="") -> None:
    print("ok  " if ok else "FAIL", what, "" if ok else f"(saw {seen})", flush=True)
    if not ok:
        failed.append(what)


def browser() -> httpx.Client:
    """Browsers send Secure cookies to 127.0.0.1 also without https. httpx does not, so the mark is taken off after each answer."""
    c = httpx.Client(follow_redirects=True, timeout=30)

    def unmark(_):
        for cookie in c.cookies.jar:
            cookie.secure = False
    c.event_hooks["response"] = [unmark]
    return c


def sign_in(name: str, secret: str = SECRET) -> tuple[httpx.Client, httpx.Response]:
    """What a browser does: follow to the sign-on page, fill in its form, follow back."""
    c = browser()
    page = c.get(f"{APP}/auth/login")
    form = re.search(r'<form[^>]+action="([^"]+)"', page.text)
    if not form:
        raise SystemExit(f"Keycloak showed no sign-in form ({page.status_code})")
    return c, c.post(html.unescape(form[1]), data={"username": name, "password": secret})


def main() -> int:
    database(True)
    for n in range(30):  # the port can open a few seconds after Keycloak calls itself healthy
        try:
            httpx.get(f"{ISSUER}/.well-known/openid-configuration", timeout=5).raise_for_status()
            break
        except httpx.HTTPError as e:
            if n == 29:
                sys.exit(f"Keycloak does not answer at {ISSUER}: {e}")
            time.sleep(1)
    env = os.environ | {"PG_DATABASE_URL": url.set(database=DB).render_as_string(hide_password=False), "PG_PORT": str(PORT), "PG_PUBLIC_URL": APP, "PG_OIDC_ISSUER": ISSUER, "PG_TRACE_URL": "",
                        "PG_EVIDENCE_DIR": tempfile.mkdtemp(prefix="pgsignon-")}
    api = None
    try:
        for module in (["alembic", "upgrade", "head"], ["pg.seed"]):
            subprocess.run([sys.executable, "-m", *module], cwd=ROOT / "server", env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log = (Path(env["PG_EVIDENCE_DIR"]) / "api.log").open("wb")
        api = Contained([sys.executable, "-m", "pg", "api"], cwd=ROOT / "server", env=env, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                httpx.get(f"{APP}/api/health")
                break
            except httpx.TransportError:
                time.sleep(0.5)
        check("nothing is shown before signing in", httpx.get(f"{APP}/api/runs").status_code == 401)
        people = {}
        for role in ("auditor", "tester", "reviewer", "admin"):
            c, r = sign_in(role)
            me = c.get(f"{APP}/api/me").json()
            check(f"{role} signs in and has that role", me.get("role") == role and me.get("sign_on") is True, f"{r.status_code} {me}")
            people[role] = c
        admin = people["admin"]
        check("a new person sees no project", people["tester"].get(f"{APP}/api/me").json()["projects"] == [] and people["tester"].get(f"{APP}/api/targets").json() == [])
        users, project = {u["role"]: u["id"] for u in admin.get(f"{APP}/api/users").json()}, admin.get(f"{APP}/api/me").json()["projects"][0]["id"]
        for role in ("auditor", "tester", "reviewer"):
            admin.post(f"{APP}/api/users/{users[role]}", json={"disabled": False, "projects": [project]}, headers=H).raise_for_status()
        check("after the administrator adds them, they do", len(people["tester"].get(f"{APP}/api/targets").json()) > 0)
        target = people["tester"].get(f"{APP}/api/targets").json()[0]["id"]
        codes = {role: c.post(f"{APP}/api/runs", json={"target_id": target, "tool": "promptfoo", "params": {"suite": "basic"}}, headers=H).status_code for role, c in people.items()}
        check("only a tester or higher starts a run", codes == {"auditor": 403, "tester": 202, "reviewer": 202, "admin": 202}, codes)
        codes = {role: c.post(f"{APP}/api/projects", json={"name": f"by {role}"}, headers=H).status_code for role, c in people.items()}
        check("only an administrator adds a project", [codes[r] for r in ("auditor", "tester", "reviewer")] == [403] * 3 and codes["admin"] < 300, codes)
        c, r = sign_in("nobody")
        check("an account without a role is refused", r.status_code == 403 and c.get(f"{APP}/api/me").status_code == 401, r.status_code)
        c, r = sign_in("tester", "wrong-" + SECRET)
        check("a wrong password is refused by Keycloak", str(r.url).startswith(ISSUER) and c.get(f"{APP}/api/me").status_code == 401)
        q = {"response_type": "code", "client_id": "proving-ground", "redirect_uri": f"{APP}/auth/callback", "scope": "openid", "state": "x"}
        r = httpx.get(f"{ISSUER}/protocol/openid-connect/auth?{urlencode(q)}")
        check("Keycloak insists on PKCE", "error" in parse_qs(urlsplit(r.headers.get("location", "")).query), r.status_code)
        r = httpx.get(f"{ISSUER}/protocol/openid-connect/auth?{urlencode(q | {'redirect_uri': 'http://127.0.0.1:9/steal'})}")
        check("Keycloak refuses another return address", r.status_code == 400, r.status_code)
        end = people["tester"].post(f"{APP}/auth/logout", headers=H).json()["next"]
        check("signing out ends the session here", people["tester"].get(f"{APP}/api/me").status_code == 401)
        check("signing out leads to Keycloak's own sign-out", end.startswith(ISSUER) and people["tester"].get(end).status_code == 200)
        admin.post(f"{APP}/api/users/{users['reviewer']}", json={"disabled": True, "projects": [project]}, headers=H).raise_for_status()
        check("a switched-off person is out at once", people["reviewer"].get(f"{APP}/api/runs").status_code == 401)
        check("and cannot come back", sign_in("reviewer")[1].status_code == 403)
        if "--browser" in sys.argv:
            code = subprocess.call([shutil.which("npx"), "playwright", "test", "--project=signon"], cwd=ROOT / "web", env=env | {"PG_BASE": APP, "PG_PRACTICE_PASSWORD": SECRET})
            check("a real browser signs in and out", code == 0, code)
    finally:
        if api:
            api.close()
        database(False)
    print(f"{len(failed)} failed" if failed else "all checks passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
