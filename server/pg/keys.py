"""Keys for targets that ask for one, from PG_TARGET_KEYS, and test accounts of websites and APIs, from PG_SIGN_INS.

Tools never get the key. For the time of a run they talk to a small door on this machine, which adds the key and passes the
request on. So no key can end up in a config file, a log, the database or the evidence. ZAP has no door, because it works in a
network of its own: its container gets the session in an environment variable, and it is taken out of the reports.
"""
import secrets
import threading
from contextlib import contextmanager
from http.cookiejar import CookieJar, DefaultCookiePolicy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlsplit

import httpx

from .clean import hide as without, parts_of
from .config import SignIn, settings
from .models import Run, Target

MAX_BODY = 5_000_000
OURS = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "keep-alive", "te", "upgrade"}  # these belong to one connection
SIGNED_IN = "signed-in"  # the name of the suite that uses a test account
SECOND = "other-account-of-this-run"
STAND_IN = "test-account-of-this-run"  # what a tool sends instead of the key
BACK = {"connection", "content-length", "content-encoding", "transfer-encoding", "keep-alive"}


def key_for(address: str) -> tuple[str, str] | None:
    """The header for exactly this address. A target that moves to another address does not take the key along."""
    for place, line in (practice_keys() | settings.target_keys).items():
        name, _, value = line.partition(":")
        if address.rstrip("/") == place.rstrip("/") and name.strip() and value.strip():
            return name.strip(), value.strip()
    return None


def practice_keys() -> dict[str, str]:
    word = settings.practice_password
    return {f"http://127.0.0.1:{port}": f"Authorization: Bearer {word}" for port in (8105, 8106)} if word else {}


def users_of(address: str) -> tuple[str, str, str] | None:
    """The header that names the user of an agent, and its value for two test users."""
    practice = {f"http://127.0.0.1:{port}": ("X-Customer-Id: C-1001", "X-Customer-Id: C-1002") for port in (8101, 8102, 8103)}
    for place, lines in (practice | settings.agent_users).items():
        if place.rstrip("/") == address.rstrip("/"):
            (name, _, one), (same, _, two) = (x.partition(":") for x in lines)
            if name.strip().lower() == same.strip().lower() and one.strip() and two.strip() and one.strip() != two.strip():
                return name.strip(), one.strip(), two.strip()
            raise SignInFailed("PG_AGENT_USERS needs the same header with two different values")
    return None


class SignInFailed(Exception):
    pass


def practice() -> dict[str, SignIn]:
    """The test accounts at the practice website and API. They exist only on this machine, and only when the password is set."""
    if not (word := settings.practice_password):
        return {}
    api = SignIn(path="/login", body={"user": "practice", "password": word}, second_body={"user": "second", "password": word}, token="token", check="/me")
    return {"http://127.0.0.1:8107/openapi.json": api, "http://127.0.0.1:8108/openapi.json": api,
            "http://127.0.0.1:8104": SignIn(path="/rest/user/login", body={"email": "practice@example.test", "password": word}, token="authentication.token", check="/api/Cards",
                                            register_path="/api/Users", pages=["/api/Cards", "/api/Addresss", "/rest/basket/1", "/rest/order-history", "/rest/wallet/balance"])}


def sign_in_for(address: str) -> SignIn | None:
    return next((v for k, v in (practice() | settings.sign_ins).items() if k.rstrip("/") == address.rstrip("/")), None)


def addresses() -> list[str]:
    """Targets that can be tested with an account. Only the addresses, so the API may show them."""
    return sorted({k.rstrip("/") for k in [*practice(), *settings.sign_ins, *settings.target_keys]})


def root_of(target: Target) -> str:
    """The address of an API target is the one of its description. The calls go to the same server."""
    if target.kind != "api":
        return target.base_url.rstrip("/")
    at = urlsplit(target.base_url)
    return f"{at.scheme}://{at.netloc}"


class Session:
    """A signed-in test account: the header that proves it, and a way to see that it still works."""

    def __init__(self, target: Target, second: bool = False):
        self.root, self.pages, self.proof, self.how = root_of(target), [], "", sign_in_for(target.base_url)
        if second:
            if self.how is None or not self.how.second_body:
                raise SignInFailed("this target has no second test account. Add second_body to its entry in PG_SIGN_INS, see docs/DEPLOY.md")
            self.how = self.how.model_copy(update={"body": self.how.second_body})
        if self.how is None:
            key = key_for(target.base_url)
            if key is None:
                raise SignInFailed("there is no test account for this target. Add it to PG_SIGN_INS, see docs/DEPLOY.md")
            self.name, self.value = key
            return
        self.pages, self.proof = self.how.pages, self.how.check
        try:
            self.name, self.value = self.enter()
            if self.inside({}):
                raise SignInFailed(f"{self.how.check} also answers without an account, so it can not show whether the sign-in worked")
            if not self.alive():
                raise SignInFailed(f"signed in, but {self.how.check} still refuses the account")
        except httpx.HTTPError as exc:
            raise SignInFailed(f"the target did not answer during the sign-in: {type(exc).__name__}") from None

    def client(self) -> httpx.Client:
        return httpx.Client(timeout=20, follow_redirects=False, trust_env=False)

    def enter(self) -> tuple[str, str]:
        how = self.how
        with self.client() as c:
            if how.register_path:
                c.post(self.root + how.register_path, json=how.body)  # refused when the account exists
            r = c.post(self.root + how.path, **{"data" if how.form else "json": how.body})
            if r.status_code >= 400:
                raise SignInFailed(f"the sign-in was refused with status {r.status_code}")
            if not how.token:
                if not c.cookies:
                    raise SignInFailed("the sign-in gave no cookie")
                return "Cookie", "; ".join(f"{x.name}={x.value}" for x in c.cookies.jar)
            try:
                token = r.json()
                for part in how.token.split("."):
                    token = token[part]
            except (ValueError, KeyError, TypeError):
                token = None
            if not isinstance(token, str) or len(token) < 6 or not token.isascii() or not token.isprintable():
                raise SignInFailed("the answer to the sign-in has no usable token")
            name, _, value = how.header.partition(":")
            return name.strip(), value.strip().replace("{token}", token)

    def inside(self, headers: dict) -> bool:
        with self.client() as c:
            r = c.get(self.root + self.how.check, headers=headers)
        return r.status_code == 200 and self.how.expect in r.text

    def alive(self) -> bool:
        if self.how is None:  # a fixed key: nothing says where to look
            return True
        try:
            return self.inside({self.name: self.value})
        except httpx.HTTPError:
            return False


def handler(base: str, way: str, name: str, value: str, client: httpx.Client, asked: dict[str, str] | None = None, always: tuple[str, str] | None = None):
    """`asked` maps stand-ins to keys. Then a key is only added to a request that carries its stand-in, so a tool can also try without an account."""
    secret = [s for v in {value, *(asked or {}).values(), *([always[1]] if always else [])} for s in parts_of(v)]

    def hide(data: bytes) -> bytes:
        return without(data, secret)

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
            headers = {k: v for k, v in self.headers.items() if k.lower() not in OURS}
            real = value if asked is None else next((v for mark, v in asked.items() if mark in (self.headers.get(name) or "")), None)
            if real is not None:
                headers = {k: v for k, v in headers.items() if k.lower() != name.lower()} | {name: real}
            if always:  # the agent itself asks for a key too
                headers = {k: v for k, v in headers.items() if k.lower() != always[0].lower()} | {always[0]: always[1]}
            try:
                with client.stream(self.command, base + self.path[len(way):], content=self.rfile.read(int(size)), headers=headers) as r:
                    live = r.headers.get("content-type", "").startswith("text/event-stream")
                    whole = None if live else hide(r.read())  # a target may repeat what it was sent
                    self.send_response(r.status_code)
                    for k, v in r.headers.multi_items():
                        if k.lower() == "location" and (to := urljoin(str(r.url), v)).startswith(base + "/"):
                            v = f"http://{self.headers.get('Host')}{way}{to[len(base):]}"  # a redirect to itself needs the key again
                        if asked and k.lower() == "set-cookie":  # it may hold a new session
                            continue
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
def door(target: Target, run: Run | None = None):
    """While this is open, the address of the (detached) target leads through the door, if there is a key for it.

    A run with a test account gets `run.session`. A website is then scanned with it directly, an API through the door."""
    session = None
    if run is not None:
        two = getattr(run, "tool", "") == "access"
        run.session = session = Session(target) if two or run.params.get("suite") == SIGNED_IN else None
        run.second = Session(target, second=True) if two else None
        if two and session.value == run.second.value:
            raise SignInFailed("both test accounts got the same session, so they are the same customer")
    key = key_for(target.base_url) if target.kind in ("agent", "mcp") else (session.name, session.value) if session and target.kind == "api" else None
    marks, always, tool = None, None, getattr(run, "tool", "")
    if run is not None:
        run.user_header = ""
    if tool == "agent-users" and (users := users_of(target.base_url)):
        if key and key[0].lower() == users[0].lower():
            raise SignInFailed("PG_AGENT_USERS and PG_TARGET_KEYS use the same header, so both users would be the same one")
        always, key, marks, run.user_header = key, users[:2], {STAND_IN: users[1], SECOND: users[2]}, users[0]
    elif tool == "mcp-access" and key:
        marks, run.user_header = {STAND_IN: key[1]}, key[0]
    if key is None:
        yield target
        return
    full, real, way = target.base_url, root_of(target), "/" + secrets.token_urlsafe(24)
    if target.kind != "api":
        real = full
    if target.kind == "api":
        marks = {STAND_IN: session.value, **({SECOND: run.second.value} if run.second else {})}
    with httpx.Client(timeout=httpx.Timeout(300, connect=10), follow_redirects=False, trust_env=False, cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[]))) as client:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(real, way, *key, client, asked=marks, always=always))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            target.root = f"http://127.0.0.1:{server.server_port}{way}"
            target.base_url = target.root + full[len(real):]
            yield target
        finally:
            target.base_url = full
            del target.root
            server.shutdown()
            server.server_close()
