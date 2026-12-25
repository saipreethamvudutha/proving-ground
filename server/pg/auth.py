"""Who is asking, what they may do and which projects they see.

Without an OIDC issuer there is one local user with all rights, and the API then refuses to listen beyond this machine.
"""
import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Annotated
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session as DbSession

from . import alarms
from .clean import clean
from .config import settings
from .db import Session
from .models import ROLES, Activity, ApiToken, Login, Member, SignIn, User

COOKIE, STEP = "pg_session", "pg_login"
router = APIRouter(prefix="/auth")


@dataclass(frozen=True)
class Who:
    name: str
    role: str
    projects: tuple[int, ...] | None  # None means all
    trigger: str = "Dashboard"
    user_id: int | None = None
    behalf_of: int | None = None  # who made the token. Its runs are theirs, so somebody else has to approve them

    def may(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


LOCAL = Who("local user", "admin", None)


def hashed(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def check_settings() -> None:
    """Refuse to start in a state where a stranger could get in."""
    if settings.oidc_issuer:
        if not settings.oidc_client_secret:
            raise SystemExit("PG_OIDC_CLIENT_SECRET is missing")
        if not settings.public_url.startswith("https://") and not settings.public_url.startswith("http://127.0.0.1:"):
            raise SystemExit("PG_PUBLIC_URL must use https, because the sign-in cookie would travel in the clear")
    elif settings.host != "127.0.0.1":
        raise SystemExit("Without sign-on (PG_OIDC_ISSUER) the API only listens on 127.0.0.1")


def by_token(secret: str) -> Who | None:
    with Session.begin() as db:
        t = db.scalar(select(ApiToken).where(ApiToken.hash == hashed(secret), ~ApiToken.revoked, ApiToken.expires_at > func.now()))
    if t is None:
        alarms.wrong_key(secret, "the API of the platform")
    return Who(f"token {t.name}"[:100], "tester", (t.project_id,), "CI/CD", behalf_of=t.created_by_id) if t else None


def identify(request: Request) -> Who | None:
    if bearer := request.headers.get("authorization", ""):
        return by_token(bearer.removeprefix("Bearer "))
    if not settings.oidc_issuer:
        return LOCAL
    cookie = request.cookies.get(COOKIE)
    with Session.begin() as db:
        user = cookie and db.scalar(select(User).join(SignIn, SignIn.user_id == User.id).where(SignIn.hash == hashed(cookie), SignIn.expires_at > func.now(), ~User.disabled))
        if not user:
            return None
        projects = None if user.role == "admin" else tuple(db.scalars(select(Member.project_id).where(Member.user_id == user.id)))
        return Who(user.name, user.role, projects, user_id=user.id)


def who(request: Request) -> Who:
    return request.state.who


Me = Annotated[Who, Depends(who)]


def need(role: str):
    """Every route that changes something names the lowest role allowed to use it. A test checks that none is missing."""
    def check(me: Me) -> Who:
        if not me.may(role):
            raise HTTPException(403, f"your role ({me.role}) may not do this. It needs {role}")
        return me
    check.needs = role
    return Depends(check)


def scoped(db: DbSession, me: Who) -> None:
    """From here until the end of the transaction the database itself hides other projects."""
    db.execute(text("SELECT set_config('pg.projects', :p, true)"), {"p": "*" if me.projects is None else ",".join(map(str, me.projects))})
    db.execute(text("SET LOCAL ROLE proving_ground_app"))


def chosen(request: Request, me: Who) -> Who:
    """The project picked in the menu narrows what is shown. It can never add a project."""
    pick = request.headers.get("x-pg-project") or request.query_params.get("project") or ""  # links to files cannot send a header
    if not pick.isascii() or not pick.isdigit() or len(pick) > 9:
        return me
    allowed = me.projects is None or int(pick) in me.projects
    return replace(me, projects=(int(pick),) if allowed else ())


def session(me: Me):
    with Session.begin() as db:
        scoped(db, me)
        yield db


Db = Depends(session, scope="function")  # saved before the answer is sent, so "done" is never said too early


@lru_cache
def provider(issuer: str) -> dict:
    found = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=10).raise_for_status().json()
    if found["issuer"] != issuer:
        raise ValueError("the sign-on server reports another issuer")
    return found


@lru_cache
def keys(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=False, cache_jwk_set=True, lifespan=300, timeout=10)  # a key that was withdrawn is trusted for five minutes at most


def back() -> str:
    return f"{settings.public_url}/auth/callback"


def set_cookie(response, name: str, value: str, seconds: int) -> None:
    response.set_cookie(name, value, max_age=seconds, httponly=True, samesite="lax", secure=settings.public_url.startswith("https://"), path="/")


@router.get("/login")
def login():
    if not settings.oidc_issuer:
        return RedirectResponse("/")
    try:
        place = provider(settings.oidc_issuer)["authorization_endpoint"]
    except (httpx.HTTPError, ValueError, KeyError):
        raise HTTPException(503, "the sign-on server cannot be reached") from None
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    with Session.begin() as db:
        db.execute(delete(Login).where(Login.expires_at < func.now()))
        db.execute(delete(SignIn).where(SignIn.expires_at < func.now()))
        db.add(Login(hash=hashed(state), nonce=nonce, verifier=verifier, expires_at=func.now() + timedelta(minutes=10)))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    out = RedirectResponse(f"{place}?" + urlencode({"response_type": "code", "client_id": settings.oidc_client_id, "redirect_uri": back(), "scope": "openid profile", "state": state,
                                                    "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}))
    set_cookie(out, STEP, state, 600)
    return out


def verified(code: str, step: Login) -> dict:
    p = provider(settings.oidc_issuer)
    r = httpx.post(p["token_endpoint"], timeout=15, auth=(settings.oidc_client_id, settings.oidc_client_secret),
                   data={"grant_type": "authorization_code", "code": code, "redirect_uri": back(), "code_verifier": step.verifier})
    token = r.raise_for_status().json()["id_token"]
    claims = jwt.decode(token, keys(p["jwks_uri"]).get_signing_key_from_jwt(token).key, algorithms=["RS256", "ES256", "PS256"], audience=settings.oidc_client_id,
                        issuer=settings.oidc_issuer, leeway=30, options={"require": ["exp", "iat", "sub", "aud", "iss", "nonce"]})
    if not hmac.compare_digest(str(claims["nonce"]), step.nonce):
        raise jwt.InvalidTokenError("nonce")
    return claims


@router.get("/callback")
def callback(request: Request, state: str = "", code: str = ""):
    started = request.cookies.get(STEP, "")
    if not state or not code or not hmac.compare_digest(started.encode(), state.encode()):
        raise HTTPException(400, "this sign-in was not started in this browser. Please start again")
    with Session.begin() as db:  # a sign-in can be finished only once
        step = db.execute(delete(Login).where(Login.hash == hashed(state), Login.expires_at > func.now()).returning(Login)).scalar_one_or_none()
        if step is None:
            raise HTTPException(400, "this sign-in is too old or was already used. Please start again")
        db.expunge(step)
    try:
        claims = verified(code, step)
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as exc:
        alarms.refused()
        raise HTTPException(401, f"the sign-on server did not confirm this sign-in ({type(exc).__name__})") from None
    given = claims.get(settings.oidc_roles_claim)
    role = max((r for r in given if r in ROLES), key=ROLES.index, default=None) if isinstance(given, list) else None
    subject = f"{claims['iss']}#{claims['sub']}"[:300]
    if role is None:  # rights that were taken away also end the sessions that still have them
        with Session.begin() as db:
            db.execute(delete(SignIn).where(SignIn.user_id.in_(select(User.id).where(User.subject == subject))))
            db.add(Activity(actor=str(clean(claims.get("name") or claims["sub"]))[:100], action="sign.in.refused", detail={"reason": "no role"}))
        alarms.refused()
        raise HTTPException(403, "your account has no role in Proving Ground. Ask an administrator")
    name = str(clean(claims.get("name") or claims.get("preferred_username") or claims["sub"]))[:100]
    secret = secrets.token_urlsafe(32)
    with Session.begin() as db:
        user = db.scalar(insert(User).values(subject=subject, name=name, role=role).on_conflict_do_update(
            index_elements=["subject"], set_={"name": name, "role": role, "last_seen_at": func.now()}).returning(User))
        off = user.disabled
        db.add_all([Activity(actor=name, action="sign.in.refused", detail={"reason": "switched off"})] if off else [SignIn(hash=hashed(secret), user_id=user.id, expires_at=datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)),
                    Activity(actor=name, action="signed.in", detail={"role": role})])
    if off:
        alarms.refused()
        raise HTTPException(403, "this account is switched off")
    out = RedirectResponse("/")
    set_cookie(out, COOKIE, secret, settings.session_hours * 3600)
    out.delete_cookie(STEP, path="/")
    return out


@router.post("/logout")
def logout(request: Request):
    if cookie := request.cookies.get(COOKIE):
        with Session.begin() as db:
            if name := db.scalar(select(User.name).join(SignIn, SignIn.user_id == User.id).where(SignIn.hash == hashed(cookie))):
                db.add(Activity(actor=name, action="signed.out"))
            db.execute(delete(SignIn).where(SignIn.hash == hashed(cookie)))
    end = "/"
    if settings.oidc_issuer:
        try:
            place = provider(settings.oidc_issuer).get("end_session_endpoint")
            end = f"{place}?" + urlencode({"client_id": settings.oidc_client_id, "post_logout_redirect_uri": settings.public_url + "/"}) if place else "/"
        except (httpx.HTTPError, ValueError, KeyError):
            pass
    out = JSONResponse({"next": end})
    out.delete_cookie(COOKIE, path="/")
    return out
