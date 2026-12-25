"""Messages to Slack, email, Jira, GitHub and any other system. Tested against local stand-ins only, never against the real services."""
import hashlib
import hmac
import json
import logging
import re
import smtplib
import ssl
import time
from datetime import timedelta
from email.message import EmailMessage
from random import uniform

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession

from .clean import clean
from .config import settings
from .db import Session
from .models import Finding, FindingEvent, Outbox, Run, Target

log = logging.getLogger("pg.notify")
TRIES = 6


class Retry(Exception):
    """Certainly not delivered, so sending again is safe."""


class Unknown(Exception):
    """It may have been delivered. Sending again could create a second ticket, so a person decides."""


def channels() -> dict[str, bool]:
    s = settings
    return {"slack": bool(s.slack_webhook), "email": bool(s.smtp_host and s.mail_from and s.mail_to), "jira": bool(s.jira_url and s.jira_user and s.jira_token and s.jira_project),
            "github": bool(s.github_repo and s.github_token), "webhook": bool(s.webhook_url and s.webhook_secret)}


def post(db: DbSession, project_id: int | None, subject: str, body: str, *, to: tuple[str, ...] = ("slack", "email", "webhook"), finding_id: int | None = None, actor: str = "platform", on: dict[str, bool] | None = None) -> int:
    ready = [c for c, is_on in (channels() if on is None else on).items() if is_on and c in to]
    db.add_all(Outbox(project_id=project_id, channel=c, subject=clean(subject)[:300], body=clean(body), finding_id=finding_id, created_by=actor) for c in ready)
    return len(ready)


def about_run(db: DbSession, run_id: int) -> None:
    """One message for each run that found new urgent problems or did not work."""
    run = db.get(Run, run_id, populate_existing=True)
    if run is None or not any(channels().values()):
        return
    target, link = db.get(Target, run.target_id).name, f"{settings.public_url}/#/run/{run.id}"
    if run.status == "error" and run.trigger != "Dashboard":
        post(db, run.project_id, f"Run {run.id} gave no valid result: {run.tool} on {target}", link)
    fresh = db.scalars(select(Finding).join(FindingEvent, FindingEvent.finding_id == Finding.id).where(
        FindingEvent.run_id == run.id, FindingEvent.note.in_(("First reported", "The problem came back")), Finding.severity.in_(("critical", "high"))).order_by(Finding.id)).all()
    if fresh:
        lines = [f"- {f.severity}: {f.title} ({f.location})" for f in fresh[:15]] + ([f"and {len(fresh) - 15} more"] if len(fresh) > 15 else [])
        post(db, run.project_id, f"{len(fresh)} new urgent {'finding' if len(fresh) == 1 else 'findings'} on {target}", "\n".join([*lines, link]))


def plain(text: str) -> str:
    """Titles come from tools and targets. Without this they could notify people, draw links or point to other tickets."""
    def line(x: str) -> str:
        if x.startswith(f"{settings.public_url}/#/") and not re.search(r"\s", x):  # our own link to the finding or run
            return x
        x = x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        x = re.sub(r"[\[\]`*|{}]|(?<!\w)_|_(?!\w)", " ", x)  # an underscore inside a file name stays
        return re.sub(r"@|://|\bwww\.|#(?=\d)", lambda m: m[0] + "\u200b", x)
    return "\n".join(map(line, text.split("\n")))


def http(method: str, url: str, **kw) -> httpx.Response:
    try:
        r = httpx.request(method, url, timeout=15, follow_redirects=False, **kw)
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise Retry(type(exc).__name__) from None
    except httpx.HTTPError as exc:  # it was sent, but no answer came back
        raise Unknown(type(exc).__name__) from None
    if r.status_code == 429:
        raise Retry("the service asked to wait")
    if r.status_code >= 500:
        raise Unknown(f"HTTP {r.status_code}")
    if r.status_code >= 300:
        raise ValueError(f"the service refused it: HTTP {r.status_code}")
    return r


def send(m: Outbox) -> str:
    """Deliver one message. Returns the address of the ticket, if there is one."""
    s = settings
    if m.channel == "slack":
        http("POST", s.slack_webhook, json={"text": re.sub(r"^https?://\S+$", r"<\g<0>>", plain(f"{m.subject}\n{m.body}"), flags=re.M), "parse": "none", "unfurl_links": False})
    elif m.channel == "email":
        mail = EmailMessage()
        mail["From"], mail["To"], mail["Subject"] = s.mail_from, s.mail_to, " ".join(m.subject.split())
        mail.set_content(m.body)
        try:
            smtp = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15)
        except OSError as exc:
            raise Retry(type(exc).__name__) from None
        try:
            if s.smtp_tls:
                smtp.starttls(context=ssl.create_default_context())
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            try:
                smtp.send_message(mail)
            except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused) as exc:
                codes = [exc.smtp_code] if isinstance(exc, smtplib.SMTPResponseException) else [c for c, _ in exc.recipients.values()]
                if all(400 <= c < 500 for c in codes):
                    raise Retry(f"SMTP {codes[0]}") from None
                raise ValueError(f"the mail server refused it: SMTP {codes[0]}") from None
            except (OSError, smtplib.SMTPServerDisconnected) as exc:
                raise Unknown(type(exc).__name__) from None
        finally:  # it is delivered or not by now, so a problem while saying goodbye changes nothing
            smtp.close()
    elif m.channel == "jira":
        text = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": m.body or " "}]}]}
        r = http("POST", f"{s.jira_url.rstrip('/')}/rest/api/3/issue", auth=(s.jira_user, s.jira_token), json={
            "fields": {"project": {"key": s.jira_project}, "issuetype": {"name": "Bug"}, "summary": " ".join(m.subject.split())[:250], "description": text}})
        return f"{s.jira_url.rstrip('/')}/browse/{r.json()['key']}"
    elif m.channel == "github":
        r = http("POST", f"{s.github_api.rstrip('/')}/repos/{s.github_repo}/issues", headers={"Authorization": f"Bearer {s.github_token}", "Accept": "application/vnd.github+json"},
                 json={"title": plain(" ".join(m.subject.split()))[:250], "body": plain(m.body)})
        return str(r.json()["html_url"])
    elif m.channel == "webhook":
        body = json.dumps({"id": m.id, "project": m.project_id, "created_at": m.created_at.isoformat(), "subject": m.subject, "body": m.body}).encode()
        at = str(int(time.time()))  # part of what is signed, so an old message can not be sent again by somebody else
        sign = hmac.new(s.webhook_secret.encode(), f"{at}.".encode() + body, hashlib.sha256).hexdigest()
        http("POST", s.webhook_url, content=body, headers={"Content-Type": "application/json", "X-PG-Time": at, "X-PG-Signature": f"sha256={sign}"})
    return ""


def deliver_one() -> bool:
    """Take one waiting message. It is marked as being sent first, so a crash can never send it twice."""
    with Session.begin() as db:
        db.execute(update(Outbox).where(Outbox.state == "sending", Outbox.next_at < func.now() - timedelta(minutes=5)).values(state="unknown", error="the worker ended while it was being sent"))
        m = db.scalar(select(Outbox).where(Outbox.state == "waiting", Outbox.next_at <= func.now()).order_by(Outbox.id).limit(1).with_for_update(skip_locked=True))
        if m is None:
            return False
        m.state, m.attempts, m.next_at = "sending", m.attempts + 1, func.now()
        db.flush()
        db.refresh(m)
        db.expunge(m)
    state, error, link, wait = "sent", "", "", 0.0
    try:
        link = send(m)
    except Retry as exc:
        state, error = ("waiting" if m.attempts < TRIES else "failed"), str(exc)
        wait = min(3600, 15 * 2 ** m.attempts) * uniform(.5, 1.5)  # random, so many messages do not return together
    except Unknown as exc:
        if m.channel == "webhook" and m.attempts < TRIES:  # each message has an id, so twice is better than never
            state, error, wait = "waiting", str(exc), min(3600, 15 * 2 ** m.attempts) * uniform(.5, 1.5)
        else:
            state, error = "unknown", f"It may have arrived. Check before sending it again ({exc})"
    except Exception as exc:  # wrong settings or an odd answer. The text never holds a token.
        state, error = "failed", str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        log.warning("message %s was not delivered: %s", m.id, type(exc).__name__)
    with Session.begin() as db:
        db.execute(update(Outbox).where(Outbox.id == m.id).values(state=state, error=clean(error)[:500], link=clean(link)[:500] if link.startswith(("http://", "https://")) else "",
                                                                 next_at=func.now() + timedelta(seconds=wait)))
    return True
