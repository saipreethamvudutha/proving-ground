import os
import re
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class SignIn(BaseModel):
    """How to sign in to a website or API with a test account, see docs/DEPLOY.md."""
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    path: str  # where the name and password go
    body: dict[str, str]
    form: bool = False  # send them as a form and not as JSON
    token: str = ""  # where the answer has the token, for example "data.token". Empty means that the site uses cookies
    header: str = "Authorization: Bearer {token}"
    check: str  # an address that only answers after signing in
    expect: str = ""  # a text that this address shows only then. Empty means that others are refused there
    register_path: str = ""  # makes the account first, with the same name and password. For a test site that forgets its accounts
    second_body: dict[str, str] = {}  # name and password of another customer, for the test with two accounts
    pages: list[str] = []  # addresses behind the sign-in that a spider would not find


class Repo(BaseModel):
    """Where the code of a target lives, so an approved change can become a pull request."""
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[A-Za-z0-9][\w.-]*/[A-Za-z0-9_][\w.-]*$")  # owner/name
    branch: str = Field(default="main", pattern=r"^[A-Za-z0-9_][\w./-]*$")
    folder: str = Field(default="", pattern=r"^[\w./ -]*$")  # the part of the repository that the target is


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PG_", env_file=ROOT / ".env", extra="ignore", hide_input_in_errors=True)  # an error must not print a password
    # No default: the password lives only in .env, which git ignores.
    database_url: str
    # Each service signs in to the database as itself, see dbusers.py. On a server only the setup step knows these.
    db_api_password: str = ""
    db_worker_password: str = ""
    db_gateway_password: str = ""
    practice_key: str = ""  # lets the practice agent and its guard use the model outside a run. Empty refuses every call that belongs to no run
    evidence_dir: Path = ROOT / "evidence"
    tools_dir: Path = ROOT / ".tools"
    port: int = 8100
    lease_seconds: int = 30
    max_attempts: int = 2
    default_timeout_s: int = 900
    default_memory_mb: int = 3072
    # More than this ends a run, whatever the tool wants. A step is one call of a tool to the model of the platform
    run_max_requests: int = Field(default=20_000, ge=1)
    run_max_steps: int = Field(default=2_000, ge=1)
    run_max_tokens: int = Field(default=1_000_000, ge=1)
    default_owner: str = "Project owner"
    max_evidence_mb: int = 100
    max_work_mb: int = 1024
    model: str = ""
    vision_model: str = ""  # reads images for the practice agent. Other agents bring their own
    host: str = "127.0.0.1"
    public_url: str = "http://127.0.0.1:8100"  # the address people type, also used for the sign-in return address
    oidc_issuer: str = ""  # empty means one local user, which is only allowed on 127.0.0.1
    oidc_client_id: str = "proving-ground"
    oidc_client_secret: str = ""
    oidc_roles_claim: str = "roles"
    session_hours: int = 8
    # Connections to other systems. Each one is off until its settings are filled in.
    slack_webhook: str = ""
    webhook_url: str = ""  # any other system. Each message is signed with the secret, see docs/DEPLOY.md
    webhook_secret: str = ""
    # The activity log for another system, as JSON lines. Needs the secret, the header, or both, see docs/DEPLOY.md
    log_url: str = ""
    log_secret: str = ""  # signs each part in the same way as the webhook
    log_header: str = ""  # what the other system asks for, for example "Authorization: Splunk abc"
    signing_key: str = ""  # signs evidence packages. Only the API needs it. Empty means that they are not signed
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_tls: bool = True
    smtp_user: str = ""
    smtp_password: str = ""
    mail_from: str = ""
    mail_to: str = ""
    jira_url: str = ""
    jira_user: str = ""
    jira_token: str = ""
    jira_project: str = ""
    github_api: str = "https://api.github.com"
    github_repo: str = ""
    github_token: str = ""
    repos: dict[str, Repo] = {}  # exact address of a code target -> its repository. Only the worker needs it
    model_url: str = "http://127.0.0.1:11434"
    model_key: str = ""  # for a model server that asks for one. Only the gateway needs it, and sends it as "Authorization: Bearer"
    # Keys of the targets under test: exact address -> header. Only the worker needs them, see keys.py.
    target_keys: dict[str, str] = {}
    sign_ins: dict[str, SignIn] = {}  # exact address -> test account of a website or API. Only the worker needs them
    agent_users: dict[str, tuple[str, str]] = {}  # exact address of an agent -> the header lines of two test users. Only the worker needs them
    practice_password: str = ""  # of the test accounts at the practice website and API
    # Every model call goes through the gateway, which keeps these limits. 0 means no limit.
    gateway_url: str = "http://127.0.0.1:8195"
    model_concurrency: int = 2
    project_concurrency: int = 2
    model_waiting: int = 64  # more callers than this are turned away at once
    model_wait_s: float = 120
    model_timeout_s: float = 230
    model_requests_per_minute: int = 600
    project_requests_per_minute: int = 600
    model_tokens_per_minute: int = 400_000
    model_price_in: float = 0  # for one million tokens, in your own currency
    model_price_out: float = 0
    model_spend_per_day: float = 5
    project_spend_per_day: float = 5
    trace_url: str = "http://127.0.0.1:15606"  # empty switches tracing off
    service_host: str = "127.0.0.1"  # where the gateway and the viewers listen. They have no sign-in, so another value is only for a closed container network
    # Official viewers: the address the server uses and the address people open.
    viewers: dict[str, tuple[str, str]] = {"promptfoo": ("http://127.0.0.1:15500", "http://127.0.0.1:15500"), "inspect": ("http://127.0.0.1:15575", "http://127.0.0.1:15575")}
    runs_tools: bool = True  # False for the API of a server: it asks the workers what is installed and connected
    viewer_token: str = ""  # only on a server: the key that Phoenix asks for
    trace_public_url: str = "http://127.0.0.1:15606"
    # Web targets that ZAP and Nuclei may reach: address -> container network and the address inside that network.
    # Give the network no way out except to the target, so that a redirect can not lead the scanner elsewhere.
    web_targets: dict[str, tuple[str, str]] = {"http://127.0.0.1:8104": ("pg-targets_isolated", "http://juice-shop:3000")}
    trace_salt: str = "main"  # keeps trace ids of two databases apart

    @field_validator("signing_key")
    @classmethod
    def long_enough(cls, v: str) -> str:
        if v and len(v) < 32:
            raise ValueError("PG_SIGNING_KEY needs at least 32 random characters. scripts/init_env.py makes one")
        return v

    @field_validator("log_header")
    @classmethod
    def one_header(cls, v: str) -> str:
        if v and not re.fullmatch(r"[A-Za-z0-9-]+:[ \t]*[!-~][ -~]*", v):
            raise ValueError("PG_LOG_HEADER needs a name, a colon and a value on one line")
        return v


def read_env() -> dict[str, str]:
    """The settings file, if there is one. The environment wins, as it does for `settings`."""
    file = ROOT / ".env"
    lines = file.read_text("utf-8").splitlines() if file.is_file() else []
    return dict(line.split("=", 1) for line in lines if "=" in line) | {k: v for k, v in os.environ.items() if k.startswith("PG_")}


settings = Settings()
