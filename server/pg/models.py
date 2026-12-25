from datetime import datetime
from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, Numeric, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

TS = TIMESTAMP(timezone=True)
RUN_STATES = ("queued", "running", "passed", "failed", "error", "cancelled")
ENVIRONMENTS = ("practice", "development", "staging", "production")
FIX_STATES = ("drafting", "checking", "ready", "approved", "open", "merged", "done", "rejected", "failed")
TRIGGERS = ("CI/CD", "Scheduled", "Dashboard", "Tool UI")


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    type_annotation_map = {datetime: TS, dict: JSONB}


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (CheckConstraint(_in("environment", ENVIRONMENTS), name="ck_targets_environment"),
                      CheckConstraint("max_runs_per_hour BETWEEN 1 AND 1000 AND max_requests_per_second BETWEEN 1 AND 150", name="ck_targets_limits"))
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(30))
    base_url: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(50))
    product: Mapped[str] = mapped_column(String(100), server_default="")  # targets of one product are versions of each other
    approved: Mapped[bool] = mapped_column(default=False, server_default="false")
    changed_at: Mapped[datetime | None]  # when the address or model changed. Earlier runs tested something else
    max_runs_per_hour: Mapped[int] = mapped_column(server_default="60")
    max_requests_per_second: Mapped[int] = mapped_column(server_default="40")
    environment: Mapped[str] = mapped_column(String(20), server_default="practice")


class Run(Base):
    """A run is also the queue entry, so history and queue cannot disagree."""
    __tablename__ = "runs"
    __table_args__ = (
        CheckConstraint(_in("status", RUN_STATES), name="ck_runs_status"),
        CheckConstraint(_in("trigger", TRIGGERS), name="ck_runs_trigger"),
        CheckConstraint("category IN ('eval', 'security')", name="ck_runs_category"),
        CheckConstraint("review IN ('', 'accepted', 'rejected') AND (review = '' OR reviewed_by <> '')", name="ck_runs_review"),
        Index("ix_runs_queue", "status", "id"),
        Index("ix_runs_target_created", "target_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    tool: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(10))
    trigger: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(12), server_default="queued")
    params: Mapped[dict] = mapped_column(server_default="{}")
    summary: Mapped[dict] = mapped_column(server_default="{}")
    progress: Mapped[str] = mapped_column(Text, server_default="")
    error: Mapped[str] = mapped_column(Text, server_default="")
    tool_version: Mapped[str] = mapped_column(String(60), server_default="")
    dataset_version: Mapped[str] = mapped_column(String(80), server_default="")
    target_version: Mapped[str] = mapped_column(String(50), server_default="")
    model_version: Mapped[str] = mapped_column(String(150), server_default="")
    timeout_s: Mapped[int]
    memory_mb: Mapped[int]
    attempts: Mapped[int] = mapped_column(server_default="0")
    max_attempts: Mapped[int]
    cancel_requested: Mapped[bool] = mapped_column(server_default="false")
    worker_id: Mapped[str | None] = mapped_column(String(80))
    lease_until: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    requested_by: Mapped[str] = mapped_column(String(100), server_default="")
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    review: Mapped[str] = mapped_column(String(10), server_default="")
    reviewed_by: Mapped[str] = mapped_column(String(100), server_default="")
    review_note: Mapped[str] = mapped_column(Text, server_default="")
    reviewed_at: Mapped[datetime | None]
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("schedules.id"))
    model_key_hash: Mapped[str] = mapped_column(String(64), server_default="")  # opens the gateway while this attempt runs
    model_key = ""  # the key itself, only in the memory of the worker that claimed the run


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Result(Base):
    __tablename__ = "results"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    case_id: Mapped[str] = mapped_column(String(200))
    passed: Mapped[bool]
    detail: Mapped[dict]
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"))


class Activity(Base):
    __tablename__ = "activity"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[dict] = mapped_column(server_default="{}")
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"))


class ActivityUnsent(Base):
    """Entries that the other system does not have yet. A trigger fills it, see stream.py."""
    __tablename__ = "activity_unsent"
    activity_id: Mapped[int] = mapped_column(ForeignKey("activity.id"), primary_key=True, autoincrement=False)


class LogStream(Base):
    __tablename__ = "log_stream"
    __table_args__ = (CheckConstraint("id = 1", name="ck_log_stream_one"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    sent_at: Mapped[datetime | None]
    failing_since: Mapped[datetime | None]
    next_at: Mapped[datetime] = mapped_column(server_default=func.now())
    tries: Mapped[int] = mapped_column(server_default="0")
    size: Mapped[int] = mapped_column(server_default="500")  # entries in one part
    error: Mapped[str] = mapped_column(Text, server_default="")


SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATES = ("New", "Confirmed", "Assigned", "Fixed", "Retested", "Closed", "Risk accepted")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("target_id", "key", name="uq_findings_target_key"),
        CheckConstraint(_in("severity", SEVERITIES), name="ck_findings_severity"),
        CheckConstraint(_in("status", FINDING_STATES), name="ck_findings_status"),
        CheckConstraint("status <> 'Risk accepted' OR (risk_owner <> '' AND risk_reason <> '' AND risk_expires IS NOT NULL)",
                        name="ck_findings_risk"),
        CheckConstraint("status <> 'Retested' OR retest_run_id IS NOT NULL", name="ck_findings_retest"),
        Index("ix_findings_status", "project_id", "status", "severity"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    key: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(30))
    severity: Mapped[str] = mapped_column(String(10))
    severity_reason: Mapped[str] = mapped_column(Text, server_default="")
    rated_by: Mapped[str] = mapped_column(String(100), server_default="")  # a person who set the severity. Tools do not change it afterwards
    location: Mapped[str] = mapped_column(String(400), server_default="")
    refs: Mapped[dict] = mapped_column(server_default="{}")
    status: Mapped[str] = mapped_column(String(15), server_default="New")
    resolution: Mapped[str] = mapped_column(String(20), server_default="")
    owner: Mapped[str] = mapped_column(String(100))
    due_at: Mapped[datetime]
    risk_owner: Mapped[str] = mapped_column(String(100), server_default="")
    risk_reason: Mapped[str] = mapped_column(Text, server_default="")
    risk_expires: Mapped[datetime | None]
    retest_run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class FindingSource(Base):
    """Every result that reported the finding, so merging never hides a tool."""
    __tablename__ = "finding_sources"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    result_id: Mapped[int] = mapped_column(ForeignKey("results.id"))
    tool: Mapped[str] = mapped_column(String(40))
    rule: Mapped[str] = mapped_column(String(200))


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor: Mapped[str] = mapped_column(String(100))
    from_status: Mapped[str] = mapped_column(String(15))
    to_status: Mapped[str] = mapped_column(String(15))
    note: Mapped[str] = mapped_column(Text, server_default="")
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))


class Baseline(Base):
    """Approved reference run. The newest row for a target, tool and dataset applies."""
    __tablename__ = "baselines"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"))
    approved_by: Mapped[str] = mapped_column(String(100))
    note: Mapped[str] = mapped_column(Text, server_default="")
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class RegressionCase(Base):
    """A failed result a reviewer turned into a permanent test."""
    __tablename__ = "regression_cases"
    __table_args__ = (UniqueConstraint("project_id", "case_id", name="uq_regression_cases"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    suite: Mapped[str] = mapped_column(String(20))
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    case_id: Mapped[str] = mapped_column(String(100))
    product: Mapped[str] = mapped_column(String(100), server_default="")  # of the agent that failed, as it was then
    spec: Mapped[dict]
    result_id: Mapped[int] = mapped_column(ForeignKey("results.id"))
    created_by: Mapped[str] = mapped_column(String(100))
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class Suite(Base):
    """One version of the tests a team wrote for its own product. The newest approved version applies. Built-in suites fit only the practice agent."""
    __tablename__ = "suites"
    __table_args__ = (CheckConstraint("kind IN ('quality', 'security', 'conversations', 'attacks', 'answers')", name="ck_suites_kind"), UniqueConstraint("project_id", "product", "kind", "version", name="uq_suites_version"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    product: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(20))
    version: Mapped[int]
    cases: Mapped[list] = mapped_column(JSONB)
    note: Mapped[str] = mapped_column(Text, server_default="")
    created_by: Mapped[str] = mapped_column(String(100))
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[str] = mapped_column(String(100), server_default="")
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class RetiredCase(Base):
    """A regression test that is no longer asked. The test itself stays readable."""
    __tablename__ = "retired_cases"
    regression_id: Mapped[int] = mapped_column(ForeignKey("regression_cases.id"), primary_key=True)
    reason: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(100))
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class EvidenceRemoved(Base):
    """A file that was removed after its time, see prune.py. Its record and hash stay in `evidence`."""
    __tablename__ = "evidence_removed"
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), primary_key=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class Label(Base):
    __tablename__ = "labels"
    __table_args__ = (CheckConstraint("verdict IN ('correct', 'incorrect', 'unsure')", name="ck_labels_verdict"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    result_id: Mapped[int] = mapped_column(ForeignKey("results.id"), index=True)
    verdict: Mapped[str] = mapped_column(String(10))
    note: Mapped[str] = mapped_column(Text, server_default="")
    actor: Mapped[str] = mapped_column(String(100))
    at: Mapped[datetime] = mapped_column(server_default=func.now())


ROLES = ("auditor", "tester", "reviewer", "admin")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('admin', 'reviewer', 'tester', 'auditor')", name="ck_users_role"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    subject: Mapped[str] = mapped_column(String(300), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(10))
    disabled: Mapped[bool] = mapped_column(server_default="false")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class SignIn(Base):
    """A signed-in browser. Only a hash is stored, so a copy of the database cannot be used to sign in."""
    __tablename__ = "sessions"
    hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    expires_at: Mapped[datetime]


class Login(Base):
    """A sign-in that was started and not finished."""
    __tablename__ = "logins"
    hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(64))
    verifier: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[datetime]


class Member(Base):
    __tablename__ = "members"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), primary_key=True)


class ApiToken(Base):
    """For CI. Works like a tester of one project."""
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    created_by: Mapped[str] = mapped_column(String(100))
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    revoked: Mapped[bool] = mapped_column(server_default="false")


class Schedule(Base):
    """Daily, or weekly when a weekday is set (0 is Monday). Times are UTC."""
    __tablename__ = "schedules"
    __table_args__ = (CheckConstraint("hour BETWEEN 0 AND 23 AND minute BETWEEN 0 AND 59 AND (weekday IS NULL OR weekday BETWEEN 0 AND 6)", name="ck_schedules_time"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    tool: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict] = mapped_column(server_default="{}")
    weekday: Mapped[int | None]
    hour: Mapped[int]
    minute: Mapped[int]
    enabled: Mapped[bool] = mapped_column(server_default="true")
    next_at: Mapped[datetime]
    created_by: Mapped[str] = mapped_column(String(100))
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[str] = mapped_column(String(100), server_default="")  # its runs count as evidence, so a second person has to agree


class MissedRun(Base):
    __tablename__ = "missed_runs"
    __table_args__ = (UniqueConstraint("schedule_id", "due_at", name="uq_missed_runs"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    schedule_id: Mapped[int] = mapped_column(ForeignKey("schedules.id"), index=True)
    due_at: Mapped[datetime]
    reason: Mapped[str] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class Control(Base):
    """One row. While it says stopped, nothing can be queued or started."""
    __tablename__ = "controls"
    __table_args__ = (CheckConstraint("id = 1", name="ck_controls_one"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    stopped: Mapped[bool]
    reason: Mapped[str] = mapped_column(Text, server_default="")
    actor: Mapped[str] = mapped_column(String(100), server_default="")
    at: Mapped[datetime] = mapped_column(server_default=func.now())


class WorkerSeen(Base):
    __tablename__ = "workers"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    run_id: Mapped[int | None] = mapped_column(BigInteger)
    info: Mapped[dict] = mapped_column(server_default="{}")  # tools and connections, see report.py


class Outbox(Base):
    """Messages for other systems. `unknown` means it may have arrived, so it is never sent again by itself."""
    __tablename__ = "outbox"
    __table_args__ = (CheckConstraint("channel IN ('slack', 'email', 'jira', 'github', 'webhook')", name="ck_outbox_channel"),
                      CheckConstraint("state IN ('waiting', 'sending', 'sent', 'failed', 'unknown')", name="ck_outbox_state"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"))
    channel: Mapped[str] = mapped_column(String(10))
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"))
    state: Mapped[str] = mapped_column(String(10), server_default="waiting")
    attempts: Mapped[int] = mapped_column(server_default="0")
    next_at: Mapped[datetime] = mapped_column(server_default=func.now())
    error: Mapped[str] = mapped_column(Text, server_default="")
    link: Mapped[str] = mapped_column(Text, server_default="")
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Decoy(Base):
    """A planted key that opens nothing. Whoever uses it found it where no key should be."""
    __tablename__ = "decoys"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str] = mapped_column(String(100))
    place: Mapped[str] = mapped_column(String(100))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    retired_at: Mapped[datetime | None]


class Alarm(Base):
    __tablename__ = "alarms"
    __table_args__ = (CheckConstraint("kind IN ('decoy', 'sandbox', 'sign-in')", name="ck_alarms_kind"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    decoy_id: Mapped[int | None] = mapped_column(ForeignKey("decoys.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[dict] = mapped_column(server_default="{}")
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    told_at: Mapped[datetime | None]
    sent_to: Mapped[int] = mapped_column(server_default="0")  # to how many connections. 0 means that none is set up
    seen_at: Mapped[datetime | None]
    seen_by: Mapped[str] = mapped_column(String(100), server_default="")
    seen_note: Mapped[str] = mapped_column(Text, server_default="")


class Fix(Base):
    """A suggested change for one finding, see fixes.py. `first` and `last` are lines of the file, `sha256` is of the file it was written for."""
    __tablename__ = "fixes"
    __table_args__ = (CheckConstraint(_in("state", FIX_STATES), name="ck_fixes_state"), CheckConstraint("source IN ('rule', 'model', 'person')", name="ck_fixes_source"),
                      CheckConstraint("state NOT IN ('approved', 'open', 'merged', 'done') OR decided_by <> ''", name="ck_fixes_approved"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    state: Mapped[str] = mapped_column(String(10))
    source: Mapped[str] = mapped_column(String(10))
    file: Mapped[str] = mapped_column(String(400), server_default="")
    first: Mapped[int] = mapped_column(server_default="0")
    last: Mapped[int] = mapped_column(server_default="0")
    old: Mapped[str] = mapped_column(Text, server_default="")
    new: Mapped[str] = mapped_column(Text, server_default="")
    why: Mapped[str] = mapped_column(Text, server_default="")
    sha256: Mapped[str] = mapped_column(String(64), server_default="")
    note: Mapped[str] = mapped_column(Text, server_default="")
    draft_run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    check_run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    retest_run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    number: Mapped[int] = mapped_column(server_default="0")  # of the pull request
    link: Mapped[str] = mapped_column(String(500), server_default="")
    commit: Mapped[str] = mapped_column(String(40), server_default="")
    tries: Mapped[int] = mapped_column(server_default="0")
    created_by: Mapped[str] = mapped_column(String(100))
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    decided_by: Mapped[str] = mapped_column(String(100), server_default="")
    decided_at: Mapped[datetime | None]
    next_at: Mapped[datetime] = mapped_column(server_default=func.now())


RUN_LIMIT = "run limit: "  # the gateway writes it as a reason, and the worker ends the run


class ModelCall(Base):
    """One request to the model server, with everything needed to explain its delay and its price."""
    __tablename__ = "model_calls"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    source: Mapped[str] = mapped_column(String(30))
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id"))
    model: Mapped[str] = mapped_column(String(100))
    status: Mapped[int]
    reason: Mapped[str] = mapped_column(String(40), server_default="")
    tries: Mapped[int]
    waited_ms: Mapped[int]
    delay_ms: Mapped[int]
    tokens_in: Mapped[int] = mapped_column(server_default="0")
    tokens_out: Mapped[int] = mapped_column(server_default="0")
    cost: Mapped[float] = mapped_column(Numeric(12, 6), server_default="0")
