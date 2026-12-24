from datetime import datetime
from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

TS = TIMESTAMP(timezone=True)
RUN_STATES = ("queued", "running", "passed", "failed", "error", "cancelled")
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
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(30))
    base_url: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(50))
    approved: Mapped[bool] = mapped_column(default=False, server_default="false")


class Run(Base):
    """A run is also the queue entry, so history and queue cannot disagree."""
    __tablename__ = "runs"
    __table_args__ = (
        CheckConstraint(_in("status", RUN_STATES), name="ck_runs_status"),
        CheckConstraint(_in("trigger", TRIGGERS), name="ck_runs_trigger"),
        CheckConstraint("category IN ('eval', 'security')", name="ck_runs_category"),
        Index("ix_runs_queue", "status", "id"),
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
