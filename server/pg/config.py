from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PG_", env_file=ROOT / ".env", extra="ignore")
    # No default: the password lives only in .env, which git ignores.
    database_url: str
    evidence_dir: Path = ROOT / "evidence"
    tools_dir: Path = ROOT / ".tools"
    port: int = 8100
    lease_seconds: int = 30
    max_attempts: int = 2
    default_timeout_s: int = 900
    default_memory_mb: int = 3072
    default_owner: str = "Project owner"
    max_evidence_mb: int = 100
    max_work_mb: int = 1024
    model: str = ""
    model_url: str = "http://127.0.0.1:11434"
    trace_url: str = "http://127.0.0.1:15606"  # empty switches tracing off
    trace_salt: str = "main"  # keeps trace ids of two databases apart


def read_env() -> dict[str, str]:
    lines = (ROOT / ".env").read_text("utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


settings = Settings()
