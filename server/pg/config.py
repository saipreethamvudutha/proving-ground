from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PG_", env_file=ROOT / ".env", extra="ignore")
    # No default: the password lives only in .env, which git ignores.
    database_url: str
    evidence_dir: Path = ROOT / "evidence"
    tools_dir: Path = ROOT / ".tools"
    lease_seconds: int = 30
    max_attempts: int = 2
    default_timeout_s: int = 900
    default_memory_mb: int = 3072


settings = Settings()
