"""Add missing settings to .env. Existing values are never changed."""
import secrets
from pathlib import Path

path = Path(__file__).resolve().parents[1] / ".env"
have = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line) if path.exists() else {}
password = have.get("PG_DB_PASSWORD") or secrets.token_urlsafe(24)
wanted = {
    "PG_DB_PASSWORD": password,
    "PG_DATABASE_URL": f"postgresql+psycopg://pg:{password}@127.0.0.1:55432/pg",
    "PG_RELAY_TOKEN": secrets.token_urlsafe(24),
    "PG_MODEL": "ibm/granite4:tiny-h",
}
added = {k: v for k, v in wanted.items() if k not in have}
with path.open("a", newline="\n") as f:
    f.writelines(f"{k}={v}\n" for k, v in added.items())
print("added:", ", ".join(added) or "nothing")
