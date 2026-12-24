"""Add missing settings to .env. Existing values are never changed.

With --server it fills the empty random values of deploy/server/server.env instead, and creates that file when needed."""
import os
import re
import secrets
import sys
from pathlib import Path

if sys.argv[1:] == ["--server"]:
    folder = Path(__file__).resolve().parents[1] / "deploy/server"
    file, made = folder / "server.env", []
    text = (file if file.exists() else folder / "server.env.example").read_text("utf-8")
    for name in ("PG_DB_PASSWORD", "PG_BACKUP_PASSPHRASE", "PG_VIEWER_TOKEN"):
        text, n = re.subn(rf"^{name}=$", lambda _: f"{name}=k1{secrets.token_urlsafe(32)}", text, flags=re.M)
        made += [name] * n
    with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("filled in:", ", ".join(made) or "nothing")
    sys.exit()

path = Path(__file__).resolve().parents[1] / ".env"
have = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line) if path.exists() else {}
password = have.get("PG_DB_PASSWORD") or secrets.token_urlsafe(24)
wanted = {
    "PG_DB_PASSWORD": password,
    "PG_DATABASE_URL": f"postgresql+psycopg://pg:{password}@127.0.0.1:55432/pg",
    "PG_RELAY_TOKEN": secrets.token_urlsafe(24),
    "PG_MODEL": "ibm/granite4:tiny-h",
    "PG_BACKUP_PASSPHRASE": secrets.token_urlsafe(32),  # keep a copy outside this machine
    # For the practice sign-on server. Sign-on itself is switched on with PG_OIDC_ISSUER.
    "PG_OIDC_CLIENT_SECRET": secrets.token_urlsafe(24),
    "PG_KEYCLOAK_ADMIN_PASSWORD": secrets.token_urlsafe(24),
    "PG_PRACTICE_PASSWORD": secrets.token_urlsafe(16),
}
added = {k: v for k, v in wanted.items() if k not in have}
with path.open("a", newline="\n") as f:
    f.writelines(f"{k}={v}\n" for k, v in added.items())
print("added:", ", ".join(added) or "nothing")
