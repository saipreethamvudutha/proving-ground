"""Create .env with a random database password. Never overwrites an existing file."""
import secrets
from pathlib import Path

path = Path(__file__).resolve().parents[1] / ".env"
password = secrets.token_urlsafe(24)
try:
    with path.open("x") as f:
        f.write(f"PG_DB_PASSWORD={password}\nPG_DATABASE_URL=postgresql+psycopg://pg:{password}@127.0.0.1:55432/pg\n")
    print("created .env")
except FileExistsError:
    print(".env already exists, left unchanged")
