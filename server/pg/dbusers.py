"""python -m pg.dbusers: gives the database users of the API, the worker and the gateway their passwords.

Runs as the owner of the database, after the migrations. The passwords come from PG_DB_API_PASSWORD, PG_DB_WORKER_PASSWORD and
PG_DB_GATEWAY_PASSWORD. Only a hash leaves this process, so no password can appear in a log of the database.
"""
from sqlalchemy import text
from sqlalchemy.engine import make_url

from .config import settings

SERVICES = ("api", "worker", "gateway")


def password(service: str) -> str:
    return getattr(settings, f"db_{service}_password")


def address(service: str) -> str:
    """Where this service signs in. Without a password of its own it stays the address that was given."""
    if not (secret := password(service)):
        return settings.database_url
    return make_url(settings.database_url).set(username=f"proving_ground_{service}", password=secret).render_as_string(hide_password=False)


def main() -> None:
    from .db import engine
    done = []
    with engine.begin() as c:
        c.execute(text("SELECT pg_advisory_xact_lock(7204)"))
        for service in SERVICES:
            if secret := password(service):
                name = f"proving_ground_{service}"
                hashed = c.connection.driver_connection.pgconn.encrypt_password(secret.encode(), name.encode(), b"scram-sha-256").decode()
                c.exec_driver_sql(f"ALTER ROLE {name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD '{hashed}'")
                done.append(service)
    print("database users that can sign in:", ", ".join(done) or "none, because no passwords are set. Run scripts/init_env.py")


if __name__ == "__main__":
    main()
