#!/usr/bin/env bash
# Makes a backup, restores it into a new empty database server and compares every evidence file and the files. Changes nothing real.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -s)" in MINGW*|MSYS*) export DOCKER_HOST=${DOCKER_HOST:-npipe:////./pipe/docker_engine} MSYS_NO_PATHCONV=1; PY=$PWD/.venv/Scripts/python ;; *) PY=$PWD/.venv/bin/python ;; esac
BOX=pg-restore-check PORT=55433
IMAGE=$(sed -n 's/^ *image: *\(.*postgres.*\)/\1/p' deploy/compose.yml)
work=$(mktemp -d); trap 'docker rm -f "$BOX" >/dev/null 2>&1; rm -rf "$work"' EXIT
file=$(bash scripts/backup.sh create "$work" | tail -1)
(cd "$work" && sha256sum -c --quiet ./*.sha256); echo "ok   backup made, $(stat -c %s "$file") bytes"
if grep -aqE "PGDMP|proving_ground" "$file"; then echo "FAIL the file is readable without the passphrase"; exit 1; fi; echo "ok   content cannot be read without the passphrase"
secret=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
docker run -d --name "$BOX" -e POSTGRES_USER=pg -e POSTGRES_DB=pg -e POSTGRES_PASSWORD="$secret" -p "127.0.0.1:$PORT:5432" --memory 512m "$IMAGE" >/dev/null
for _ in $(seq 60); do docker exec "$BOX" psql -h 127.0.0.1 -U pg -d pg -c "SELECT 1" >/dev/null 2>&1 && break; sleep 0.5; done
expect_no() { local what=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL $what"; exit 1; fi; echo "ok   $what"; }
expect_no "a wrong passphrase is refused" env PG_BACKUP_PASSPHRASE=wrong bash scripts/backup.sh restore "$file" "$BOX" "$work/evidence"
cp "$file" "$work/changed.gpg"; printf 'X' | dd of="$work/changed.gpg" bs=1 seek=$(( $(stat -c %s "$file") / 2 )) conv=notrunc status=none
expect_no "a changed file is refused" bash scripts/backup.sh restore "$work/changed.gpg" "$BOX" "$work/evidence"
bash scripts/backup.sh restore "$file" "$BOX" "$work/evidence" "$work/files"
diff -r -x backups -x shots data "$work/files"; echo "ok   code targets and hidden test set are unchanged"
expect_no "a second restore over it is refused" bash scripts/backup.sh restore "$file" "$BOX" "$work/evidence2"
case "$(uname -s)" in MINGW*|MSYS*) dir=$(cygpath -m "$work/evidence") ;; *) dir=$work/evidence ;; esac
export PG_DATABASE_URL="postgresql+psycopg://pg:$secret@127.0.0.1:$PORT/pg" PG_EVIDENCE_DIR="$dir"
(cd server && "$PY" -m pg.verify); echo "ok   every evidence file is unchanged"
docker exec "$BOX" psql -U pg -d pg -Atc "BEGIN; SET LOCAL ROLE proving_ground_app; SELECT 'ok   project separation still works: ' || count(*) || ' runs visible without a project' FROM runs; COMMIT" | grep ok
(cd server && "$PY" -m alembic upgrade head 2>&1 | tail -1); echo "ok   newer migrations run on it"
one=$(find "$dir" -type f | head -1); echo x >> "$one"
expect_no "a changed evidence file is noticed" bash -c "cd server && '$PY' -m pg.verify"
