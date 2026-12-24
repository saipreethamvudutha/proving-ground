#!/usr/bin/env bash
# Saves the database and all evidence into one encrypted file, and restores it.
#   backup.sh create FOLDER                 writes FOLDER/pg-<time>.tar.gpg and its checksum
#   backup.sh restore FILE CONTAINER DIR    into an EMPTY database in CONTAINER and an empty folder DIR,
#                                           or into the empty volume PG_EVIDENCE_VOLUME, then without DIR
# The passphrase is PG_BACKUP_PASSPHRASE in .env. Keep a copy somewhere else: without it a backup is worthless.
# On a server set PG_DB_CONTAINER, PG_EVIDENCE_VOLUME and PG_ENV_FILE=deploy/server/server.env, see docs/DEPLOY.md.
# Copy the file to another machine. It is safe to store there because it is encrypted.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
case "$(uname -s)" in MINGW*|MSYS*) export DOCKER_HOST=${DOCKER_HOST:-npipe:////./pipe/docker_engine} MSYS_NO_PATHCONV=1 ;; esac
setting() { sed -n "s/^$1=//p" "${PG_ENV_FILE:-.env}" | tail -1; }
PASS=${PG_BACKUP_PASSPHRASE:-$(setting PG_BACKUP_PASSPHRASE)}
[ -n "$PASS" ] || { echo "PG_BACKUP_PASSPHRASE is missing. Run scripts/init_env.py" >&2; exit 1; }
EVIDENCE=${PG_EVIDENCE_DIR:-$(setting PG_EVIDENCE_DIR)}; EVIDENCE=${EVIDENCE:-evidence}
DB=${PG_DB_CONTAINER:-pg-db-1}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
crypt() { gpg --batch --yes --quiet --no-symkey-cache --homedir "$work" --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$PASS"; }
case "${1:-}" in
create)
  out=${2:?folder}; mkdir -p "$out"
  mkdir "$work/in"
  # The database comes first. Evidence is only ever added, so every file it names is still there a moment later.
  docker exec "$DB" pg_dump -U pg -Fc pg > "$work/in/database.dump"
  docker exec "$DB" psql -U pg -d pg -Atc "SELECT version_num FROM alembic_version" > "$work/in/schema"
  if [ -n "${PG_EVIDENCE_VOLUME:-}" ]; then
    image=$(docker inspect -f '{{.Config.Image}}' "$DB")
    docker run --rm --network none -v "$PG_EVIDENCE_VOLUME:/evidence:ro" --entrypoint tar "$image" -C /evidence -cf - . > "$work/in/evidence.tar"
  else tar -C "$EVIDENCE" -cf "$work/in/evidence.tar" .; fi
  (cd "$work/in" && sha256sum database.dump schema evidence.tar > SHA256SUMS)
  file=$out/pg-$(date -u +%Y%m%dT%H%M%SZ).tar.gpg
  tar -C "$work/in" -cf - . | crypt --symmetric --cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-count 65011712 -o "$file.part"
  mv "$file.part" "$file"
  (cd "$out" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
  echo "$file" ;;
restore)
  file=${2:?file}; box=${3:?database container}; image=$(docker inspect -f '{{.Config.Image}}' "$box")
  into() { docker run --rm -i --network none -v "$PG_EVIDENCE_VOLUME:/evidence" --entrypoint sh "$image" -c "$1"; }
  if [ -n "${PG_EVIDENCE_VOLUME:-}" ]; then
    [ -z "$(into 'ls -A /evidence' </dev/null)" ] || { echo "The volume $PG_EVIDENCE_VOLUME is not empty" >&2; exit 1; }
  else dir=${4:?evidence folder}; fi
  if [ -z "${PG_EVIDENCE_VOLUME:-}" ] && [ -e "$dir" ] && [ -n "$(ls -A "$dir")" ]; then echo "$dir is not empty" >&2; exit 1; fi
  n=$(docker exec "$box" psql -U pg -d pg -Atc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = 'public'")
  [ "$n" = 0 ] || { echo "The database in $box is not empty. Nothing was changed" >&2; exit 1; }
  mkdir "$work/in"
  crypt --decrypt "$file" > "$work/all.tar"  # gpg fails here when the file was changed or the passphrase is wrong
  tar -C "$work/in" -xf "$work/all.tar" && rm "$work/all.tar"
  (cd "$work/in" && sha256sum -c --quiet SHA256SUMS)
  # The role belongs to the server and not to one database, so a dump does not hold it.
  docker exec "$box" psql -U pg -d pg -qc "DO \$\$ BEGIN CREATE ROLE proving_ground_app NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END \$\$"
  docker exec -i "$box" pg_restore -U pg -d pg --exit-on-error --single-transaction < "$work/in/database.dump"
  if [ -n "${PG_EVIDENCE_VOLUME:-}" ]; then into "tar -C /evidence -xf -" < "$work/in/evidence.tar"
  else mkdir -p "$dir"; tar -C "$dir" -xf "$work/in/evidence.tar"; fi
  echo "Restored schema $(cat "$work/in/schema"). Now run: python -m pg.verify" ;;
*) sed -n 2,8p "$0"; exit 1 ;;
esac
