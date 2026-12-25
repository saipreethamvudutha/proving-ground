#!/usr/bin/env bash
# Saves the database, all evidence and the files (code targets, hidden test set) into one encrypted file, and restores it.
#   backup.sh create FOLDER                 writes FOLDER/pg-<time>.tar.gpg and its checksum
#   backup.sh restore FILE CONTAINER DIR [FILES]   into an EMPTY database in CONTAINER, evidence into the empty
#                                           folder DIR and the files into the empty folder FILES, or without both
#                                           into the empty volumes PG_EVIDENCE_VOLUME and PG_FILES_VOLUME
# The passphrase is PG_BACKUP_PASSPHRASE in .env. Keep a copy somewhere else: without it a backup is worthless.
# On a server set PG_DB_CONTAINER, PG_EVIDENCE_VOLUME, PG_FILES_VOLUME and PG_ENV_FILE=deploy/server/server.env, see docs/DEPLOY.md.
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
VOLUME=${PG_EVIDENCE_VOLUME:-}
FILES=${PG_FILES_VOLUME:-${VOLUME:+${VOLUME%evidence}files}}  # the same setup has both, so an older command still saves everything
if [ -n "$VOLUME" ]; then for v in "$VOLUME" "$FILES"; do docker volume inspect "$v" >/dev/null 2>&1 || { echo "There is no volume $v" >&2; exit 1; }; done; fi
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
crypt() { gpg --batch --yes --quiet --no-symkey-cache --homedir "$work" --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$PASS"; }
case "${1:-}" in
create)
  out=${2:?folder}; mkdir -p "$out"
  mkdir "$work/in"
  # The database comes first. Evidence is only ever added, so every file it names is still there a moment later.
  docker exec "$DB" pg_dump -U pg -Fc pg > "$work/in/database.dump"
  docker exec "$DB" psql -U pg -d pg -Atc "SELECT version_num FROM alembic_version" > "$work/in/schema"
  if [ -n "$VOLUME" ]; then
    image=$(docker inspect -f '{{.Config.Image}}' "$DB")
    outof() { docker run --rm --network none -v "$1:/from:ro" --entrypoint tar "$image" -C /from -cf - .; }
    outof "$VOLUME" > "$work/in/evidence.tar"; outof "$FILES" > "$work/in/files.tar"
  else
    tar -C "$EVIDENCE" -cf "$work/in/evidence.tar" .
    mkdir -p data; tar -C data --exclude=./backups --exclude=./shots -cf "$work/in/files.tar" .
  fi
  (cd "$work/in" && sha256sum database.dump schema evidence.tar files.tar > SHA256SUMS)
  file=$out/pg-$(date -u +%Y%m%dT%H%M%SZ).tar.gpg
  tar -C "$work/in" -cf - . | crypt --symmetric --cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-count 65011712 -o "$file.part"
  mv "$file.part" "$file"
  (cd "$out" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
  echo "$file" ;;
restore)
  file=${2:?file}; box=${3:?database container}; image=$(docker inspect -f '{{.Config.Image}}' "$box")
  into() { docker run --rm -i --network none -v "$1:/to" --entrypoint sh "$image" -c "$2"; }
  dir="" files=""
  if [ -n "$VOLUME" ]; then
    for v in "$VOLUME" "$FILES"; do [ -z "$(into "$v" 'ls -A /to' </dev/null)" ] || { echo "The volume $v is not empty" >&2; exit 1; }; done
  else dir=${4:?evidence folder}; files=${5:-}; fi
  for d in "$dir" "$files"; do if [ -n "$d" ] && [ -e "$d" ] && [ -n "$(ls -A "$d")" ]; then echo "$d is not empty" >&2; exit 1; fi; done
  n=$(docker exec "$box" psql -U pg -d pg -Atc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = 'public'")
  [ "$n" = 0 ] || { echo "The database in $box is not empty. Nothing was changed" >&2; exit 1; }
  mkdir "$work/in"
  crypt --decrypt "$file" > "$work/all.tar"  # gpg fails here when the file was changed or the passphrase is wrong
  tar -C "$work/in" -xf "$work/all.tar" && rm "$work/all.tar"
  (cd "$work/in" && sha256sum -c --quiet SHA256SUMS)
  # Roles belong to the server and not to one database, so a dump does not hold them. python -m pg.dbusers lets them sign in.
  for role in app api worker gateway; do
    docker exec "$box" psql -U pg -d pg -qc "DO \$\$ BEGIN CREATE ROLE proving_ground_$role NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END \$\$"
  done
  docker exec "$box" psql -U pg -d pg -qc "GRANT proving_ground_app TO proving_ground_api"
  docker exec -i "$box" pg_restore -U pg -d pg --exit-on-error --single-transaction < "$work/in/database.dump"
  if [ -n "$VOLUME" ]; then into "$VOLUME" "tar -C /to -xf -" < "$work/in/evidence.tar"
  else mkdir -p "$dir"; tar -C "$dir" -xf "$work/in/evidence.tar"; fi
  if [ ! -f "$work/in/files.tar" ]; then echo "This older backup holds no code targets and no hidden test set. Copy them back yourself"
  elif [ -n "$VOLUME" ]; then into "$FILES" "tar -C /to -xf -" < "$work/in/files.tar"
  elif [ -n "$files" ]; then mkdir -p "$files"; tar -C "$files" -xf "$work/in/files.tar"
  else echo "Not restored: code targets and hidden test set. Name a folder for them as the last word"; fi
  echo "Restored schema $(cat "$work/in/schema"). Now run: python -m pg.verify" ;;
*) sed -n 2,11p "$0"; exit 1 ;;
esac
