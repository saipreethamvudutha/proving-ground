#!/usr/bin/env bash
# One command: checks what is missing, installs it into this folder, and starts everything on this machine only.
#   bash scripts/start.sh            a few tools to begin with
#   bash scripts/start.sh --all      all tools (many GB, and it takes a while)
#   bash scripts/start.sh --prepare  the same without starting the platform. It can come before or after --all
# Safe to run again: a step that is still up to date is skipped. Nothing outside this folder is changed, except for
# container images, two groups of containers (pg and pg-targets), and the model in Ollama.
set -euo pipefail
cd "$(dirname "$0")/.."
FIRST=(gitleaks trivy feeds semgrep promptfoo schemathesis) ALL=0 GO=1
for a in "$@"; do case $a in --all) ALL=1 ;; --prepare) GO=0 ;; *) sed -n '2,7s/^# *//p' "$0"; exit 1 ;; esac; done
say() { printf '\n== %s\n' "$*"; }
missing=()
need() { command -v "$1" >/dev/null 2>&1 || missing+=("$2"); }

if [ $GO = 1 ] && curl -fs -m 5 -o /dev/null http://127.0.0.1:8100/api/health 2>/dev/null; then
  say "It is already running: http://127.0.0.1:8100"; echo "To update it, stop it with Ctrl+C first, then run this again"; exit 0
fi
say "Looking at what this machine has"
WINDOWS=0; case "$(uname -s)" in MINGW*|MSYS*) WINDOWS=1; export DOCKER_HOST=${DOCKER_HOST:-npipe:////./pipe/docker_engine} ;; esac
PY=.venv/bin/python; [ $WINDOWS = 1 ] && PY=.venv/Scripts/python.exe
BASE=""
for p in python3.12 python3 python; do
  [ "$("$p" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null | tr -d '\r')" = 3.12 ] && { BASE=$p; break; }
done
[ -n "$BASE" ] || [ -x "$PY" ] || missing+=("Python 3.12 (python.org)")
need node "Node 24 (nodejs.org)"; need git "Git (git-scm.com)"; need curl curl; need docker "Docker, or Podman with the docker command (podman.io)"
if [ ${#missing[@]} -gt 0 ]; then echo "Please install first:"; printf '  - %s\n' "${missing[@]}"; exit 1; fi
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 24 ] || { echo "Node $(node -v) is too old. Version 24 is needed"; exit 1; }
docker version >/dev/null 2>&1 || { echo "The container engine does not answer. Start Docker or Podman, then try again"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose is missing. Install it, then try again"; exit 1; }
free=$(($(df -Pk . | awk 'NR==2 {print $4}') / 1048576)); [ "$free" -ge 15 ] || echo "note: only $free GB are free here. The first tools need about 15 GB, all of them more"

done_file=.tools/started; mkdir -p "$done_file"
# Runs a step when its files changed since the last time it worked.
step() { # name files -- command...
  local name=$1 files=() now; shift
  while [ "$1" != -- ]; do files+=("$1"); shift; done; shift
  now=$(cat "${files[@]}" | sha256sum | cut -d' ' -f1)
  [ "$(cat "$done_file/$name" 2>/dev/null)" = "$now" ] && { echo "$name: up to date"; return 0; }
  say "$name"; "$@" && echo "$now" > "$done_file/$name"
}

"$PY" -m pip --version >/dev/null 2>&1 || { say "Python environment"; [ -n "$BASE" ] || { echo "Please install Python 3.12"; exit 1; }; "$BASE" -m venv .venv; rm -f "$done_file/packages"; }
step packages server/requirements.txt -- "$PY" -m pip install -q --disable-pip-version-check --require-hashes --no-deps -r server/requirements.txt
"$PY" scripts/init_env.py
"$PY" scripts/make_holdout.py
[ -d data/samples/shop ] || rm -f "$done_file/samples"
step samples scripts/make_samples.py -- "$PY" scripts/make_samples.py

models=$(sed -n 's/^PG_\(VISION_\)\{0,1\}MODEL=//p' .env | tr -d '\r')  # the second one reads images for the practice agent
if ! command -v ollama >/dev/null 2>&1; then
  echo "note: Ollama is not installed, so tests that need a model will end as errors. Scans of code work. See ollama.com"
elif ! ollama list >/dev/null 2>&1; then
  echo "note: Ollama does not answer. Start it before you test an agent"
else
  for model in $models; do
    ollama show "$model" >/dev/null 2>&1 || { say "Model $model"; ollama pull "$model"; }
  done
fi

pins=(scripts/install_tools.sh tools/requirements/*.txt tools/*/package-lock.json tools/*.commit tools/nuclei/*.commit tools/sandbox/*)
[ -n "$(docker images -q 'localhost/pg-tool-*' 2>/dev/null)" ] || rm -f "$done_file/first-tools" "$done_file/all-tools"
partly() { echo "note: some tools were not installed completely, see the lines above. The page System and the page of each tool show what works"; }
if [ $ALL = 1 ] || [ -f "$done_file/all-tools" ]; then step all-tools "${pins[@]}" -- bash scripts/install_tools.sh || partly
else step first-tools "${pins[@]}" -- bash scripts/install_tools.sh "${FIRST[@]}" || partly; fi
date +%G-%V > "$done_file/week"  # new vulnerabilities are published every day. Once a week is enough for a practice machine
step vulnerability-data "$done_file/week" -- bash scripts/install_tools.sh trivy feeds || partly
web() { (cd web && npm ci --no-audit --no-fund --silent && npm run build); }
[ -f web/dist/index.html ] || rm -f "$done_file/web"
mapfile -t pages < <(find web/src web/public web/index.html web/package-lock.json web/*.ts web/tsconfig.json -type f | sort)
step web "${pages[@]}" -- web

say "Database"
docker compose --env-file .env -f deploy/compose.yml up -d --wait
say "Practice targets (vulnerable on purpose, reachable from this machine only)"
if [[ "$(docker version 2>/dev/null)" == *[Pp]odman* ]]; then  # its Compose can not build
  sed -n 's#.*image: \(localhost/pg-[a-z]*:[0-9.]*\).*#\1#p' targets/compose.yml | sort -u | while read -r image; do
    folder=targets/$(sed 's#localhost/pg-\([a-z]*\):.*#\1#' <<< "$image")
    docker image inspect "$image" >/dev/null 2>&1 || podman build -q -t "$image" "$folder"
  done
  docker compose --env-file .env -f targets/compose.yml up -d --no-build
else
  docker compose --env-file .env -f targets/compose.yml up -d --build
fi
say "Tables and practice data"
export PYTHONUTF8=1
PYTHON=$PWD/$PY
cd server
"$PYTHON" -m alembic upgrade head
"$PYTHON" -m pg.seed
[ $GO = 1 ] || { say "Ready. Start it with: bash scripts/start.sh"; exit 0; }
say "Starting. Open http://127.0.0.1:8100 and stop with Ctrl+C"
exec "$PYTHON" -m pg up
