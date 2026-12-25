#!/usr/bin/env bash
# Runs the server tests on Linux, inside the server image and with a database of its own that is thrown away.
# Build the image first, see scripts/check_server.py. More words are passed on to pytest.
# With --engine it only runs the sandbox tests, with the container engine that the other way leaves out.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -s)" in MINGW*|MSYS*) export DOCKER_HOST=${DOCKER_HOST:-npipe:////./pipe/docker_engine} MSYS_NO_PATHCONV=1; HERE=$(pwd -W) ;; *) HERE=$PWD ;; esac
NAME=pg-linux-check
DB=$(sed -n 's/^ *image: *\(.*postgres.*\)/\1/p' deploy/compose.yml)
clean() { docker rm -f "$NAME-db" "$NAME" >/dev/null 2>&1 || true; docker network rm "$NAME" >/dev/null 2>&1 || true; }
clean; trap clean EXIT
MORE=()
if [ "${1:-}" = --engine ]; then
  shift
  SOCKET=${PG_ENGINE_SOCKET:-/var/run/docker.sock} BUILD=docker
  if [[ "$(docker version 2>/dev/null)" == *[Pp]odman* ]]; then
    BUILD=podman SOCKET=${PG_ENGINE_SOCKET:-$(podman info --format '{{.Host.RemoteSocket.Path}}')}
  fi
  $BUILD build -q -t localhost/pg-sandbox-test:1 -f tools/sandbox/Dockerfile.test tools/sandbox >/dev/null
  MORE=(--security-opt label=disable --group-add "${PG_ENGINE_GROUP:-0}" -v "${SOCKET#unix://}:/run/engine.sock"
        -e DOCKER_HOST=unix:///run/engine.sock -e PG_NEED_ENGINE=1 -e PG_SANDBOX_TEST_READY=1)
  set -- tests/test_sandbox.py -rs "$@"
fi
docker network create --internal "$NAME" >/dev/null
docker run -d --name "$NAME-db" --network "$NAME" --network-alias db --tmpfs /var/lib/postgresql/data --memory 768m \
  -e POSTGRES_USER=pg -e POSTGRES_DB=pg -e POSTGRES_PASSWORD=throwaway "$DB" >/dev/null
for _ in $(seq 60); do docker exec "$NAME-db" psql -h 127.0.0.1 -U pg -d pg -c "SELECT 1" >/dev/null 2>&1 && break; sleep 0.5; done
docker run --rm --init --name "$NAME" --network "$NAME" --memory 3g --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$HERE/targets:/app/targets:ro" --security-opt label=disable `# the image leaves the vulnerable practice targets out` \
  ${MORE[@]+"${MORE[@]}"} -e PG_DATABASE_URL=postgresql+psycopg://pg:throwaway@db:5432/pg "localhost/proving-ground:${PG_VERSION:-0.1.0}" \
  python -m pytest -q -n 4 -p no:cacheprovider "$@"
