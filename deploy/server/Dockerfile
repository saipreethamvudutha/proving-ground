# One image for the API, worker, gateway and official viewers. Vulnerable practice targets are never part of it.
FROM docker.io/library/node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web ./
RUN npm run build
WORKDIR /app/tools/promptfoo
COPY tools/promptfoo ./
RUN npm ci --no-audit --no-fund --omit=dev
WORKDIR /app/tools/mcp-inspector
COPY tools/mcp-inspector ./
RUN npm ci --no-audit --no-fund --omit=dev

FROM docker.io/library/docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS engine

FROM docker.io/library/python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS app
# Debian keeps only the newest package versions, so these follow the pinned base image and are not pinned themselves.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git libatomic1 libmagic1 libstdc++6 unzip && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home pg && install -d -o pg -g pg /data /data/tools /data/evidence /app /app/data
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=engine /usr/local/bin/docker /usr/local/bin/docker
WORKDIR /app
COPY server/requirements.txt server/
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes --no-deps -r server/requirements.txt
COPY . .
COPY --from=node /app/web/dist web/dist
COPY --from=node /app/tools/promptfoo/node_modules tools/promptfoo/node_modules
COPY --from=node /app/tools/mcp-inspector/node_modules tools/mcp-inspector/node_modules
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHON=/usr/local/bin/python PG_TOOLS_DIR=/data/tools PG_EVIDENCE_DIR=/data/evidence
USER pg
WORKDIR /app/server
CMD ["python", "-m", "pg", "api"]
