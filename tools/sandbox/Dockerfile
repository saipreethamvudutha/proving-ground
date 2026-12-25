# One image for each tool. Everything a tool needs is inside, because its container has no network and no mounts.
# Built by scripts/install_tools.sh, never published: the Semgrep rules may only be used, not passed on.
FROM docker.io/library/python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
COPY tools/sandbox/shim.py /shim.py
HEALTHCHECK NONE

FROM base AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git
WORKDIR /get

FROM fetch AS gitleaks-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
 && echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  a" | sha256sum -c - && tar -xzf a gitleaks
FROM base AS gitleaks
COPY --from=gitleaks-files /get/gitleaks /usr/local/bin/gitleaks
USER 10001

FROM fetch AS syft-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz \
 && echo "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8  a" | sha256sum -c - && tar -xzf a syft
FROM base AS syft
COPY --from=syft-files /get/syft /usr/local/bin/syft
USER 10001

FROM fetch AS semgrep-rules
COPY tools/semgrep-rules.commit .
RUN git init -q r && git -C r fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$(cat semgrep-rules.commit)" && git -C r checkout -q FETCH_HEAD && rm -rf r/.git
FROM base AS semgrep
COPY tools/requirements/semgrep.txt /req.txt
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes --no-deps -r /req.txt
COPY --from=semgrep-rules /get/r /rules
USER 10001
