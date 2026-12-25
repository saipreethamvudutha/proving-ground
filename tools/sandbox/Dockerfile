# One image for each tool. Everything a tool needs is inside, because its container has no network and no mounts.
# Built by scripts/install_tools.sh, never published: the Semgrep rules may only be used, not passed on.
FROM docker.io/library/python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
HEALTHCHECK NONE

FROM base AS fetch
RUN printf 'Acquire::Retries "3";\nAcquire::http::Timeout "20";\n' > /etc/apt/apt.conf.d/80patience && apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git
WORKDIR /get

FROM fetch AS gitleaks-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
 && echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  a" | sha256sum -c - && tar -xzf a gitleaks
FROM base AS gitleaks
COPY --from=fetch /etc/apt/apt.conf.d/80patience /etc/apt/apt.conf.d/80patience
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY --from=gitleaks-files /get/gitleaks /usr/local/bin/gitleaks
COPY tools/sandbox/shim.py /shim.py
USER 10001

FROM fetch AS syft-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz \
 && echo "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8  a" | sha256sum -c - && tar -xzf a syft
FROM base AS syft
COPY --from=syft-files /get/syft /usr/local/bin/syft
COPY tools/sandbox/shim.py /shim.py
USER 10001

FROM fetch AS semgrep-rules
COPY tools/semgrep-rules.commit .
RUN git init -q r && git -C r fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$(cat semgrep-rules.commit)" && git -C r checkout -q FETCH_HEAD && rm -rf r/.git

# A tool from PyPI. TOOL names its list in tools/requirements.
FROM base AS python-tool
ARG TOOL
RUN apt-get update && apt-get install -y --no-install-recommends libmagic1 && rm -rf /var/lib/apt/lists/*
COPY tools/requirements /req
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes --no-deps -r /req/$TOOL.txt $(if [ -f /req/$TOOL.linux ]; then echo "-r /req/$TOOL.linux"; fi)
COPY tools/sandbox/shim.py /shim.py
USER 10001
FROM python-tool AS semgrep
COPY --from=semgrep-rules /get/r /rules

FROM fetch AS trivy-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
 && echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  a" | sha256sum -c - && tar -xzf a trivy
# The database of known problems changes daily and cannot be pinned. A new DAY fetches it again.
ARG DAY
RUN echo "$DAY" && ./trivy image --quiet --disable-telemetry --cache-dir /cache --download-db-only
FROM base AS trivy
COPY --from=trivy-files /get/trivy /usr/local/bin/trivy
COPY --from=trivy-files --chown=10001 /cache /cache
COPY tools/sandbox/shim.py /shim.py
USER 10001

FROM fetch AS kubescape-files
RUN curl -fsSL --proto '=https' --retry 3 -o a https://github.com/kubescape/kubescape/releases/download/v4.0.23/kubescape_4.0.23_linux_amd64.tar.gz \
 && echo "4b390827894f0543d83dc9bd1744907074eb034c7c40d4b803784a44b1c03563  a" | sha256sum -c - && tar -xzf a kubescape && rm a
RUN mkdir r && cd r && for f in nsa mitre default_config_inputs attack_tracks exceptions; do curl -fsSL --proto '=https' --retry 3 -O https://github.com/kubescape/regolibrary/releases/download/v2.0.39/$f; done \
 && printf 'd5f079fb766304b264a5749499f1a3a466ab88bca7730dd72b48c3bd9a931432  nsa\n6f2c268bb17e9945399ce3f215164f1149e9efa4b60485423cffda1d3b7bc0a6  mitre\n6e05e01793eecc8dad788ae3b0d83138ae9eddb6f5932c113ae1bd8ffc97b8c7  default_config_inputs\n639489614760f294c1432bfa03c12909e401abc3595135098a80a474919b419c  attack_tracks\ne7f1ad0e9dcae362c4b365ea1dde9f22d8663d9c9e4ca51c84a5f5c71618ec4b  exceptions\n' | sha256sum -c -
# The names that Kubescape looks for when it works without a network
RUN cd r && mv nsa nsa.json && mv mitre mitre.json && mv attack_tracks attack-tracks.json && mv exceptions exceptions.json \
 && python3 -c "import json; json.dump(json.load(open('default_config_inputs'))['settings']['postureControlInputs'], open('controls-inputs.json', 'w'))" && rm default_config_inputs
FROM base AS kubescape
COPY --from=kubescape-files /get/kubescape /usr/local/bin/kubescape
COPY --from=kubescape-files /get/r /rules
COPY tools/sandbox/shim.py /shim.py
USER 10001

FROM docker.io/library/node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node-files
ARG TOOL
WORKDIR /app
COPY tools/$TOOL/package.json tools/$TOOL/package-lock.json ./
RUN npm ci --no-audit --no-fund --omit=dev
FROM base AS node-tool
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY --from=node-files /usr/local/bin/node /usr/local/bin/node
COPY --from=node-files /app /app
COPY tools/sandbox/shim.py /shim.py
USER 10001
