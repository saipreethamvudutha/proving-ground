#!/usr/bin/env bash
# Installs the pinned testing tools into .tools. Give tool names, or none for all.
# "images" only makes the container images that the tools run in. It needs a container engine and nothing else. Name some, or none for all.
# Downloads are checked against checksums stored here. Safe to run again.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
ZAP=ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
NUCLEI=docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
OSV=ghcr.io/google/osv-scanner@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612
TOOLS=${PG_TOOLS_DIR:-$ROOT/.tools}
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for p in .venv/Scripts/python.exe .venv/bin/python; do [ -x "$p" ] && PY=$ROOT/$p; done
fi
[ -n "$PY" ] || [ "${1:-}" = images ] || { echo "Create .venv first, see README.md" >&2; exit 1; }
case "$(uname -s)-$(uname -m)" in
  MINGW*-x86_64|MSYS*-x86_64) OS=windows ;;
  Linux-x86_64) OS=linux ;;
  *) echo "Only 64-bit x86 Windows and Linux are supported" >&2; exit 1 ;;
esac
mkdir -p "$TOOLS" "${TMPDIR:-/tmp}"
[ $OS = windows ] && export DOCKER_HOST=${DOCKER_HOST:-npipe:////./pipe/docker_engine}  # see D2

fetch() { # url sha256 file
  curl -fsSL --proto '=https' --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { rm -f "$3"; echo "Checksum mismatch: $1" >&2; exit 1; }
}
binary() { # name url sha256
  local tmp; tmp=$(mktemp -d)
  fetch "$2" "$3" "$tmp/archive"
  mkdir -p "$tmp/out"
  if [[ $2 == *.zip ]]; then unzip -q "$tmp/archive" -d "$tmp/out"; else tar -xzf "$tmp/archive" -C "$tmp/out"; fi
  mkdir -p "$TOOLS/$1/bin"
  cp -r "$tmp/out/." "$TOOLS/$1/bin/"
  rm -rf "$tmp"
}
sandbox() { # name version stage build   The image that the platform runs the tool in, see server/pg/connectors/sandboxed.py
  local tag=localhost/pg-tool-$1:$2-${4:-2} engine=docker
  if [ -n "${PG_NO_ENGINE:-}" ]; then echo "note: make the image of $1 with 'scripts/install_tools.sh images $1' as the user of the engine"; return 0; fi
  docker version >/dev/null 2>&1 || { echo "$1 needs a running container engine, because it only runs in a sandbox" >&2; FAILED=1; return 0; }
  [[ "$(docker version 2>/dev/null)" == *[Pp]odman* ]] && engine=podman  # both may be installed, so ask the engine that runs the tools
  [ "$1" != trivy ] && docker image inspect "$tag" >/dev/null 2>&1 && return 0
  $engine build -q --target "${3:-$1}" --build-arg "TOOL=$1" --build-arg "DAY=$(date +%F)" -t "$tag" -f tools/sandbox/Dockerfile . >/dev/null
}
pin() { sed -n "s/^${2:-$1}==\([^ ;]*\).*/\1/p" "tools/requirements/$1.txt"; }
pin_node() { sed -n "/\"node_modules\/${2//\//\\/}\": {/,/\"version\"/s/.*\"version\": \"\(.*\)\".*/\1/p" "tools/$1/package-lock.json"; }
python_env() { # name
  [ -d "$TOOLS/$1" ] || "$PY" -m venv "$TOOLS/$1"
  local py=$TOOLS/$1/bin/python; [ $OS = windows ] && py=$TOOLS/$1/Scripts/python.exe
  local more=(); [ $OS = linux ] && [ -f "tools/requirements/$1.linux" ] && more=(-r "tools/requirements/$1.linux")
  "$py" -m pip install -q --disable-pip-version-check --require-hashes --no-deps -r "tools/requirements/$1.txt" ${more[@]+"${more[@]}"}
  "$py" -m pip check || echo "note: pip reports a conflict in $1, see the lines above" >&2
}

install_garak() { sandbox garak "$(pin garak)" python-tool; }
install_inspect() { python_env inspect; sandbox inspect "$(pin inspect inspect_ai)" python-tool; }  # the first copy is for the viewer
install_pyrit() { sandbox pyrit "$(pin pyrit)" python-tool; }
install_nemo() { python_env nemo; }
install_phoenix() { python_env phoenix; }
install_semgrep() {
  python_env semgrep  # this copy scans our own repository, see scripts/scan_repo.py
  sandbox semgrep "$(pin semgrep)"
  # Rules use the Semgrep Rules License. They are downloaded for local use and never shipped with this repo.
  local want; want=$(cat tools/semgrep-rules.commit)
  [ -d "$TOOLS/semgrep-rules/.git" ] || git init -q "$TOOLS/semgrep-rules"
  git -C "$TOOLS/semgrep-rules" sparse-checkout set python dockerfile yaml typescript javascript  # other folders hold file names Windows refuses
  git -C "$TOOLS/semgrep-rules" fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$want"
  git -C "$TOOLS/semgrep-rules" -c advice.detachedHead=false checkout -q "$want"
}
install_gitleaks() {
  local u=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1
  if [ $OS = windows ]; then binary gitleaks $u/gitleaks_8.30.1_windows_x64.zip d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e
  else binary gitleaks $u/gitleaks_8.30.1_linux_x64.tar.gz 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; fi
  sandbox gitleaks 8.30.1 gitleaks 3
}
install_trivy() {
  local u=https://github.com/aquasecurity/trivy/releases/download/v0.77.0
  if [ $OS = windows ]; then binary trivy $u/trivy_0.77.0_windows-64bit.zip a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb
  else binary trivy $u/trivy_0.77.0_Linux-64bit.tar.gz c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6; fi
  local exe=$TOOLS/trivy/bin/trivy; [ $OS = windows ] && exe=$exe.exe
  sandbox trivy 0.77.0
  "$exe" image --quiet --disable-telemetry --cache-dir "$TOOLS/trivy/cache" --download-db-only  # scans read this copy
}
install_osv() {
  image $OSV
  # Scans read this copy, so package lists never leave the machine.
  mkdir -p "$TOOLS/osv/db/osv-scalibr/PyPI" "$TOOLS/osv/db/osv-scalibr/npm"
  for e in PyPI npm; do
    curl -fsSL --proto '=https' --retry 3 -o "$TOOLS/osv/db/all.tmp" "https://osv-vulnerabilities.storage.googleapis.com/$e/all.zip"
    unzip -tq "$TOOLS/osv/db/all.tmp" >/dev/null || { echo "The $e database is damaged. Try again" >&2; exit 1; }
    mv "$TOOLS/osv/db/all.tmp" "$TOOLS/osv/db/osv-scalibr/$e/all.zip"
  done
}
install_kubescape() { sandbox kubescape 4.0.23; }
install_syft() { sandbox syft 1.58.0; }
install_deepeval() { sandbox deepeval "$(pin deepeval)" python-tool; }
install_schemathesis() { sandbox schemathesis "$(pin schemathesis)" python-tool; }
install_modelscan() { sandbox modelscan "$(pin modelscan)" python-tool; }
install_mcpscan() { sandbox mcpscan "$(pin mcpscan cisco-ai-mcp-scanner)" python-tool; }
image() {
  if [ -n "${PG_NO_ENGINE:-}" ]; then echo "note: fetch the images with 'scripts/install_tools.sh images' as the user of the engine"; return 0; fi
  docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1"
}
install_zap() { image $ZAP; }
install_nuclei() {
  image $NUCLEI
  local want dir; want=$(cat tools/nuclei/templates.commit); dir=$TOOLS/nuclei-templates
  [ -d "$dir/.git" ] || git init -q "$dir"
  git -C "$dir" config core.sparseCheckout true
  # Only checks that fit any website. The rest look for named products.
  printf '/LICENSE.md\n/http/%s/\n' misconfiguration exposures exposed-panels technologies vulnerabilities/generic | sort -u > "$dir/.git/info/sparse-checkout"
  git -C "$dir" fetch -q --depth 1 --filter=blob:none https://github.com/projectdiscovery/nuclei-templates "$want"
  git -C "$dir" -c advice.detachedHead=false checkout -q "$want"
}
install_mcp_inspector() { sandbox mcp-inspector "$(pin_node mcp-inspector @modelcontextprotocol/inspector)" node-tool; }
install_feeds() { # Change daily, so they cannot be pinned. Each finding stores the date it used.
  mkdir -p "$TOOLS/feeds"
  curl -fsSL --proto '=https' --retry 3 -o "$TOOLS/feeds/kev.tmp" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  curl -fsSL --proto '=https' --retry 3 -o "$TOOLS/feeds/epss.tmp" https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  "$PY" -I -c 'import json,sys; assert json.load(open(sys.argv[1], encoding="utf-8"))["vulnerabilities"]' "$TOOLS/feeds/kev.tmp"
  gzip -t < "$TOOLS/feeds/epss.tmp"
  mv "$TOOLS/feeds/kev.tmp" "$TOOLS/feeds/kev.json"; mv "$TOOLS/feeds/epss.tmp" "$TOOLS/feeds/epss.csv.gz"
}
install_promptfoo() { (cd tools/promptfoo && npm ci --no-audit --no-fund --silent) || { echo "The copy for the viewer was not installed. Stop the platform and try again, because a running viewer locks its files" >&2; FAILED=1; }; sandbox promptfoo "$(pin_node promptfoo promptfoo)" node-tool; }  # the first copy is for the viewer

BOXED=(gitleaks trivy semgrep promptfoo garak inspect pyrit syft deepeval modelscan mcpscan mcp_inspector schemathesis kubescape zap nuclei osv)
make_image() {
  case $1 in
    gitleaks) sandbox gitleaks 8.30.1 gitleaks 3 ;; trivy) sandbox trivy 0.77.0 ;; semgrep) sandbox semgrep "$(pin semgrep)" ;;
    promptfoo) sandbox promptfoo "$(pin_node promptfoo promptfoo)" node-tool ;; inspect) sandbox inspect "$(pin inspect inspect_ai)" python-tool ;;
    zap) image $ZAP ;; nuclei) image $NUCLEI ;; osv) image $OSV ;;
    *) "install_$1" ;;
  esac
}
if [ "${1:-}" = images ]; then
  shift; FAILED=0
  for t in "${@:-${BOXED[@]}}"; do
    t=${t//-/_}
    [[ " ${BOXED[*]} " == *" $t "* ]] || { echo "Unknown image: $t. Choose from: ${BOXED[*]}" >&2; exit 1; }
    echo "Image for $t"; make_image "$t"
  done
  [ $FAILED = 0 ] && echo Done || exit 1
  exit 0
fi

ALL=(gitleaks trivy feeds semgrep promptfoo garak inspect pyrit nemo phoenix osv syft deepeval modelscan mcpscan mcp_inspector schemathesis kubescape zap nuclei)
for t in "${@:-${ALL[@]}}"; do
  t=${t//-/_}
  declare -F "install_$t" >/dev/null || { echo "Unknown tool: $t. Choose from: ${ALL[*]}" >&2; exit 1; }
done
starts() { # name command...   Windows Smart App Control can block unsigned files. Report it, never work around it.
  local name=$1; shift
  if ! "$@" >/dev/null 2>&1; then echo "$name was installed but does not start. On Windows, check whether Smart App Control blocked it." >&2; FAILED=1; fi
}
FAILED=0
EXE=""; BIN=bin; [ $OS = windows ] && EXE=.exe && BIN=Scripts
for t in "${@:-${ALL[@]}}"; do
  t=${t//-/_}
  echo "Installing $t"; "install_$t"
  case $t in
    gitleaks) starts $t "$TOOLS/gitleaks/bin/gitleaks$EXE" version ;;
    trivy) starts $t "$TOOLS/trivy/bin/trivy$EXE" --version ;;
    semgrep) starts $t env PATH="$TOOLS/semgrep/$BIN:$PATH" "$TOOLS/semgrep/$BIN/semgrep$EXE" --version ;;
    phoenix) starts $t "$TOOLS/$t/$BIN/python$EXE" -c "import $t" ;;
    inspect) starts $t "$TOOLS/inspect/$BIN/python$EXE" -c "import inspect_ai" ;;
    nemo) starts $t env NEMO_GUARDRAILS_NO_USAGE_STATS=1 "$TOOLS/nemo/$BIN/python$EXE" -c "import nemoguardrails" ;;
  esac
done
[ $FAILED = 0 ] && echo "Done" || exit 1
