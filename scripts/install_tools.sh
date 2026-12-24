#!/usr/bin/env bash
# Installs the pinned testing tools into .tools. Give tool names, or none for all.
# Downloads are checked against checksums stored here. Safe to run again.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TOOLS=${PG_TOOLS_DIR:-$ROOT/.tools}
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for p in .venv/Scripts/python.exe .venv/bin/python; do [ -x "$p" ] && PY=$ROOT/$p; done
fi
[ -n "$PY" ] || { echo "Create .venv first, see README.md" >&2; exit 1; }
case "$(uname -s)-$(uname -m)" in
  MINGW*-x86_64|MSYS*-x86_64) OS=windows ;;
  Linux-x86_64) OS=linux ;;
  *) echo "Only 64-bit x86 Windows and Linux are supported" >&2; exit 1 ;;
esac
mkdir -p "$TOOLS"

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
python_env() { # name
  [ -d "$TOOLS/$1" ] || "$PY" -m venv "$TOOLS/$1"
  local py=$TOOLS/$1/bin/python; [ $OS = windows ] && py=$TOOLS/$1/Scripts/python.exe
  "$py" -m pip install -q --disable-pip-version-check --no-deps -r "tools/requirements/$1.txt"
  "$py" -m pip check >/dev/null || echo "note: pip reports a version conflict in $1" >&2
}

install_garak() { python_env garak; }
install_semgrep() {
  python_env semgrep
  # Rules use the Semgrep Rules License. They are downloaded for local use and never shipped with this repo.
  local want; want=$(cat tools/semgrep-rules.commit)
  [ -d "$TOOLS/semgrep-rules/.git" ] || git init -q "$TOOLS/semgrep-rules"
  git -C "$TOOLS/semgrep-rules" fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$want"
  git -C "$TOOLS/semgrep-rules" -c advice.detachedHead=false checkout -q "$want"
}
install_gitleaks() {
  local u=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1
  if [ $OS = windows ]; then binary gitleaks $u/gitleaks_8.30.1_windows_x64.zip d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e
  else binary gitleaks $u/gitleaks_8.30.1_linux_x64.tar.gz 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; fi
}
install_trivy() {
  local u=https://github.com/aquasecurity/trivy/releases/download/v0.77.0
  if [ $OS = windows ]; then binary trivy $u/trivy_0.77.0_windows-64bit.zip a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb
  else binary trivy $u/trivy_0.77.0_Linux-64bit.tar.gz c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6; fi
}
install_feeds() { # Change daily, so they cannot be pinned. Each finding stores the date it used.
  mkdir -p "$TOOLS/feeds"
  curl -fsSL --proto '=https' --retry 3 -o "$TOOLS/feeds/kev.tmp" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  curl -fsSL --proto '=https' --retry 3 -o "$TOOLS/feeds/epss.tmp" https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  "$PY" -I -c 'import json,sys; assert json.load(open(sys.argv[1], encoding="utf-8"))["vulnerabilities"]' "$TOOLS/feeds/kev.tmp"
  gzip -t < "$TOOLS/feeds/epss.tmp"
  mv "$TOOLS/feeds/kev.tmp" "$TOOLS/feeds/kev.json"; mv "$TOOLS/feeds/epss.tmp" "$TOOLS/feeds/epss.csv.gz"
}
install_promptfoo() { (cd tools/promptfoo && npm ci --no-audit --no-fund --silent); }

ALL=(gitleaks trivy feeds semgrep promptfoo garak)
for t in "${@:-${ALL[@]}}"; do
  declare -F "install_$t" >/dev/null || { echo "Unknown tool: $t. Choose from: ${ALL[*]}" >&2; exit 1; }
done
starts() { # name command...   Windows Smart App Control can block unsigned files. Report it, never work around it.
  local name=$1; shift
  if ! "$@" >/dev/null 2>&1; then echo "$name was installed but does not start. On Windows, check whether Smart App Control blocked it." >&2; FAILED=1; fi
}
FAILED=0
EXE=""; BIN=bin; [ $OS = windows ] && EXE=.exe && BIN=Scripts
for t in "${@:-${ALL[@]}}"; do
  echo "Installing $t"; "install_$t"
  case $t in
    gitleaks) starts $t "$TOOLS/gitleaks/bin/gitleaks$EXE" version ;;
    trivy) starts $t "$TOOLS/trivy/bin/trivy$EXE" --version ;;
    semgrep) starts $t env PATH="$TOOLS/semgrep/$BIN:$PATH" "$TOOLS/semgrep/$BIN/semgrep$EXE" --version ;;
    garak) starts $t "$TOOLS/garak/$BIN/python$EXE" -c "import garak" ;;
  esac
done
[ $FAILED = 0 ] && echo "Done" || exit 1
