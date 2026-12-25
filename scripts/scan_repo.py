"""Scans this repository with its own pinned scanners. Any problem that is not explained in scripts/scan_accepted.json fails.

  python scripts/scan_repo.py --out results
Needs: bash scripts/install_tools.sh semgrep gitleaks trivy osv
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path(os.environ.get("PG_TOOLS_DIR", ROOT / ".tools"))
EXE = ".exe" if os.name == "nt" else ""
RULES = ("python", "dockerfile/security", "typescript/react/security", "javascript/browser/security", "yaml/github-actions/security", "yaml/docker-compose/security")
# The practice targets are weak on purpose. Their packages are still checked, and so is every file for secrets.
WEAK = ("targets", "server/tests", "samples")


def run(args: list, ok=(0, 1), **kw) -> subprocess.CompletedProcess:
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, **kw)
    if r.returncode not in ok:
        raise SystemExit(f"{Path(str(args[0])).stem} did not work: {(r.stderr + r.stdout)[-600:]}")
    return r


def semgrep(src: Path, out: Path) -> list[tuple[str, str, str]]:
    scripts = TOOLS / "semgrep" / ("Scripts" if os.name == "nt" else "bin")
    for _ in range(3):  # on Windows it sometimes can not open its own temporary file and skips a file of ours, more often with several jobs
        run([scripts / f"semgrep{EXE}", "scan", "--metrics=off", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--jobs", "1", "--json", "--output", out / "semgrep.json", *[f"--exclude=/{w}" for w in WEAK],
             *[x for r in RULES for x in ("--config", TOOLS / "semgrep-rules" / r)], "."], cwd=src,
            env=os.environ | {"SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1", "PATH": f"{scripts}{os.pathsep}{os.environ['PATH']}"})
        data = json.loads((out / "semgrep.json").read_text("utf-8"))
        lost = sorted({e.get("path", "a rule") for e in data["errors"] if "PartialParsing" not in str(e.get("type"))})
        if not lost:
            break
    else:
        raise SystemExit(f"Semgrep did not check {', '.join(lost)}")
    for e in data["errors"]:
        print(f"note: Semgrep could not read some lines of {e.get('path')}")
    if len(data["paths"]["scanned"]) < 50:
        raise SystemExit(f"Semgrep read only {len(data['paths']['scanned'])} files")
    return [("semgrep", r["check_id"].split(".")[-1], Path(r["path"]).as_posix() + f":{r['start']['line']}") for r in data["results"]]


def gitleaks(src: Path, out: Path):
    """Every commit, not only the newest files. The report never holds the secret itself."""
    run([TOOLS / "gitleaks/bin" / f"gitleaks{EXE}", "git", "--redact=100", "--no-banner", "--report-format", "json", "--report-path", out / "gitleaks.json", "--exit-code", "3", ROOT], ok=(0, 3))  # 1 means that it broke
    return [("gitleaks", r["RuleID"], f"{r['File']}:{r['StartLine']}") for r in json.loads((out / "gitleaks.json").read_text("utf-8"))]


def trivy(src: Path, out: Path):
    run([TOOLS / "trivy/bin" / f"trivy{EXE}", "fs", "--quiet", "--disable-telemetry", "--skip-version-check", "--scanners", "vuln,misconfig", "--cache-dir", TOOLS / "trivy/cache", "--skip-db-update", "--skip-java-db-update",
         "--skip-check-update", "--format", "json", "--output", out / "trivy.json", *[x for w in WEAK for x in ("--skip-dirs", w)], src], ok=(0,))
    found = []
    for r in json.loads((out / "trivy.json").read_text("utf-8")).get("Results") or []:
        found += [("trivy", v["VulnerabilityID"], f"{r['Target']} {v['PkgName']} {v['InstalledVersion']}") for v in r.get("Vulnerabilities") or []]
        found += [("trivy", m["ID"], r["Target"]) for m in r.get("Misconfigurations") or [] if m["Status"] == "FAIL"]
    return found


def osv(src: Path, out: Path):
    """Runs in a container without network, against the downloaded database."""
    sys.path.insert(0, str(ROOT / "server"))
    image = next(x[4:] for x in (ROOT / "scripts/install_tools.sh").read_text().splitlines() if x.startswith("OSV="))
    env = os.environ | ({"DOCKER_HOST": os.environ.get("DOCKER_HOST", "npipe:////./pipe/docker_engine")} if os.name == "nt" else {})
    locks = sorted(x for p in src.rglob("*") if not (x := p.relative_to(src).as_posix()).startswith("samples/") and (p.name == "package-lock.json" or (p.suffix == ".txt" and "requirements" in x)))
    box = run(["docker", "create", "--network=none", "--memory=1500m", "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db", image, "scan", "source", "--offline-vulnerabilities", "--format=json", "--output-file=/tmp/osv.json",
               *[f"--lockfile={'requirements.txt:' if x.endswith('.txt') else ''}/src/{x}" for x in locks]], ok=(0,), env=env).stdout.strip()
    try:
        run(["docker", "cp", f"{src}/.", f"{box}:/src"], ok=(0,), env=env)
        run(["docker", "cp", f"{TOOLS / 'osv/db'}/.", f"{box}:/db"], ok=(0,), env=env)
        run(["docker", "start", "-a", box], env=env)
        run(["docker", "cp", f"{box}:/tmp/osv.json", str(out / "osv.json")], ok=(0,), env=env)
    finally:
        subprocess.run(["docker", "rm", "-f", box], capture_output=True, env=env)
    found = []
    for r in json.loads((out / "osv.json").read_text("utf-8")).get("results") or []:
        for p in r["packages"]:
            found += [("osv", sorted(g["ids"])[0], f"{r['source']['path'].removeprefix('/src/')} {p['package']['name']} {p['package']['version']}") for g in p.get("groups", [])]
    return found


def main() -> int:
    ask = argparse.ArgumentParser()
    ask.add_argument("--out", default="results")
    out = Path(ask.parse_args().out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    accepted = json.loads((ROOT / "scripts/scan_accepted.json").read_text("utf-8"))
    src = Path(tempfile.mkdtemp(prefix="pgscan-"))
    try:
        for f in run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], ok=(0,), cwd=ROOT).stdout.split("\0"):  # what is published, and what would be after the next commit
            if f and (ROOT / f).is_file():
                (src / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / f, src / f)
        with ThreadPoolExecutor(2) as pool:
            found = [x for rows in pool.map(lambda f: f(src, out), (gitleaks, trivy, osv, semgrep)) for x in rows]
    finally:
        shutil.rmtree(src, ignore_errors=True)
    today, bad, used = date.today().isoformat(), [], set()
    for tool, rule, place in sorted(set(found)):
        i = next((i for i, a in enumerate(accepted) if a["rule"] == rule and a["place"] in place and a["until"] >= today), None)
        used.add(i)
        if i is None:
            bad.append((tool, rule, place))
            print(f"PROBLEM  {tool}  {rule}  {place}")
    for i, a in enumerate(accepted):
        if i not in used:
            print(f"note: nothing matches the accepted {a['rule']} in {a['place']} any more, or it has expired")
    (out / "summary.json").write_text(json.dumps({"found": len(set(found)), "accepted": len(set(found)) - len(bad), "problems": bad}, indent=1), "utf-8")
    print(f"{len(set(found))} reports, {len(set(found)) - len(bad)} accepted with a reason, {len(bad)} to fix")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
