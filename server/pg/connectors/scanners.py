"""Semgrep, Gitleaks and Trivy: read-only scanners for a local source folder."""
import hashlib
import json
import os
import re
import subprocess
from importlib import metadata
from pathlib import Path

from .. import intel
from ..config import ROOT, settings
from .base import Case, Command, Connector, Health, Outcome, gaps, tool_env

EXE = ".exe" if os.name == "nt" else ""
LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info",
         "ERROR": "high", "WARNING": "medium", "INFO": "low"}


def source_folder(target) -> Path:
    """A code target is a folder under data/samples or data/checkouts. The repo itself also holds the answer key."""
    path = (ROOT / target.base_url).resolve()
    if not path.is_dir() or not any(path.is_relative_to(ROOT / "data" / d) and path != ROOT / "data" / d for d in ("samples", "checkouts")):
        raise ValueError(f"not an allowed source folder: {target.base_url}")
    return path


def vuln_title(pkg: str, title: str) -> str:
    """Published titles often start with the package name already."""
    head, _, rest = title.partition(":")
    return f"{pkg}: {rest.strip()}" if rest and pkg.lower() in head.lower() and len(head) < 40 else f"{pkg}: {title}"


def list_files(folder: Path) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}


def line_key(folder: Path, file: str, line: int) -> str:
    """Identifies a flaw by the text of its line, so it is still the same flaw after code above it moves."""
    path = (folder / file).resolve()
    try:
        text = path.read_text("utf-8", "replace").splitlines()[line - 1] if path.is_relative_to(folder) else str(line)
    except (OSError, IndexError):
        text = str(line)
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()


def drop_source(path: Path, keys: tuple[str, ...]) -> None:
    """Scanners copy lines of source into their reports, and those lines can hold secrets. Remove them before storing."""
    def walk(v):
        if isinstance(v, dict):
            return {k: "[removed: may hold secrets]" if k in keys and x else walk(x) for k, x in v.items()}
        return [walk(x) for x in v] if isinstance(v, list) else v
    if path.is_file():
        path.write_text(json.dumps(walk(json.loads(path.read_text("utf-8"))), indent=1), "utf-8")


# The same problem under two tools' names, so it becomes one finding. Add a pair only after reading both rules.
SAME_AS = {"missing-user": ("DS-0002", "infra")}


class Scanner(Connector):
    category = "security"
    target_kind = "code"
    uses_model = False
    report = ""
    source_keys: tuple[str, ...] = ()

    def files(self, workdir: Path) -> list[Path]:
        try:
            drop_source(workdir / self.report, self.source_keys)
        except ValueError:  # half a report after a crash cannot be cleaned, so it is not kept
            return []
        return [workdir / self.report]


def binary_version(name: str, args: list[str]) -> str:
    exe = settings.tools_dir / name / "bin" / f"{name}{EXE}"
    if not exe.is_file():
        return ""
    out = subprocess.run([str(exe), *args], capture_output=True, text=True, timeout=20, env=tool_env()).stdout
    found = re.search(r"\d+\.\d+\.\d+\S*", out)
    return found[0] if found else ""


class Cached:
    """Asking a tool for its version starts a process, so ask once per file change."""
    seen: dict[tuple, str] = {}

    @classmethod
    def version(cls, name: str, args: list[str]) -> str:
        exe = settings.tools_dir / name / "bin" / f"{name}{EXE}"
        key = (name, exe.stat().st_mtime if exe.is_file() else 0)
        if not cls.seen.get(key):  # no answer is not remembered, because it may only have been stopped halfway
            cls.seen[key] = binary_version(name, args)
        return cls.seen[key]


class Semgrep(Scanner):
    name = "semgrep"
    title = "Semgrep"
    report = "semgrep.json"
    source_keys = ("lines", "metavars", "dataflow_trace", "fix")
    rules = ("python", "dockerfile/security")

    def health(self) -> Health:
        root = settings.tools_dir / "semgrep"
        site = [str(p) for p in (root / "Lib/site-packages", *root.glob("lib/python3*/site-packages")) if p.is_dir()]
        dist = next(iter(metadata.distributions(name="semgrep", path=site)), None) if site else None
        if dist is None or not (settings.tools_dir / "semgrep-rules/python").is_dir():
            return Health(False, message="Run scripts/install_tools.sh semgrep")
        return Health(True, dist.version)

    def command(self, run, target, workdir):
        scripts = settings.tools_dir / "semgrep" / ("Scripts" if os.name == "nt" else "bin")
        folder = source_folder(target)
        (workdir / "meta.json").write_text(json.dumps({"folder": str(folder)}))
        configs = [x for r in self.rules for x in ("--config", str(settings.tools_dir / "semgrep-rules" / r))]
        return Command([str(scripts / f"semgrep{EXE}"), "scan", "--metrics=off", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--max-target-bytes=0", "--disable-nosem", "--json",
                        *(["--jobs", "1"] if os.name == "nt" else []),  # several jobs skip files on Windows, because of their own temporary files
                        "--project-root", str(folder),  # else it walks the whole git repository around the folder
                        "--output", str(workdir / self.report), *configs, str(folder)],
                       env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "USERPROFILE": str(workdir),
                            "HOME": str(workdir), "PATH": f"{scripts}{os.pathsep}{os.environ.get('PATH', '')}"})

    def collect(self, run, workdir):
        data = json.loads((workdir / self.report).read_text("utf-8"))
        folder = Path(json.loads((workdir / "meta.json").read_text())["folder"])
        cases = []
        for r in data["results"]:
            file, line, extra = Path(r["path"]).relative_to(folder).as_posix(), r["start"]["line"], r["extra"]
            cwes = [c.split(":")[0] for c in extra["metadata"].get("cwe", [])] if isinstance(extra["metadata"].get("cwe", []), list) \
                else [extra["metadata"]["cwe"].split(":")[0]]
            rule = r["check_id"].split(".")[-1]
            twin = SAME_AS.get(rule)
            identity = ["infra", file, twin[0]] if twin else ["code", file, line_key(folder, file, line), sorted(cwes)[0] if cwes else rule]
            cases.append(Case(f"{rule} {file}:{line}", False, {
                "file": file, "line": line, "rule": rule, "message": extra["message"], "severity": extra["severity"]},
                self.report, finding={
                    "identity": identity, "rule": rule, "category": twin[1] if twin else "code",
                    "title": rule.replace("-", " ").capitalize(), "severity": LEVEL.get(extra["severity"], "medium"),
                    "severity_reason": f"Rated {extra['severity']} by the Semgrep rule", "location": f"{file}:{line}",
                    "refs": {"cwe": cwes}}))
        inside = lambda p: Path(p).relative_to(folder).as_posix() if Path(p).is_absolute() else Path(p).as_posix()  # noqa: E731
        scanned = {inside(p) for p in data["paths"]["scanned"]}
        partly = {inside(e["path"]) for e in data["errors"] if e.get("path")}  # for example a line it could not parse
        present = list_files(folder)
        partly |= {f for f in present - scanned if f.endswith(".py") or Path(f).name == "Dockerfile"}  # what the rules are made for
        bad = [e for e in data["errors"] if e.get("level") == "error"]
        commit = (ROOT / "tools/semgrep-rules.commit").read_text().strip()[:12]
        return Outcome(cases, {"files": len(scanned), **gaps(partly)}, f"semgrep-rules@{commit}", checked=len(scanned),
                       scanned=scanned - partly, present=present,
                       broken=f"{len(bad)} rules or files could not be checked" if bad else "")


class Gitleaks(Scanner):
    name = "gitleaks"
    title = "Gitleaks"
    report = "gitleaks.json"

    def health(self) -> Health:
        v = Cached.version("gitleaks", ["version"])
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh gitleaks")

    def command(self, run, target, workdir):
        folder = source_folder(target)
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "folder": str(folder)}))
        (workdir / "rules.toml").write_text("[extend]\nuseDefault = true\n")  # the target's own config must not switch rules off
        # Redacted: evidence must never hold a usable secret.
        return Command([str(settings.tools_dir / "gitleaks/bin" / f"gitleaks{EXE}"), "dir", str(folder), "--redact", "--no-banner",
                        "--config", str(workdir / "rules.toml"), "--ignore-gitleaks-allow",
                        "--report-format", "json", "--report-path", str(workdir / self.report)], ok_codes=(0, 1))

    def collect(self, run, workdir):
        meta = json.loads((workdir / "meta.json").read_text())
        cases = []
        for f in json.loads((workdir / self.report).read_text("utf-8")):
            path = Path(f["File"])
            file = (path.relative_to(meta["folder"]) if path.is_absolute() else path).as_posix()
            line, rule = f["StartLine"], f["RuleID"]
            cases.append(Case(f"{rule} {file}:{line}", False, {"file": file, "line": line, "rule": rule, "message": f["Description"]},
                              self.report, finding={
                "identity": ["secret", file, rule, line_key(Path(meta["folder"]), file, line)], "rule": rule, "category": "secret", "title": f"Exposed secret: {rule.replace('-', ' ')}",
                "severity": "high", "severity_reason": "A stored secret may still be valid. Rotate it, then remove it.",
                "location": f"{file}:{line}", "refs": {"cwe": ["CWE-798"]}}))
        # Gitleaks logs how much it read. Without that line nothing was scanned. An ignore file in the target hides results.
        log = (workdir / "console.log").read_text("utf-8", "replace") if (workdir / "console.log").is_file() else ""
        lost = "partial scan" in log  # it ends with the same code as a scan that found something
        read = re.search(r"scanned ~(\d+) bytes", log)
        files = set(meta["files"]) if read and int(read[1]) else set()
        ignores = sorted(f for f in files if f.endswith(".gitleaksignore"))
        return Outcome(cases, {"files": len(files), **gaps(ignores=ignores)}, "gitleaks built-in rules", checked=len(files),
                       scanned=set() if ignores or lost else files, present=set(meta["files"]), broken="Gitleaks could not read every file" if lost else "")


class Trivy(Scanner):
    name = "trivy"
    title = "Trivy"
    report = "trivy.json"
    source_keys = ("Code",)

    def health(self) -> Health:
        v = Cached.version("trivy", ["--version"])
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh trivy")

    def command(self, run, target, workdir):
        folder = source_folder(target)
        quiet = sorted(f for f in list_files(folder) if b"trivy:ignore" in (folder / f).read_bytes())
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "ignores": quiet}))
        # Secrets are left to Gitleaks, so the same check does not run twice.
        return Command([str(settings.tools_dir / "trivy/bin" / f"trivy{EXE}"), "fs", "--scanners", "vuln,misconfig", "--format", "json",
                        "--quiet", "--list-all-pkgs", "--disable-telemetry", "--skip-version-check", "--output", str(workdir / self.report), str(folder)],
                       env={"TRIVY_CACHE_DIR": str(settings.tools_dir / "trivy/cache")})

    def collect(self, run, workdir):
        data = json.loads((workdir / self.report).read_text("utf-8"))
        cases, results = [], data.get("Results") or []
        for res in results:
            for v in res.get("Vulnerabilities") or []:
                cve, pkg = v["VulnerabilityID"], v["PkgName"]
                score, source = intel.cvss(v)
                more = intel.lookup(cve)
                why = f"Trivy severity {v['Severity']} from {v.get('SeveritySource', 'unknown source')}"
                if more.get("kev"):
                    why += ". Listed in CISA KEV as exploited"
                cases.append(Case(f"{cve} {pkg}", False, {
                    "package": pkg, "installed": v.get("InstalledVersion"), "fixed_in": v.get("FixedVersion") or None, "rule": cve,
                    "message": v.get("Title"), "file": res["Target"], "severity": v["Severity"]}, self.report, finding={
                    "identity": ["dependency", pkg, cve], "rule": cve, "category": "dependency", "title": vuln_title(pkg, v.get("Title") or cve),
                    "severity": "critical" if more.get("kev") else LEVEL[v["Severity"]], "severity_reason": why,
                    "location": f"{res['Target']}: {pkg} {v.get('InstalledVersion')}",
                    "refs": {"cve": cve, "cwe": v.get("CweIDs") or [], "cvss": score, "cvss_source": source,
                             "fixed_in": v.get("FixedVersion"), **more}}))
            for m in res.get("Misconfigurations") or []:
                line = (m.get("CauseMetadata") or {}).get("StartLine") or 0
                cases.append(Case(f"{m['ID']} {res['Target']}:{line}", False, {
                    "file": res["Target"], "line": line, "rule": m["ID"], "message": m.get("Message"), "fix": m.get("Resolution"),
                    "severity": m["Severity"]}, self.report, finding={
                    "identity": ["infra", res["Target"], m["ID"]], "rule": m["ID"], "category": "infra", "title": m["Title"],
                    "severity": LEVEL[m["Severity"]], "severity_reason": f"Rated {m['Severity']} by the Trivy check",
                    "location": f"{res['Target']}:{line}" if line else res["Target"], "refs": {"url": m.get("PrimaryURL")}}))
        meta, db = json.loads((workdir / "meta.json").read_text()), settings.tools_dir / "trivy/cache/db/metadata.json"
        day = json.loads(db.read_text())["UpdatedAt"][:16] if db.is_file() else "date unknown"
        return Outcome(cases, {"files": len(results), **gaps(ignores=meta["ignores"])}, f"trivy-db {day}", checked=len(results),
                       scanned={r["Target"] for r in results} - set(meta["ignores"]), present=set(meta["files"]))
