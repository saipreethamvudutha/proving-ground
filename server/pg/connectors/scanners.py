"""Semgrep, Gitleaks and Trivy: read-only scanners for a local source folder."""
import json
import os
import subprocess
from importlib import metadata
from pathlib import Path

from .. import intel
from ..config import ROOT, settings
from .base import Case, Command, Connector, Health, Outcome

EXE = ".exe" if os.name == "nt" else ""
LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info",
         "ERROR": "high", "WARNING": "medium", "INFO": "low"}


def source_folder(target) -> Path:
    """A code target is a folder inside this project. Nothing else may be scanned."""
    path = (ROOT / target.base_url).resolve()
    if not path.is_relative_to(ROOT) or not path.is_dir():
        raise ValueError(f"source folder not found inside the project: {target.base_url}")
    return path


def vuln_title(pkg: str, title: str) -> str:
    """Published titles often start with the package name already."""
    head, _, rest = title.partition(":")
    return f"{pkg}: {rest.strip()}" if rest and pkg.lower() in head.lower() and len(head) < 40 else f"{pkg}: {title}"


def count_files(folder: Path) -> int:
    return sum(p.is_file() for p in folder.rglob("*"))


# The same problem under two tools' names, so it becomes one finding. Add a pair only after reading both rules.
SAME_AS = {"missing-user": ("DS-0002", "infra")}


class Scanner(Connector):
    category = "security"
    target_kind = "code"
    uses_model = False
    report = ""

    def files(self, workdir: Path) -> list[Path]:
        return [workdir / self.report]


def binary_version(name: str, args: list[str]) -> str:
    exe = settings.tools_dir / name / "bin" / f"{name}{EXE}"
    if not exe.is_file():
        return ""
    out = subprocess.run([str(exe), *args], capture_output=True, text=True, timeout=20).stdout
    return out.replace("Version:", "").strip().splitlines()[0]


class Cached:
    """Asking a tool for its version starts a process, so ask once per file change."""
    seen: dict[tuple, str] = {}

    @classmethod
    def version(cls, name: str, args: list[str]) -> str:
        exe = settings.tools_dir / name / "bin" / f"{name}{EXE}"
        key = (name, exe.stat().st_mtime if exe.is_file() else 0)
        if key not in cls.seen:
            cls.seen[key] = binary_version(name, args)
        return cls.seen[key]


class Semgrep(Scanner):
    name = "semgrep"
    title = "Semgrep"
    report = "semgrep.json"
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
        return Command([str(scripts / f"semgrep{EXE}"), "scan", "--metrics=off", "--no-git-ignore", "--json",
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
            identity = ["infra", file, twin[0]] if twin else ["code", file, line, sorted(cwes)[0] if cwes else rule]
            cases.append(Case(f"{rule} {file}:{line}", False, {
                "file": file, "line": line, "rule": rule, "message": extra["message"], "severity": extra["severity"]},
                self.report, finding={
                    "identity": identity, "rule": rule, "category": twin[1] if twin else "code",
                    "title": rule.replace("-", " ").capitalize(), "severity": LEVEL.get(extra["severity"], "medium"),
                    "severity_reason": f"Rated {extra['severity']} by the Semgrep rule", "location": f"{file}:{line}",
                    "refs": {"cwe": cwes}}))
        scanned = len(data["paths"]["scanned"])
        bad = [e for e in data["errors"] if e.get("level") == "error"]
        commit = (ROOT / "tools/semgrep-rules.commit").read_text().strip()[:12]
        return Outcome(cases, {"files": scanned}, f"semgrep-rules@{commit}", checked=scanned,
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
        (workdir / "meta.json").write_text(json.dumps({"files": count_files(folder), "folder": str(folder)}))
        # Redacted: evidence must never hold a usable secret.
        return Command([str(settings.tools_dir / "gitleaks/bin" / f"gitleaks{EXE}"), "dir", str(folder), "--redact", "--no-banner",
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
                "identity": ["secret", file, line], "rule": rule, "category": "secret", "title": f"Exposed secret: {rule.replace('-', ' ')}",
                "severity": "high", "severity_reason": "A stored secret may still be valid. Rotate it, then remove it.",
                "location": f"{file}:{line}", "refs": {"cwe": ["CWE-798"]}}))
        return Outcome(cases, {"files": meta["files"]}, "gitleaks built-in rules", checked=meta["files"])


class Trivy(Scanner):
    name = "trivy"
    title = "Trivy"
    report = "trivy.json"

    def health(self) -> Health:
        v = Cached.version("trivy", ["--version"])
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh trivy")

    def command(self, run, target, workdir):
        folder = source_folder(target)
        # Secrets are left to Gitleaks, so the same check does not run twice.
        return Command([str(settings.tools_dir / "trivy/bin" / f"trivy{EXE}"), "fs", "--scanners", "vuln,misconfig", "--format", "json",
                        "--quiet", "--disable-telemetry", "--skip-version-check", "--output", str(workdir / self.report), str(folder)],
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
        return Outcome(cases, {"files": len(results)}, "trivy database", checked=len(results))
