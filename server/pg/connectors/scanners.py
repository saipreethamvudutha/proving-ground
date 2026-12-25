"""Semgrep, Gitleaks and Trivy: read-only scanners for a local source folder."""
import hashlib
import json
import re
from pathlib import Path

from .. import intel
from ..config import ROOT
from .base import Case, Connector, Outcome, gaps
from .sandboxed import SRC, Sandboxed, inside, pinned

LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info",
         "ERROR": "high", "WARNING": "medium", "INFO": "low"}


def source_folder(target) -> Path:
    """A code target is a folder under data/samples or data/checkouts. The repo itself also holds the answer key."""
    if folder := getattr(target, "folder", None):  # a copy with a suggested change, or merged code. Made by fixes.py
        return folder
    path = (ROOT / target.base_url).resolve()
    if not path.is_dir() or not any(path.is_relative_to(ROOT / "data" / d) and path != ROOT / "data" / d for d in ("samples", "checkouts")):
        raise ValueError(f"not an allowed source folder: {target.base_url}")
    return path


def image_file(target) -> Path:
    """An image target is an archive made with docker save. Nothing is pulled and nothing in it is started."""
    path = (ROOT / target.base_url).resolve()
    if path.suffix != ".tar" or not path.is_file() or not any(path.is_relative_to(ROOT / "data" / d) for d in ("samples", "images")):
        raise ValueError(f"not an image archive: {target.base_url}. Make one with docker save")
    return path


def vuln_title(pkg: str, title: str) -> str:
    """Published titles often start with the package name already."""
    head, _, rest = title.partition(":")
    return f"{pkg}: {rest.strip()}" if rest and pkg.lower() in head.lower() and len(head) < 40 else f"{pkg}: {title}"


def list_files(folder: Path) -> set[str]:
    return {n for p in folder.rglob("*") if p.is_file() and not (n := p.relative_to(folder).as_posix()).startswith(".git/")}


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


class Semgrep(Sandboxed, Scanner):
    name, title, version = "semgrep", "Semgrep", pinned("semgrep")
    report = "semgrep.json"
    source_keys = ("lines", "metavars", "dataflow_trace", "fix")
    rules = ("python", "javascript", "typescript", "java", "go", "ruby", "php", "csharp", "kotlin", "dockerfile/security", "yaml/github-actions/security", "yaml/kubernetes/security", "yaml/docker-compose/security")
    kinds = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt")  # a file of these that was not read is a gap

    def command(self, run, target, workdir):
        folder = source_folder(target)
        (workdir / "meta.json").write_text(json.dumps({"folder": str(folder)}))
        configs = [x for r in self.rules for x in ("--config", f"/rules/{r}")]
        return self.sandboxed(run, workdir, ["semgrep", "scan", "--metrics=off", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--max-target-bytes=0", "--disable-nosem", "--json",
                                             "--project-root", SRC, "--output", self.report, *configs, SRC], [self.report], [[str(folder), "src"]],
                              env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})

    def collect(self, run, workdir):
        data = json.loads((workdir / self.report).read_text("utf-8"))
        folder = Path(json.loads((workdir / "meta.json").read_text())["folder"])
        cases = []
        for r in data["results"]:
            file, line, extra = inside(r["path"], folder), r["start"]["line"], r["extra"]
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
        scanned = {inside(p, folder) for p in data["paths"]["scanned"]}
        partly = {inside(e["path"], folder) for e in data["errors"] if e.get("path")}  # for example a line it could not parse
        present = list_files(folder)
        partly |= {f for f in present - scanned if f.endswith(self.kinds) or Path(f).name == "Dockerfile"}
        bad = [e for e in data["errors"] if e.get("level") == "error"]
        commit = (ROOT / "tools/semgrep-rules.commit").read_text().strip()[:12]
        return Outcome(cases, {"files": len(scanned), **gaps(partly)}, f"semgrep-rules@{commit}", checked=len(scanned),
                       scanned=scanned - partly, present=present,
                       broken=f"{len(bad)} rules or files could not be checked" if bad else "")


class Gitleaks(Sandboxed, Scanner):
    name, title, version = "gitleaks", "Gitleaks", "8.30.1"
    build = 3
    report = "gitleaks.json"

    def command(self, run, target, workdir):
        folder = source_folder(target)
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "folder": str(folder)}))
        (workdir / "rules.toml").write_text("[extend]\nuseDefault = true\n")  # the target's own config must not switch rules off
        # Redacted: evidence must never hold a usable secret.
        return self.sandboxed(run, workdir, ["gitleaks", "dir", SRC, "--redact", "--no-banner", "--config", "rules.toml", "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", self.report],
                              [self.report], [[str(folder), "src"], ["rules.toml", "rules.toml"]], ok_codes=(0, 1))

    def collect(self, run, workdir):
        meta = json.loads((workdir / "meta.json").read_text())
        cases = []
        for f in json.loads((workdir / self.report).read_text("utf-8")):
            file = inside(f["File"], Path(meta["folder"]))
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


# The repository is hostile too. Its own settings, attributes and replaced objects must not hide a commit or a file.
GIT = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_COUNT": "5", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*", "GIT_CONFIG_KEY_1": "color.ui", "GIT_CONFIG_VALUE_1": "false",
       "GIT_CONFIG_KEY_2": "diff.noprefix", "GIT_CONFIG_VALUE_2": "false", "GIT_CONFIG_KEY_3": "diff.mnemonicPrefix", "GIT_CONFIG_VALUE_3": "false", "GIT_CONFIG_KEY_4": "core.fsmonitor", "GIT_CONFIG_VALUE_4": "false"}
HISTORY = """
import json, os, subprocess, sys
if os.path.exists("src/.git/info/grafts"): os.remove("src/.git/info/grafts")
ask = lambda *a: subprocess.run(["git", "-C", "src", *a], capture_output=True, text=True, check=True).stdout.split()
json.dump({"commits": ask("rev-list", "--all"), "shallow": ask("rev-parse", "--is-shallow-repository") == ["true"]}, open("commits.json", "w"))
sys.exit(subprocess.run(sys.argv[1:]).returncode)
"""


class GitHistory(Sandboxed, Scanner):
    """The place of a finding is its commit. Changing the file repairs nothing, because the commit still holds the secret."""
    name, title, version = "gitleaks-history", "Gitleaks, git history", Gitleaks.version
    pack, build = "gitleaks", Gitleaks.build
    report = "history.json"
    source_keys = ("Message", "Author", "Email")  # a commit message can hold a secret too, and names are personal data

    def command(self, run, target, workdir):
        folder = source_folder(target)
        if not (folder / ".git").is_dir():
            raise ValueError(f"{target.base_url} has no git history. Put a full clone there, with its .git folder")
        (workdir / "meta.json").write_text(json.dumps({"ignores": sorted(f for f in list_files(folder) if f.endswith(".gitleaksignore"))}))
        (workdir / "rules.toml").write_text("[extend]\nuseDefault = true\n")
        return self.sandboxed(run, workdir, ["python", "-c", HISTORY, "gitleaks", "git", SRC, "--log-opts=--full-history --all --text --no-ext-diff --no-textconv", "--redact", "--no-banner", "--config", "rules.toml",
                                             "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", self.report], [self.report, "commits.json"], [[str(folder), "src"], ["rules.toml", "rules.toml"]], env=GIT, ok_codes=(0, 1))

    def collect(self, run, workdir):
        meta, seen = (json.loads((workdir / n).read_text("utf-8")) for n in ("meta.json", "commits.json"))
        cases, commits = [], {c[:12] for c in seen["commits"]}
        for f in json.loads((workdir / self.report).read_text("utf-8")):
            commit, file, line, rule = f["Commit"][:12], f["File"], f["StartLine"], f["RuleID"]
            cases.append(Case(f"{rule} {commit} {file}:{line}", False, {"file": file, "line": line, "rule": rule, "commit": commit, "message": f"{f['Description']} Added in commit {commit} on {f['Date'][:10]}."}, self.report, finding={
                "identity": ["history", commit, file, rule, str(line)], "rule": rule, "category": "secret", "title": f"Secret in git history: {rule.replace('-', ' ')}", "severity": "high",
                "severity_reason": "Everyone with a copy of the repository can read it, also after the file was changed. Replace the secret first.",
                "location": f"{commit}:{file}:{line}", "refs": {"cwe": ["CWE-798"]}}))
        log = (workdir / "console.log").read_text("utf-8", "replace") if (workdir / "console.log").is_file() else ""
        lost = "partial scan" in log or not re.search(r"scanned ~[1-9]\d* bytes", log)
        gap = gaps(ignores=meta["ignores"])
        if seen["shallow"]:
            gap["partial"] = f"{gap.get('partial', '')} The clone is shallow, so older commits are missing.".strip()
        return Outcome(cases, {"commits": len(commits), **gap}, "gitleaks built-in rules", checked=0 if lost else len(commits), scanned=set() if gap or lost else commits, present=commits,
                       broken="Gitleaks could not read the whole history" if lost else "")


class Trivy(Sandboxed, Scanner):
    name, title, version = "trivy", "Trivy", "0.77.0"
    report = "trivy.json"
    source_keys = ("Code",)

    def command(self, run, target, workdir):
        folder = source_folder(target)
        quiet = sorted(f for f in list_files(folder) if b"trivy:ignore" in (folder / f).read_bytes())
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "ignores": quiet}))
        # Secrets are left to Gitleaks, so the same check does not run twice.
        return self.sandboxed(run, workdir, ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", "--list-all-pkgs", "--disable-telemetry", "--skip-version-check",
                                             "--skip-db-update", "--skip-check-update", "--cache-backend", "memory", "--output", self.report, SRC],
                              [self.report, ["/cache/db/metadata.json", "trivy-db.json"]], [[str(folder), "src"]], env={"TRIVY_CACHE_DIR": "/cache"})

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
        meta, db = json.loads((workdir / "meta.json").read_text()), workdir / "trivy-db.json"
        day = json.loads(db.read_text())["UpdatedAt"][:16] if db.is_file() else "date unknown"
        return Outcome(cases, {"files": len(results), **gaps(ignores=meta["ignores"])}, f"trivy-db {day}", checked=len(results),
                       scanned={r["Target"] for r in results} - set(meta["ignores"]), present=set(meta["files"]))


class TrivyImage(Trivy):
    name, title = "trivy-image", "Trivy, container images"
    pack = "trivy"
    target_kind = "image"
    report = "image.json"
    source_keys = ("Code", "Match", "Env", "history")  # an image can hold secrets in its settings too

    def command(self, run, target, workdir):
        (workdir / "meta.json").write_text(json.dumps({"files": [], "ignores": []}))
        return self.sandboxed(run, workdir, ["trivy", "image", "--input", "image.tar", "--scanners", "vuln,secret", "--format", "json", "--quiet", "--list-all-pkgs", "--disable-telemetry", "--skip-version-check",
                                             "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--cache-backend", "memory", "--output", self.report],
                              [self.report, ["/cache/db/metadata.json", "trivy-db.json"]], [[str(image_file(target)), "image.tar"]], env={"TRIVY_CACHE_DIR": "/cache", "TMPDIR": "/work"})

    def collect(self, run, workdir):
        out = super().collect(run, workdir)
        data = json.loads((workdir / self.report).read_text("utf-8"))
        for res in data.get("Results") or []:
            for x in res.get("Secrets") or []:
                file, line = res["Target"], x.get("StartLine") or 0
                out.cases.append(Case(f"{x['RuleID']} {file}:{line}", False, {"file": file, "line": line, "rule": x["RuleID"], "message": f"{x['Title']} inside the image", "severity": x["Severity"]}, self.report, finding={
                    "identity": ["image-secret", file, x["RuleID"]], "rule": x["RuleID"], "category": "secret", "title": f"Secret inside a container image: {x['Title']}", "severity": "high",
                    "severity_reason": "Everyone who can pull the image can read it, also when a later layer deletes the file. Replace the secret first.", "location": f"{file}:{line}", "refs": {"cwe": ["CWE-798"]}}))
        system = (data.get("Metadata") or {}).get("OS") or {}
        if not system.get("Family"):
            out.summary["partial"] = "The system in the image is unknown, so only packages of programming languages were checked."
        out.summary["system"] = f"{system.get('Family', 'unknown')} {system.get('Name', '')}".strip()
        out.present = {r["Target"] for r in data.get("Results") or []}
        return out
