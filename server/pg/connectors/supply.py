"""Syft lists what software is inside. ModelScan reads model files without loading them."""
import json
from pathlib import Path

from ..config import settings
from .base import Case, Command, Health, Outcome, dist_version, gaps, venv_python
from .scanners import EXE, LEVEL, Cached, Scanner, list_files, source_folder


class Syft(Scanner):
    name = "syft"
    title = "Syft"
    report = "sbom.cdx.json"

    def health(self):
        v = Cached.version("syft", ["version"])
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh syft")

    def command(self, run, target, workdir):
        return Command([str(settings.tools_dir / "syft/bin" / f"syft{EXE}"), "scan", f"dir:{source_folder(target)}", "--quiet", "--output", f"cyclonedx-json={workdir / self.report}"],
                       env={"SYFT_CHECK_FOR_APP_UPDATE": "false", "USERPROFILE": str(workdir), "HOME": str(workdir), "LOCALAPPDATA": str(workdir)})

    def collect(self, run, workdir):
        data = json.loads((workdir / self.report).read_text("utf-8"))
        parts = [c for c in data.get("components") or [] if c["type"] != "file"]
        # An inventory has no failures. One row for each package keeps every number linked to its evidence.
        cases = [Case(f"{c['name']} {c.get('version', '')}".strip(), True, {
            "package": c["name"], "installed": c.get("version"), "purl": c.get("purl"),
            "licences": [x.get("license", {}).get("id") or x.get("license", {}).get("name") or x.get("expression") for x in c.get("licenses") or []]}, self.report) for c in parts]
        return Outcome(cases, {"inventory": True, "packages": len(parts)}, f"CycloneDX {data.get('specVersion', '')}")


class ModelScan(Scanner):
    name = "modelscan"
    title = "ModelScan"
    report = "modelscan.json"

    def health(self):
        v = dist_version("modelscan", "modelscan")
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh modelscan")

    def command(self, run, target, workdir):
        folder = source_folder(target)
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "folder": str(folder)}))
        code = "import sys; from modelscan.cli import cli; sys.exit(cli())"
        # 1 means problems were found, 3 means there was no model file to read.
        return Command([str(venv_python("modelscan")), "-c", code, "scan", "-p", str(folder), "--show-skipped", "-r", "json", "-o", str(workdir / self.report)],
                       env={"PYTHONUTF8": "1"}, ok_codes=(0, 1, 3))

    def collect(self, run, workdir):
        meta = json.loads((workdir / "meta.json").read_text())
        if not (workdir / self.report).is_file():
            return Outcome([], broken="ModelScan wrote no report")
        data = json.loads((workdir / self.report).read_text("utf-8"))
        folder, cases = Path(meta["folder"]), []
        clean = lambda p: (Path(p).relative_to(folder) if Path(p).is_absolute() else Path(p)).as_posix()  # noqa: E731
        for i in data["issues"]:
            file, rule = clean(i["source"]), f"{i['module']}.{i['operator']}"
            cases.append(Case(f"{rule} {file}", False, {"file": file, "rule": "unsafe-operator", "message": i["description"], "severity": i["severity"]}, self.report, finding={
                "identity": ["model", file, "unsafe-operator"], "rule": "unsafe-operator", "category": "supply", "title": "Model file runs code when it is loaded", "severity": LEVEL[i["severity"]],
                "severity_reason": f"ModelScan rates it {i['severity']}: {i['description']}", "location": file, "refs": {"cwe": ["CWE-502"]}}))
        scanned = {clean(f) for f in data["summary"]["scanned"].get("scanned_files", [])}
        # A damaged or encrypted model file is skipped without an error. An ordinary file that is no model is not a gap.
        skipped = {clean(x["source"]) for x in data["summary"].get("skipped", {}).get("skipped_files") or [] if x.get("category") != "SCAN_NOT_SUPPORTED"}
        present = set(meta["files"])
        # Inside an archive ModelScan names "model.pt:data.pkl", and the finding names "model.pt".
        scanned |= {f.rsplit(":", 1)[0] for f in scanned} & present
        gone = {f if f in present else f.rsplit(":", 1)[0] for f in skipped}
        errors = [str(e)[:200] for e in data.get("errors") or []]
        return Outcome(cases, {"files": len({f if f in present else f.rsplit(":", 1)[0] for f in scanned}), **gaps(gone)}, "modelscan built-in rules", checked=len(scanned), scanned=scanned - gone, present=present, broken="; ".join(errors))
