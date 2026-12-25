"""Kubescape: reads the settings of a Kubernetes cluster from files. It never connects to a cluster."""
import json
import re
from pathlib import Path

from .base import Case, Outcome, gaps
from .sandboxed import SRC, Sandboxed
from .scanners import LEVEL, Scanner, list_files, source_folder

RULES = "2.0.39"  # release of kubescape/regolibrary inside the image
LOOKS = re.compile(rb"^apiVersion\s*:.*?^kind\s*:|^kind\s*:.*?^apiVersion\s*:", re.M | re.S)


class Kubescape(Sandboxed, Scanner):
    name, title, version = "kubescape", "Kubescape", "4.0.23"
    report = "kubescape.json"
    source_keys = ("object",)  # a copy of the settings, which can hold passwords

    def command(self, run, target, workdir):
        folder = source_folder(target)
        yaml = {f for f in list_files(folder) if Path(f).suffix in (".yaml", ".yml", ".json")}
        ours = sorted(f for f in yaml if LOOKS.search((folder / f).read_bytes()[:2_000_000]))
        if not ours:
            raise ValueError(f"{target.base_url} holds no settings of Kubernetes")
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(list_files(folder)), "ours": ours, "charts": sorted(f for f in list_files(folder) if Path(f).name == "Chart.yaml")}))
        return self.sandboxed(run, workdir, ["kubescape", "scan", "framework", "nsa,mitre", SRC, "--use-artifacts-from", "/rules", "--keep-local", "--format", "json", "--format-version", "v2", "--output", self.report],
                              [self.report], [[str(folder), "src"]], env={"HOME": "/work", "KS_SKIP_UPDATE_CHECK": "1", "KS_DOWNLOAD_ARTIFACTS": "0"})

    def collect(self, run, workdir):
        meta = json.loads((workdir / "meta.json").read_text())
        if not (workdir / self.report).is_file():
            return Outcome([], broken="Kubescape wrote no report")
        data = json.loads((workdir / self.report).read_text("utf-8"))
        where = {r["resourceID"]: (r.get("source") or {}).get("relativePath", "").replace("\\", "/") for r in data.get("resources") or []}
        cases, skipped = [], set()
        for r in data.get("results") or []:
            file, thing = where.get(r["resourceID"]) or "unknown file", "/".join(r["resourceID"].split("/")[-3:]).strip("/")  # namespace, kind and name
            for c in r["controls"]:
                state, rule = c["status"]["status"], c["controlID"]
                if state == "skipped":
                    skipped.add(rule)
                if state != "failed":
                    continue
                paths = [p for x in c["rules"] if x.get("status") == "failed" for p in x.get("paths") or []]
                fix = [f"Remove {p['deletePath']}" for p in paths if p.get("deletePath")] + [f"Set {p['fixPath']['path']} to {p['fixPath']['value']}" for p in paths if (p.get("fixPath") or {}).get("path")]
                level = LEVEL.get(str(c.get("severity")).upper(), "medium")
                cases.append(Case(f"{rule} {thing}"[:200], False, {"file": file, "rule": rule, "message": f"{c['name']}: {thing}", "severity": c.get("severity"), "fix": "; ".join(dict.fromkeys(fix))[:1500] or None}, self.report, finding={
                    "identity": ["cluster", file, thing, rule], "rule": rule, "category": "infra", "title": f"{c['name']}: {thing.split('/')[-1]}"[:300], "severity": level, "severity_reason": f"Rated {c.get('severity')} by Kubescape",
                    "location": f"{file}: {thing}"[:390], "refs": {"url": f"https://kubescape.io/docs/controls/{rule.lower()}/"}}))
        read = {f for f in where.values() if f}
        gap = gaps(set(meta["ours"]) - read)
        words = [gap.get("partial", "")]
        if meta["charts"]:
            words.append("Values of Helm charts were taken from their defaults.")
        if skipped:
            words.append(f"{len(skipped)} checks need a person or settings of your own: {', '.join(sorted(skipped)[:5])}.")
        partial = " ".join(w for w in words if w)
        return Outcome(cases, {"files": len(read), "things": len(where), **({"partial": partial} if partial else {})}, f"regolibrary {RULES}", checked=len(where), scanned=read, present=set(meta["files"]),
                       broken="the rules could not be loaded completely" if (data.get("scanCoverage") or {}).get("policyDegradations") else "")
