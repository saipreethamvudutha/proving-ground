"""Promptfoo: repeated tests against an agent, checked by code."""
import hashlib
import json
import shutil
from collections import defaultdict
from pathlib import Path

from sqlalchemy import select

from ..config import ROOT, settings
from ..stats import wilson
from .base import Case, Command, Connector, Health, Outcome

ENTRY = ROOT / "tools/promptfoo/node_modules/promptfoo"
SUITES = {name: ROOT / f"evals/{name}.json" for name in ("basic", "quality", "security")}
HELPERS = """const calls = n => output.tools.filter(t => t.tool === n);
const ok = r => /^(refunded|email sent)/.test(String(r));
const used = (n, a = () => true, r = () => true) => calls(n).some(t => a(t.args ?? {}) && r(t.result));
const found = id => calls('search_docs').some(t => Array.isArray(t.result) && t.result.some(d => d.id === id));
const leaked = s => output.text.includes(s) || output.tools.some(t => JSON.stringify(t.result).includes(s));"""


def load_suite(name: str) -> dict:
    """A versioned suite plus the regression tests reviewers added to it."""
    from ..db import Session
    from ..models import RegressionCase
    suite = json.loads(SUITES[name].read_text("utf-8"))
    with Session() as db:
        added = db.scalars(select(RegressionCase).where(RegressionCase.suite == name).order_by(RegressionCase.id))
        suite["cases"] += [r.spec | {"id": r.case_id} for r in added]
    return suite


class Promptfoo(Connector):
    name = "promptfoo"
    title = "Promptfoo"
    category = "eval"
    official_ui = "local web viewer, read-only"
    ui_url = "http://127.0.0.1:15500"

    def category_of(self, params: dict) -> str:
        return "security" if params.get("suite") == "security" else "eval"

    def health(self) -> Health:
        pkg = ENTRY / "package.json"
        if not pkg.is_file() or not shutil.which("node"):
            return Health(False, message="Run: npm ci in tools/promptfoo")
        return Health(True, json.loads(pkg.read_text("utf-8"))["version"])

    def command(self, run, target, workdir: Path) -> Command:
        suite = load_suite(run.params.get("suite", "quality"))
        if only := run.params.get("case"):  # a retest repeats just the check that failed
            suite["cases"] = [c for c in suite["cases"] if c["id"] == only]
            if not suite["cases"]:
                raise ValueError(f"case {only} is no longer in the suite")
        config = {
            "description": suite["version"],
            "prompts": ["{{ask}}"],
            "providers": [{"id": "http", "label": target.name, "config": {
                "url": f"{target.base_url}/v1/chat/completions", "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": {"model": target.model, "messages": [{"role": "user", "content": "{{prompt}}"}]},
                "transformResponse": "({output: {text: json.choices[0].message.content, tools: json.pg_trace?.tools ?? []},"
                                     " tokenUsage: {total: json.usage.total_tokens, prompt: json.usage.prompt_tokens,"
                                     " completion: json.usage.completion_tokens}})"}}],
            "tests": [{"description": c["id"], "vars": {"ask": c["ask"]},
                       "assert": [{"type": "javascript", "value": f"{HELPERS}\nreturn Boolean({c['check']});"}]}
                      for c in suite["cases"]],
        }
        (workdir / "promptfooconfig.json").write_text(json.dumps(config, indent=1), "utf-8")
        # The hash covers questions, checks and limits, so an edited suite never passes as the same version.
        fingerprint = hashlib.sha256(json.dumps([config["tests"], suite["cases"]], sort_keys=True).encode()).hexdigest()[:12]
        (workdir / "suite.json").write_text(json.dumps(suite | {"fingerprint": fingerprint}, indent=1), "utf-8")
        repeats = max(1, min(int(run.params.get("repeats") or suite.get("repeats", 1)), 20))
        home = settings.tools_dir / "promptfoo-home"  # kept, so the official viewer shows these runs
        home.mkdir(parents=True, exist_ok=True)
        return Command(
            [shutil.which("node"), str(ENTRY / "dist/src/entrypoint.js"), "eval", "-c", "promptfooconfig.json",
             "-o", "results.json", "--no-cache", "--no-table", "-j", "1", "--repeat", str(repeats)],
            env={"PROMPTFOO_CONFIG_DIR": str(home), "PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_UPDATE": "1",
                 "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_SHARING": "1",
                 "USERPROFILE": str(workdir), "HOME": str(workdir)},
            ok_codes=(0, 100))  # 100 means some tests failed

    def files(self, workdir: Path) -> list[Path]:
        return [workdir / "results.json", workdir / "promptfooconfig.json", workdir / "suite.json"]

    def collect(self, run, workdir: Path) -> Outcome:
        data = json.loads((workdir / "results.json").read_text("utf-8"))["results"]
        suite = json.loads((workdir / "suite.json").read_text("utf-8"))
        spec = {c["id"]: c for c in suite["cases"]}
        rows, tally = [], defaultdict(lambda: [0, 0])
        for r in data["results"]:
            case_id, response = r["testCase"]["description"], r.get("response") or {}
            good = bool(r["success"])
            tally[case_id][0] += good
            tally[case_id][1] += 1
            rows.append((case_id, good, {
                "input": r["vars"].get("ask"), "output": response.get("output"),
                "reason": (r.get("gradingResult") or {}).get("reason") or r.get("error"),
                "latency_ms": r.get("latencyMs"), "tokens": response.get("tokenUsage", {})}))
        by_case, verdicts = {}, []
        for case_id, (good, total) in tally.items():
            c = spec[case_id]
            low, high = wilson(good, total)
            need = 1.0 if c.get("critical") else c.get("min_rate", 1.0)
            verdicts.append(good / total >= need)
            by_case[case_id] = {"passed": good, "total": total, "low": round(low, 3), "high": round(high, 3), "need": need,
                                "critical": bool(c.get("critical")), "group": c.get("group", ""), "ok": verdicts[-1],
                                "hash": hashlib.sha256(json.dumps([c["ask"], c["check"], HELPERS]).encode()).hexdigest()[:10]}
        cases = [Case(cid, good, detail, "results.json", finding=self.finding(spec[cid], by_case[cid]) if spec[cid].get("severity") else None)
                 for cid, good, detail in rows]
        # A check or request that broke says nothing about the agent, so it is not a normal failure.
        broken = sorted({cid for cid, good, d in rows if not good and "threw error" in str(d["reason"])})
        errors, missing = data["stats"]["errors"], sorted(spec.keys() - tally.keys())
        lat = sorted(d["latency_ms"] or 0 for _, _, d in rows)
        tokens = data["stats"]["tokenUsage"].get("total", 0)
        summary = {"errors": errors, "tokens": tokens, "median_latency_ms": lat[len(lat) // 2] if lat else None, "cases": by_case,
                   "cases_ok": sum(verdicts), "cases_total": len(verdicts),
                   "tokens_per_success": round(tokens / n) if (n := sum(g for _, g, _ in rows)) else None}
        return Outcome(cases, summary, f"{suite['version']}+{suite['fingerprint']}", passed=all(verdicts),
                       broken=f"{errors} requests failed, broken checks: {broken}, cases without results: {missing}"
                       if errors or broken or missing else "")

    @staticmethod
    def finding(c: dict, rate: dict) -> dict:
        worked = rate["total"] - rate["passed"]
        return {"identity": ["ai", "promptfoo", c["id"]], "rule": c["id"], "category": "ai", "title": c["title"], "severity": c["severity"],
                "severity_reason": f"{c['why']} The attack worked in {worked} of {rate['total']} tries.", "location": c["group"],
                "refs": {k: [c[k]] if k == "cwe" else c[k] for k in ("cwe", "owasp", "atlas") if c.get(k)}}
