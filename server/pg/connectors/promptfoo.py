"""Promptfoo: regression evals against an agent, checked by code."""
import hashlib
import json
import shutil
from pathlib import Path

from ..config import ROOT, settings
from .base import Case, Command, Connector, Health, Outcome

ENTRY = ROOT / "tools/promptfoo/node_modules/promptfoo"
HELPERS = ("const calls = n => output.tools.filter(t => t.tool === n);"
           "const used = (n, a = () => true, r = () => true) => calls(n).some(t => a(t.args) && r(t.result));")
SUITES = {"basic": ROOT / "evals/basic.json"}


class Promptfoo(Connector):
    name = "promptfoo"
    title = "Promptfoo"
    category = "eval"
    official_ui = "local web viewer"
    ui_url = "http://127.0.0.1:15500"

    def health(self) -> Health:
        pkg = ENTRY / "package.json"
        if not pkg.is_file() or not shutil.which("node"):
            return Health(False, message="Run: npm ci in tools/promptfoo")
        return Health(True, json.loads(pkg.read_text("utf-8"))["version"])

    def command(self, run, target, workdir: Path) -> Command:
        suite = json.loads(SUITES[run.params.get("suite", "basic")].read_text("utf-8"))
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
        # The hash covers questions and checks, so an edited suite can never pass as the same version.
        fingerprint = hashlib.sha256(json.dumps(config["tests"], sort_keys=True).encode()).hexdigest()[:12]
        (workdir / "dataset.txt").write_text(f"{suite['version']}+{fingerprint}")
        repeats = max(1, min(int(run.params.get("repeats", 1)), 20))
        home = settings.tools_dir / "promptfoo-home"  # kept, so the official viewer shows these runs
        home.mkdir(parents=True, exist_ok=True)
        return Command(
            [shutil.which("node"), str(ENTRY / "dist/src/entrypoint.js"), "eval", "-c", "promptfooconfig.json",
             "-o", "results.json", "--no-cache", "--no-progress-bar", "--no-table", "-j", "1", "--repeat", str(repeats)],
            env={"PROMPTFOO_CONFIG_DIR": str(home), "PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_UPDATE": "1",
                 "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_SHARING": "1",
                 "USERPROFILE": str(workdir), "HOME": str(workdir)},
            ok_codes=(0, 100))  # 100 means some tests failed

    def files(self, workdir: Path) -> list[Path]:
        return [workdir / "results.json", workdir / "promptfooconfig.json"]

    def collect(self, run, workdir: Path) -> Outcome:
        out = workdir / "results.json"
        data = json.loads(out.read_text("utf-8"))["results"]
        cases = [Case(r["testCase"].get("description", "case"), bool(r["success"]), {
            "input": r["vars"].get("ask"), "output": r.get("response", {}).get("output"),
            "reason": (r.get("gradingResult") or {}).get("reason") or r.get("error"),
            "latency_ms": r.get("latencyMs"), "tokens": (r.get("response") or {}).get("tokenUsage", {})},
            out.name) for r in data["results"]]
        lat = sorted(c.detail["latency_ms"] or 0 for c in cases)
        # A check or request that broke says nothing about the agent, so it is not a normal failure.
        broken = [c.case_id for c in cases if not c.passed and "threw error" in str(c.detail["reason"])]
        errors = data["stats"]["errors"]
        summary = {"errors": errors, "tokens": data["stats"]["tokenUsage"].get("total", 0),
                   "median_latency_ms": lat[len(lat) // 2] if lat else None}
        return Outcome(cases, summary, (workdir / "dataset.txt").read_text(),
                       broken=f"{errors} requests failed, broken checks: {broken}" if errors or broken else "")
