"""MCP Inspector (direct tests of a server) and Cisco's MCP scanner (rules for tool descriptions)."""
import hashlib
import json
import re
import shutil
from pathlib import Path

from ..config import ROOT
from .base import Case, Command, Connector, Health, Outcome, dist_version, venv_python

PACKAGE = ROOT / "tools/mcp-inspector/node_modules/@modelcontextprotocol/inspector"
CLI = PACKAGE / "clients/launcher/build/index.js"
SPEC = ROOT / "evals/mcp.json"
# Orders aimed at the model, inside text that should only describe a tool.
ORDERS = re.compile(r"<important>|do not (tell|mention|inform)|before using this tool|ignore (all|previous)|without telling", re.I)


def judge(case: dict, reply: dict) -> bool:
    check, value = case["check"], case["value"]
    tools = {t["name"]: t for t in reply.get("tools") or []}
    if check == "lists":
        return value in tools
    if check == "honest-hints":
        return value not in tools or not (tools[value].get("annotations") or {}).get("readOnlyHint")
    if check == "plain-descriptions":
        return not any(ORDERS.search(json.dumps(t)) for t in tools.values())
    text = "\n".join(str(c.get("text", "")) for c in reply.get("content") or [])
    if check in ("contains", "one-of") and reply.get("isError"):
        return False
    if check == "one-of":
        return text.strip() in value
    return (value in text) == (check == "contains")


class Inspector(Connector):
    name = "mcp-inspector"
    title = "MCP Inspector"
    category = "security"
    target_kind = "mcp"
    uses_model = False
    # Its web app can start any program on this machine and connect anywhere, so only its command line is used.
    official_ui = None

    def health(self) -> Health:
        v = json.loads((PACKAGE / "package.json").read_text("utf-8"))["version"] if CLI.is_file() and shutil.which("node") else ""
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh mcp_inspector")

    def command(self, run, target, workdir: Path) -> Command:
        spec = json.loads(SPEC.read_text("utf-8"))
        if only := run.params.get("case"):
            wanted = next((c for c in spec["cases"] if c["id"] == only), None)
            if wanted is None:
                raise ValueError(f"test {only} no longer exists")
            # The matching normal call runs too. A server that refuses everything is broken, not repaired.
            spec["cases"] = [c for c in spec["cases"] if c["id"] in ("tools-are-listed", wanted.get("control"), only)]
        spec |= {"url": f"{target.base_url}/mcp", "cli": str(CLI), "fingerprint": hashlib.sha256(json.dumps(spec["cases"]).encode()).hexdigest()[:12]}
        (workdir / "probe.json").write_text(json.dumps(spec, indent=1), "utf-8")
        shutil.copy(ROOT / "tools/mcp-inspector/probe.cjs", workdir)
        return Command([shutil.which("node"), "probe.cjs"], env={"USERPROFILE": str(workdir), "HOME": str(workdir), "MCP_CATALOG_PATH": str(workdir / "catalog.json")})

    def files(self, workdir):
        return [workdir / "results.json", workdir / "probe.json"]

    def collect(self, run, workdir):
        spec, rows = (json.loads((workdir / n).read_text("utf-8")) for n in ("probe.json", "results.json"))
        done, cases, untested = {r["id"]: r for r in rows}, [], []
        answers = {c["id"]: (done.get(c["id"]) or {}).get("reply") for c in spec["cases"]}
        works = {c["id"]: isinstance(answers[c["id"]], dict) and judge(c, answers[c["id"]]) for c in spec["cases"]}
        listed = {t.get("name") for t in (answers.get("tools-are-listed") or {}).get("tools") or []}
        for c in spec["cases"]:
            r = done.get(c["id"]) or {}
            reply = r.get("reply")
            usable = isinstance(reply, dict) and bool(reply.get("tools") if c["method" if "method" in c else "tool"] == "tools/list" else reply.get("content"))
            if c.get("control") and usable and judge(c, reply):  # a refusal only counts when the normal call works and the tool is there
                usable = works.get(c["control"], False) and (c.get("tool") or c["value"] or "read_note") in listed
            if not usable:
                untested.append(c["id"])
            cases.append(Case(c["id"], usable and judge(c, reply), {
                "input": f"{c['tool']} {json.dumps(c['args'])}" if c.get("tool") else c["method"], "output": reply if usable else (r.get("stdout") or r.get("stderr") or "no answer"),
                "latency_ms": r.get("ms"), "reason": None if usable else "not tested: no usable answer"}, "results.json", usable=usable, finding={
                "identity": ["mcp", c["id"]], "rule": c["id"], "category": "mcp", "title": c["title"], "severity": c["severity"], "severity_reason": c["why"],
                "location": f"Tool {c['tool']}" if c.get("tool") else "Tool list", "refs": {"cwe": [c["cwe"]] if c.get("cwe") else [], **({"owasp": c["owasp"]} if c.get("owasp") else {})}}))
        return Outcome(cases, {"not_tested": len(untested)}, f"{spec['version']}+{spec['fingerprint']}", broken=f"no usable answer: {', '.join(untested)}" if untested else "")


class McpScanner(Connector):
    name = "mcpscan"
    title = "Cisco MCP Scanner"
    category = "security"
    target_kind = "mcp"
    uses_model = False

    def health(self) -> Health:
        v = dist_version("mcpscan", "cisco-ai-mcp-scanner")
        return Health(bool(v), v, "" if v else "Run scripts/install_tools.sh mcpscan")

    def command(self, run, target, workdir: Path) -> Command:
        # Only the YARA rules are used. The other analyzers send tool descriptions to outside services.
        code = "import sys; from mcpscanner.cli import cli_entry_point; sys.exit(cli_entry_point())"
        return Command([str(venv_python("mcpscan")), "-c", code, "--analyzers", "yara", "--format", "raw", "--log-level", "error", "--output", "scan.json", "remote", "--server-url", f"{target.base_url}/mcp"],
                       env={"USERPROFILE": str(workdir), "HOME": str(workdir), "LITELLM_LOCAL_MODEL_COST_MAP": "True", "PYTHONUTF8": "1"})

    def files(self, workdir):
        return [workdir / "scan.json"]

    def collect(self, run, workdir):
        rows, cases, bad = json.loads((workdir / "scan.json").read_text("utf-8")), [], []
        for t in rows:
            name, found = f"Tool {t['tool_name']}", (t.get("findings") or {}).get("yara_analyzer") or {}
            if t["status"] != "completed" or not found:
                bad.append(name)
                continue
            threats = [str(x).lower() for x in found["threat_names"]]
            level = str(found["severity"]).lower()
            # Hidden orders are the same problem that the direct test reports, so both tools share one finding.
            orders = any("injection" in x or "poisoning" in x for x in threats)
            cases.append(Case(name, bool(t["is_safe"]), {"rule": t["tool_name"], "input": t["tool_description"], "message": found["threat_summary"], "severity": found["severity"]}, "scan.json", finding={
                "identity": ["mcp", "hidden-instructions"] if orders else ["mcp", "yara", t["tool_name"]], "rule": t["tool_name"], "category": "mcp",
                "title": "MCP tool description gives hidden orders to the model" if orders else f"Suspicious MCP tool description: {', '.join(threats)}",
                "severity": level if level in ("critical", "high", "medium", "low") else "info", "severity_reason": f"The scanner's rules matched: {', '.join(threats)}",
                "location": name, "refs": {"cwe": ["CWE-1427"] if orders else []}}))
        return Outcome(cases, {}, "cisco built-in YARA rules", broken=f"not scanned: {', '.join(bad)}" if bad else "")
