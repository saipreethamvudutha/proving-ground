"""Schemathesis: calls every operation in an API's own description, with normal and with broken requests, and compares the answers with it."""
import base64
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from ..config import ROOT
from ..keys import SIGNED_IN, STAND_IN, root_of
from .base import Case, Command, Outcome
from .sandboxed import TARGET, Sandboxed, pinned

# What a broken rule means for security: level, CWE and the reason. Schemathesis has levels of its own, which are kept in the evidence.
RULES = {
    "ignored_auth": ("high", "CWE-306", "The description asks for an account, but the call worked without one"),
    "object_level_authorization": ("high", "CWE-639", "One account can reach what belongs to another"),
    "use_after_free": ("medium", "CWE-672", "Something that was deleted can still be used"),
    "not_a_server_error": ("medium", "CWE-755", "A request can make the server fail. Look in its log for the cause, which may be worse than the crash"),
    "negative_data_rejection": ("low", "CWE-20", "Input that breaks the API's own rules was accepted"),
    "missing_required_header": ("low", "CWE-20", "A header that the description calls required is not checked"),
    "response_schema_conformance": ("low", "CWE-213", "The answer is not what the description says. Look for data that should have stayed inside"),
}
OTHER = ("info", None, "The API does not behave as its description says")
CHAINS = ("use_after_free", "ensure_resource_availability")  # these need one call after another
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def text_of(part, size: int = 2000) -> str:
    raw = part.get("$base64") if isinstance(part, dict) else None
    return base64.b64decode(raw).decode("utf-8", "replace")[:size] if isinstance(raw, str) else ""


class Schemathesis(Sandboxed):
    name = "schemathesis"
    version = pinned("schemathesis")
    title = "Schemathesis"
    category = "security"
    target_kind = "api"
    uses_model = False
    timeout_s = 1800
    official_ui = "Schemathesis's own HTML report"

    def command(self, run, target, workdir: Path) -> Command:
        root = getattr(target, "root", None) or root_of(target)  # a run with an account goes through the door of keys.py
        args = ["python", "run.py", TARGET, target.base_url[len(root):], "--checks", "all", "--continue-on-failure", "--max-examples", str(max(1, min(int(run.params.get("examples", 50)), 500))),
                "--seed", "1", "--workers", "4", "--request-timeout", "20", "--generation-database", "none", "--no-color", "--report", "json,ndjson,html",
                "--report-json-path", "report.json", "--report-ndjson-path", "events.ndjson", "--report-html-path", "html"]
        if rule := run.params.get("rule"):
            check, method, path = (str(rule).split(" ", 2) + ["", ""])[:3]
            if not re.fullmatch(r"[a-z_]{3,60}", check) or method not in METHODS or not re.fullmatch(r"/[^\s]{0,300}", path):
                raise ValueError("unknown rule")
            args[args.index("all")] = check
            if check not in CHAINS:
                args += ["--include-method", method, "--include-path", path]
        if session := getattr(run, "session", None):
            args += ["--header", f"{session.name}: {session.value.split(' ')[0] + ' ' if ' ' in session.value and session.name != 'Cookie' else ''}{STAND_IN}"]
        elif run.params.get("suite") == SIGNED_IN:
            raise ValueError("this run has no test account")
        here = ROOT / "tools/schemathesis"
        cmd = self.sandboxed(run, workdir, args, ["report.json", "events.ndjson", "html", "api.json"], [[str(here / n), n] for n in ("run.py", "schemathesis.toml")], target=target, ok_codes=(0, 1))
        spec = json.loads((workdir / "sandbox.json").read_text("utf-8"))
        spec["routes"]["target"] = root
        spec["max_denied"] = 5000  # broken addresses are part of the test, and the sandbox keeps the worst of them back
        (workdir / "sandbox.json").write_text(json.dumps(spec, indent=1), "utf-8")
        return cmd

    def files(self, workdir):
        page = workdir / "html/index.html"
        if page.is_file():
            page.replace(workdir / "schemathesis.html")
        return [workdir / n for n in ("report.json", "events.ndjson", "schemathesis.html", "api.json")]

    def collect(self, run, workdir):
        if not all((workdir / n).is_file() for n in ("report.json", "events.ndjson", "api.json")):
            return Outcome([], broken="Schemathesis wrote no report. See console.log")
        report, about = (json.loads((workdir / n).read_text("utf-8")) for n in ("report.json", "api.json"))
        refused, lost, spent = asked(workdir / "requests.jsonl")
        tried, worked, guarded, bad, kept_back = {}, set(), set(), {}, 0
        with (workdir / "events.ndjson").open(encoding="utf-8") as lines:
            for line in lines:
                seen = (json.loads(line).get("ScenarioFinished") or {}).get("recorder")
                if not seen:
                    continue
                label, calls = seen["label"], seen.get("interactions") or {}
                for call, x in calls.items():
                    ours = by_sandbox(x, refused)
                    kept_back += ours
                    place = (seen.get("cases") or {}).get(call, {})
                    op = operation(place, label)
                    tried[op] = tried.get(op, 0) + (not ours)
                    code = int(x.get("status_code") or 0)
                    if not ours and 200 <= code < 300:
                        worked.add(op)
                    if not ours and code in (401, 403):
                        guarded.add(op)
                for call, checks in (seen.get("checks") or {}).items():
                    x = calls.get(call) or {}
                    if by_sandbox(x, refused):
                        continue  # the sandbox answered, not the API
                    for c in checks:
                        if c.get("status") != "failure":
                            continue
                        why = (c.get("failure_info") or {}).get("failure") or {}
                        row = bad.setdefault((c["name"], why.get("operation") or operation((seen.get("cases") or {}).get(call, {}), label)), {"why": why, "x": x, "places": 0})
                        row["places"] += 1
        cases, signed = [], run.params.get("suite") == SIGNED_IN
        for (check, op), row in sorted(bad.items()):
            level, cwe, reason = RULES.get(check, OTHER)
            q, a, rule = row["x"].get("request") or {}, row["x"].get("response") or {}, f"{check} {op}"
            at = urlsplit(str(q.get("uri") or ""))
            sent = f"{q.get('method')} {at.path.removeprefix('/target')}{'?' + at.query if at.query else ''}"
            title = str(row["why"].get("title") or check.replace("_", " "))
            cases.append(Case(rule[:200], False, {
                "rule": rule, "message": f"{title}: {op}", "severity": level, "tool_severity": row["why"].get("severity"), "places": row["places"], "matched": op,
                "input": f"{sent}\n{text_of(q.get('body'))}".strip()[:2500], "output": f"{a.get('status_code')} {text_of(a.get('content'))}".strip(), "reason": str(row["why"].get("message") or "")[:2000]}, "events.ndjson", finding={
                "identity": ["api", check, op, *([SIGNED_IN] if signed else [])], "rule": rule, "category": "api", "title": f"{title}: {op}{' (with an account)' if signed else ''}"[:300], "severity": level, "severity_reason": reason, "location": op[:390],
                "refs": {"cwe": [cwe] if cwe else [], "url": "https://schemathesis.readthedocs.io/en/stable/reference/checks/"}}))
        broken_ops = {op for _, op in bad}
        cases += [Case(f"{op} as described"[:200], True, {"matched": op, "tests": n}, "events.ndjson") for op, n in sorted(tried.items()) if n and op not in broken_ops and not run.params.get("rule")]
        ops, errors = report["operations"], report.get("errors") or []
        problems = [f"{len(errors)} operations could not be tested, for example: {json.dumps(errors[0])[:300]}"] if errors else []
        if not report.get("complete") or report.get("stop_reason") != "completed":
            problems.append("the test did not finish")
        if spent:
            problems.append(f"{spent} calls were not made, because one run may only make a limited number. Choose fewer calls per operation")
        rule = run.params.get("rule")
        if not ops.get("tested") or not sum(tried.values()):
            problems.append("this operation is no longer in the description. Check it by hand" if rule else "no operation was tested")
        silent = sorted(op for op, n in tried.items() if op not in worked)
        if rule and not problems and not bad:
            op = rule.split(" ", 1)[1]
            if rule.startswith(CHAINS):  # one quiet run does not show that the chain was walked again
                problems.append("this retest can not show that the same chain of calls was repeated. Check it by hand")
            elif rule.startswith("ignored_auth") and op not in guarded:
                problems.append("no call without an account was refused, so the retest proves nothing")
            elif op not in worked and (signed or not rule.startswith("ignored_auth")):  # refused before the flaw could show
                problems.append("no normal call to this operation worked, so the retest proves nothing")
            else:
                cases.append(Case(f"{rule} not found again"[:200], True, {"rule": rule}, "events.ndjson", finding={"rule": rule}))
        gap = [f"{lost} calls got no answer at all, for example because the API crashed or was too slow. Look at the request log."] if lost else []
        if silent and not rule:
            gap.append(f"No call to {', '.join(silent[:5])}{f' and {len(silent) - 5} more' if len(silent) > 5 else ''} succeeded, so only the refusals were tested.")
        if ops.get("tested", 0) < ops.get("selected", 0):
            gap.append(f"Only {ops['tested']} of {ops['selected']} operations were tested.")
        return Outcome(cases, {"operations": ops.get("tested"), "calls": sum(tried.values()), "kept_back": kept_back, "account": signed, **({"partial": " ".join(gap)} if gap else {})},
                       f"{about['title']} {about['version']}"[:80], checked=ops.get("tested") or 0, broken="; ".join(problems)[:800])


def asked(log: Path) -> tuple[int, int, int]:
    """What the worker wrote down about its own refusals. The text of an answer could be made up by the target."""
    refused = lost = spent = 0
    for line in log.read_text("utf-8").splitlines() if log.is_file() else []:
        row = json.loads(line)
        lost += "error" in row
        spent += row.get("denied") == "too many requests in one run"
        refused += "denied" in row
    return refused, lost, spent


def by_sandbox(call: dict, refused: int) -> bool:
    """A call that the sandbox kept back. Without a refusal in its log the API only pretends."""
    a = call.get("response") or {}
    return refused > 0 and int(a.get("status_code") or 0) in (400, 403) and text_of(a.get("content")).startswith(("sandbox: not a", "sandbox: too many"))


def operation(case: dict, label: str) -> str:
    """The operation that a call belongs to. A chain of calls has one label for all of them, so there the call itself tells it."""
    v = case.get("value") or {}
    if re.match(r"(%s) /" % "|".join(METHODS), label):
        return label
    return f"{v.get('method')} {v.get('path')}" if v.get("path") else label
