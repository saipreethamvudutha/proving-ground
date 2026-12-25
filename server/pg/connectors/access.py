"""Can one customer read what belongs to another? Two test accounts of the same API ask for each other's things.

Scanners can not see this, because every answer looks right. Our own small tool, since no maintained one fits: it only reads.
"""
import json
import re

from ..config import ROOT
from ..keys import SECOND, STAND_IN, root_of
from .base import Case, Outcome
from .sandboxed import TARGET, Sandboxed
from .schemathesis import Schemathesis


class Access(Sandboxed):
    name = "access"
    title = "Two accounts"
    version = "1.0"
    category = "security"
    target_kind = "api"
    uses_model = False
    pack = "schemathesis"  # needs Python and a YAML reader

    @property
    def image(self) -> str:
        return Schemathesis().image

    def command(self, run, target, workdir):
        session = getattr(run, "session", None)
        if not session or not getattr(run, "second", None):
            raise ValueError("this run has no two test accounts")
        rule = str(run.params.get("rule") or "")
        only = rule.removeprefix("GET ")
        if rule and not re.fullmatch(r"/[^\s]{1,300}", only):
            raise ValueError("unknown rule")
        root, kind = getattr(target, "root", None) or root_of(target), session.value.split(" ")[0] + " " if " " in session.value and session.name != "Cookie" else ""
        cmd = self.sandboxed(run, workdir, ["python", "run.py", TARGET, target.base_url[len(root):], session.name, kind + STAND_IN, kind + SECOND, only], ["access.json"],
                             [[str(ROOT / "tools/access/run.py"), "run.py"]], target=target)
        spec = json.loads((workdir / "sandbox.json").read_text("utf-8"))
        spec["routes"]["target"] = root
        (workdir / "sandbox.json").write_text(json.dumps(spec, indent=1), "utf-8")
        return cmd

    def files(self, workdir):
        return [workdir / "access.json"]

    def collect(self, run, workdir):
        report = json.loads((workdir / "access.json").read_text("utf-8"))
        cases, open_to_all, untested = [], [], []
        for op in report["operations"]:
            rule, tried = f"GET {op['path']}", [t for t in op["tried"] if t["own"] == 200]  # the owner has to get it, else a refusal says nothing
            private = [t for t in tried if t["visitor"] != 200]
            if op["note"] == "public":  # the list that it comes from is open to everybody too
                open_to_all.append(op["path"])
                continue
            if bare := [t for t in tried if t["visitor"] == 200 and t.get("visitor_same")]:
                t = bare[0]
                title = f"Everybody can read what belongs to a customer: {rule}"
                cases.append(Case(rule[:200], False, {"rule": rule, "message": title, "severity": "high", "places": len(bare), "matched": rule, "input": f"{rule} with the id {t['id']} of the {t['owner']} account, asked without an account",
                                                      "output": f"Status 200, {t['bytes']} bytes, the same answer that the owner gets. The list of these things is not public"}, "access.json", finding={
                    "identity": ["access", rule], "rule": rule, "category": "api", "title": title[:300], "severity": "high", "severity_reason": "Nobody needs an account to collect the data of all customers", "location": rule[:390],
                    "refs": {"cwe": ["CWE-306"], "url": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"}}))
                continue
            if tried and not private:
                untested.append(f"{op['path']} (a visitor gets another answer than the owner, so a person has to compare)")
                continue
            usable = [t for t in private if t["other"] and t["other"] < 500 and t["other"] != 429]
            leaks = [t for t in usable if 200 <= t["other"] < 300 and t["same"]]
            unclear = [t for t in usable if 200 <= t["other"] < 300 and not t["same"]]
            if leaks:
                t = leaks[0]
                cases.append(Case(rule[:200], False, {"rule": rule, "message": f"One customer can read what belongs to another: {rule}", "severity": "high", "places": len(leaks), "matched": rule,
                                                      "input": f"{rule} with the id {t['id']} of the {t['owner']} account, asked by the other account",
                                                      "output": f"Status {t['other']}, {t['bytes']} bytes, the same answer that the owner gets. A visitor gets status {t['visitor']}"}, "access.json", finding={
                    "identity": ["access", rule], "rule": rule, "category": "api", "title": f"One customer can read what belongs to another: {rule}"[:300], "severity": "high",
                    "severity_reason": "Every customer can collect the data of all others by trying numbers", "location": rule[:390],
                    "refs": {"cwe": ["CWE-639"], "url": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"}}))
            elif usable and not unclear:
                cases.append(Case(rule[:200], True, {"rule": rule, "matched": rule, "tests": len(usable)}, "access.json", finding={"rule": rule}))
            else:
                untested.append(f"{op['path']} ({'the other account got a different answer, so a person has to compare' if unclear else op['note'] or 'it gave no usable answer'})")
        gap = [f"Not tested: {'; '.join(untested[:5])}{f' and {len(untested) - 5} more' if len(untested) > 5 else ''}."] if untested else []
        if report["same_lists"]:
            gap.append(f"Both accounts see the same list at {', '.join(report['same_lists'][:5])}. Check whether that is intended.")
        if run.params.get("rule") and not cases:
            broken = "the retest could not compare the two accounts at this address, so it proves nothing"
        else:
            broken = "" if cases else "nothing could be compared. Each account needs a thing of its own, for example one order"
        return Outcome(cases, {"addresses": len(report["operations"]), "compared": len(cases), "public": len(open_to_all), **({"partial": " ".join(gap)[:1500]} if gap else {})},
                       f"{report['title']} {report['version']}"[:80], checked=len(cases), broken=broken)
