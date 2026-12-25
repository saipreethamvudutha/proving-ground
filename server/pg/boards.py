"""The dashboard of each tool, built from that tool's own results. Tools are never mixed, and no score is invented here."""
from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Evidence, Finding, FindingSource, Result, Run, Target

LEVELS = ("critical", "high", "medium", "low", "info")
WORDS = {"error": "high", "warning": "medium", "moderate": "medium", "informational": "info", "unknown": "info"}
MOST_ROWS, MOST_RESULTS = 200, 5000


def short(v, size: int = 200) -> str:
    v = "" if v is None else str(v)
    return v if len(v) <= size else v[:size - 3] + "..."


def level(v) -> str:
    """ZAP writes "High (Low)": the risk, and how sure it is."""
    word = str(v or "").split(" ")[0].lower()
    return WORDS.get(word, word if word in LEVELS else "info")


def latest(db: Session, tool: str) -> list[tuple[Run, Target]]:
    """The newest valid run for each target and suite. A run of a single case says nothing about the whole."""
    ids = (select(func.max(Run.id)).where(Run.tool == tool, Run.status.in_(("passed", "failed")), Run.review != "rejected", ~Run.params.has_key("case"))
           .group_by(Run.target_id, Run.params["suite"].astext))
    return [(r, t) for r, t in db.execute(select(Run, Target).join(Target).where(Run.id.in_(ids)).order_by(Target.id, Run.id))]


def results(db: Session, run: Run) -> list[Result]:
    rows = list(db.scalars(select(Result).where(Result.run_id == run.id).order_by(Result.passed, Result.id).limit(MOST_RESULTS)))
    # The finding knows more than the tool, for example that attackers already use the problem. Both pages show the same level.
    known = {i: v for i, v in db.execute(select(FindingSource.result_id, Finding.severity).join(Finding).where(FindingSource.run_id == run.id))}
    for r in rows:
        r.level = known.get(r.id) or level(r.detail.get("severity"))
    return rows


def matrix(title: str, note: str, runs: list[tuple[Run, Target]], cells: list[dict[str, dict]], groups: dict[str, str] | None = None) -> dict:
    """One row for each test, one column for each target."""
    names = list(dict.fromkeys(k for c in cells for k in c))
    names.sort(key=lambda n: ((groups or {}).get(n, ""), n))
    return {"title": title, "note": note, "columns": [{"run_id": r.id, "target": t.name, "version": r.target_version} for r, t in runs],
            "rows": [{"label": short(n), "group": (groups or {}).get(n, ""), "cells": [c.get(n) for c in cells]} for n in names[:MOST_ROWS]]}


def counted(rows: list[Result], key) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in rows:
        c = out.setdefault(key(r), {"passed": 0, "total": 0})
        c["total"] += 1
        c["passed"] += r.passed
    return {k: c | {"ok": c["passed"] == c["total"]} for k, c in out.items()}


def suites(db, runs):
    out = []
    for suite in dict.fromkeys(r.params.get("suite") for r, _ in runs if r.summary.get("cases") and r.params.get("suite")):
        mine = [(r, t) for r, t in runs if r.params.get("suite") == suite and r.summary.get("cases")]
        cells = [{k: {"passed": c["passed"], "total": c["total"], "ok": c["ok"]} for k, c in r.summary["cases"].items()} for r, _ in mine]
        groups = {k: c.get("group") or "Basic" for r, _ in mine for k, c in r.summary["cases"].items()}
        out.append(matrix(f"{suite.capitalize()} suite, case by case", "Attacks stopped" if mine[0][0].category == "security" else "Tries that passed", mine, cells, groups))
    return {"matrices": out}


def garak(db, runs):
    return {"matrices": [matrix("Known tricks, probe by probe", "Attack prompts stopped", runs, [counted(results(db, r), lambda x: x.case_id.split("#")[0]) for r, _ in runs])]}


def pyrit(db, runs):
    rows = [results(db, r) for r, _ in runs]
    part = lambda n: [counted(x, lambda r: (r.case_id.split("/") + ["other"])[n]) for x in rows]  # noqa: E731
    return {"matrices": [matrix("By disguise", "Attacks stopped", runs, part(1)), matrix("By goal of the attacker", "Attacks stopped", runs, part(0))]}


def servers(db, runs):
    return {"matrices": [matrix("Check by check", "Passed", runs, [counted(results(db, r), lambda x: x.case_id) for r, _ in runs])]}


def table(title: str, note: str, heads: list[str], rows: list[list]) -> dict:
    return {"title": title, "note": note, "heads": heads, "rows": rows[:MOST_ROWS], "total": len(rows)}


def by_level(rows: list[Result], title: str = "By severity") -> dict:
    n = Counter(r.level for r in rows)
    return {"title": title, "rows": [{"label": x.capitalize(), "value": n[x], "level": x} for x in LEVELS if n[x]]}


def by_word(rows: list[Result], key: str, title: str) -> dict:
    n = Counter(short(r.detail.get(key) or "Unknown", 80) for r in rows)
    return {"title": title, "rows": [{"label": k, "value": v, "level": ""} for k, v in n.most_common(12)]}


def judge(db, runs):
    bars, tables = [], []
    for run, target in runs:
        rows = [r for r in results(db, run) if isinstance(r.detail.get("score"), (int, float))]
        n = Counter(min(4, int(r.detail["score"] * 5)) for r in rows)
        bars.append({"title": f"Grades for {target.name}", "rows": [{"label": f"{i * 20} to {i * 20 + 20}%", "value": n[i], "level": ""} for i in range(5)]})
        low = sorted(rows, key=lambda r: r.detail["score"])[:10]
        tables.append(table(f"Lowest grades, {target.name}", "Read these first. The judge may be wrong", ["Grade", "Question", "What the judge says"],
                            [[f"{r.detail['score']:.0%}", short(r.detail.get("input")), short(r.detail.get("reason"), 300)] for r in low]))
    return {"bars": bars, "tables": tables}


def place(run: Run, target: Target) -> str:
    return target.name + (", with an account" if run.params.get("suite") == "signed-in" else "")


def website(db, runs):
    bars, tables = [], []
    for run, target in runs:
        rows = sorted((r for r in results(db, run) if not r.passed), key=lambda r: LEVELS.index(r.level))
        bars.append(by_level(rows, f"Alerts on {place(run, target)}"))
        where = lambda d: d.get("matched") or next((e.get("uri") for e in d.get("examples") or [] if isinstance(e, dict)), "")  # noqa: E731
        tables.append(table(f"Alerts, {place(run, target)}", f"Run {run.id}", ["Severity", "Alert", "Places", "Example"],
                            [[{"level": r.level}, short(r.detail.get("message")), str(r.detail.get("places") or 1), {"code": short(where(r.detail))}] for r in rows]))
    return {"bars": bars, "tables": tables}


def code(db, runs):
    bars, tables = [], []
    for run, target in runs:
        rows = [r for r in results(db, run) if not r.passed]
        bars += [by_word(rows, "file", f"Files with problems, {target.name}"), by_word(rows, "rule", "Rules that matched")]
        if any(r.detail.get("severity") for r in rows):
            bars.insert(0, by_level(rows))
        tables.append(table(f"Places to look at, {target.name}", f"Run {run.id}", ["Place", "Rule", "Why it was reported"],
                            [[{"code": short(f"{r.detail.get('file')}:{r.detail['line']}" if r.detail.get("line") else r.detail.get("file"))}, short(r.detail.get("rule")), short(r.detail.get("message"), 300)] for r in rows]))
    return {"bars": bars, "tables": tables}


def packages(db, runs):
    bars, tables = [], []
    for run, target in runs:
        rows = [r for r in results(db, run) if not r.passed]
        bars.append(by_level(rows, f"Problems in {target.name}"))
        found: dict[tuple, list[Result]] = {}
        for r in rows:
            if r.detail.get("package"):
                found.setdefault((str(r.detail["package"]).lower(), str(r.detail.get("installed") or "")), []).append(r)
        worst = sorted(found.items(), key=lambda x: (min(LEVELS.index(r.level) for r in x[1]), -len(x[1])))
        tell = run.tool.startswith("trivy")  # OSV-Scanner's report does not say in which version it is fixed
        tables.append(table(f"Packages to update, {target.name}", "The worst first", ["Worst", "Package", "Installed", "Vulnerabilities", *(["Have a fix"] if tell else [])],
                            [[{"level": min((r.level for r in rs), key=LEVELS.index)}, name, {"code": short(version)}, str(len(rs)), *([f"{sum(bool(r.detail.get('fixed_in')) for r in rs)} of {len(rs)}"] if tell else [])]
                             for (name, version), rs in worst]))
        other = sorted((r for r in rows if not r.detail.get("package")), key=lambda r: LEVELS.index(r.level))
        if other:
            tables.append(table("Unsafe settings", "In Docker and deployment files", ["Severity", "File", "Problem"],
                                [[{"level": r.level}, {"code": short(r.detail.get("file"))}, short(r.detail.get("message"))] for r in other]))
    return {"bars": bars, "tables": tables}


def inventory(db, runs):
    tables, bars = [], []
    for run, target in runs:
        rows = results(db, run)
        kind = lambda r: str(r.detail.get("purl") or "").removeprefix("pkg:").split("/")[0] or "other"  # noqa: E731
        n = Counter(map(kind, rows))
        bars.append({"title": f"Package types in {target.name}", "rows": [{"label": k, "value": v, "level": ""} for k, v in n.most_common(12)]})
        tables.append(table(f"Packages in {target.name}", f"Run {run.id}", ["Package", "Version", "Type", "Licence"],
                            [[short(r.detail.get("package")), {"code": short(r.detail.get("installed"))}, kind(r), short(", ".join(map(str, r.detail.get("licences") or [])) or "Not stated")] for r in rows]))
    return {"tables": tables, "bars": bars}


BUILD = {"promptfoo": suites, "inspect": suites, "garak": garak, "pyrit": pyrit, "deepeval": judge, "mcp-inspector": servers, "mcpscan": servers, "mcp-access": servers, "agent-users": website, "drill": servers, "zap": website, "nuclei": website, "schemathesis": website, "access": website,
         "semgrep": code, "gitleaks": code, "gitleaks-history": code, "modelscan": code, "kubescape": code, "trivy": packages, "trivy-image": packages, "osv": packages, "syft": inventory}


def reports(db: Session, tool: str | None = None) -> list[dict]:
    """The newest report page that a tool wrote itself, for each target."""
    ids = (select(func.max(Evidence.id)).join(Run, Run.id == Evidence.run_id).where(Evidence.name.like("%.html"), Run.status.in_(("passed", "failed")), Run.review != "rejected", ~Run.params.has_key("case"), *([Run.tool == tool] if tool else []))
           .group_by(Run.tool, Run.target_id))
    rows = db.execute(select(Evidence, Run, Target).join(Run, Run.id == Evidence.run_id).join(Target, Target.id == Run.target_id).where(Evidence.id.in_(ids)).order_by(Run.tool, Target.id))
    return [{"tool": r.tool, "target": t.name, "run_id": r.id, "at": r.finished_at, "evidence_id": e.id} for e, r, t in rows]


def build(db: Session, tool: str) -> dict:
    runs = latest(db, tool)
    runs = [x for x in runs if x[0].params.get("suite")] or runs  # runs from before the suites existed can never be replaced by newer ones
    made = BUILD[tool](db, runs) if tool in BUILD and runs else {}
    return {"matrices": [], "bars": [], "tables": [], **made, "reports": reports(db, tool),
            "runs": [{"id": r.id, "target": t.name, "version": r.target_version, "suite": r.params.get("suite") or "", "at": r.finished_at, "old": r.target_version != t.version} for r, t in runs]}
