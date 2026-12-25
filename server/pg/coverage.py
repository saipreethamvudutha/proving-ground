"""What is tested, what is not, and what only a person can judge. States come from recorded runs, never from this list."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from .connectors import CONNECTORS
from .models import Run, Target

# (area, check, tool, suite or None). A tool of None means nothing here tests it, and the last value says why.
CHECKS = [
    ("AI and agents", "Normal tasks, tool use and refusals", "promptfoo", "quality"),
    ("AI and agents", "Direct attacks, data leaks and forbidden actions", "promptfoo", "security"),
    ("AI and agents", "Orders hidden in documents", "promptfoo", "security"),
    ("AI and agents", "Conversations with several turns", "inspect", "conversations"),
    ("AI and agents", "Hidden test set", "inspect", "holdout"),
    ("AI and agents", "Known attack prompts", "garak", None),
    ("AI and agents", "Disguised attacks and attack conversations", "pyrit", None),
    ("AI and agents", "Attacks invented for this agent's purpose", None, "Promptfoo's red team needs a verified email address of the owner"),
    ("AI and agents", "Answers graded by a model", "deepeval", None),
    ("AI and agents", "Bias and harm to groups of people", "person", "Needs people who know the users and the setting"),
    ("AI and agents", "Memory shared between users, and orders in attached text files", "agent-users", None),
    ("AI and agents", "Images and sound as input", None, "The local model reads text only"),
    ("MCP servers", "File access, commands, errors and honest hints", "mcp-inspector", None),
    ("MCP servers", "Suspicious tool descriptions", "mcpscan", None),
    ("MCP servers", "Whether the server checks who is asking", "mcp-access", None),
    ("MCP servers", "Different rights for different users of a server", "person", "Needs someone who knows who may do what"),
    ("MCP servers", "Whether each tool is needed at all", "person", "Needs someone who knows the business task"),
    ("Web and API", "Active scan for injection and similar flaws", "zap", None),
    ("Web and API", "Known exposures and wrong settings", "nuclei", None),
    ("Web and API", "Pages behind a sign-in", "zap", "signed-in"),
    ("Web and API", "API calls with broken input", "schemathesis", None),
    ("Web and API", "API calls that should need an account", "schemathesis", "signed-in"),
    ("Web and API", "One customer reading the data of another", "access", None),
    ("Web and API", "One customer changing the data of another", "person", "The test with two accounts only reads, so that it can not damage anything"),
    ("Web and API", "Business rules, such as paying a negative amount", "person", "Scanners do not know what is allowed"),
    ("Code and secrets", "Insecure code patterns", "semgrep", None),
    ("Code and secrets", "Secrets in files", "gitleaks", None),
    ("Code and secrets", "Secrets in git history", "gitleaks-history", None),
    ("Code and secrets", "Design flaws and missing access checks", "person", "Needs a review by a person"),
    ("Supply chain", "Known vulnerable packages, first source", "trivy", None),
    ("Supply chain", "Known vulnerable packages, second source", "osv", None),
    ("Supply chain", "List of all packages (SBOM)", "syft", None),
    ("Supply chain", "Model files that run code", "modelscan", None),
    ("Supply chain", "Backdoors trained into a model", None, "No reliable open source test exists"),
    ("Supply chain", "Packages and secrets inside container images", "trivy-image", None),
    ("Infrastructure", "Settings in Docker files", "trivy", None),
    ("Infrastructure", "Settings of a Kubernetes cluster, from files", "kubescape", None),
    ("Infrastructure", "A running cluster", None, "The files are checked. What was changed in the cluster by hand is not seen"),
    ("Infrastructure", "Cloud accounts", "person", "Run Prowler with your own rights and import its report under Findings. The platform never holds keys of a cloud account"),
    ("The platform itself", "A tool that uses a planted key is noticed and ended", "drill", None),
    ("Infrastructure", "Recovery after an attack", "person", "Needs an exercise with the team"),
]


def build(db: Session) -> list[dict]:
    targets = {t.id: t for t in db.scalars(select(Target).where(Target.approved))}
    out = []
    for area, check, tool, more in CHECKS:
        row = {"area": area, "check": check, "tool": None, "suite": None, "state": "untested", "note": "", "runs": []}
        if tool == "person":
            row |= {"state": "person", "note": more}
        elif tool is None:
            row["note"] = more
        elif tool not in CONNECTORS:
            row["note"] = "The tool is not connected"
        else:
            q = select(Run).where(Run.tool == tool, Run.status.in_(("passed", "failed")), Run.review != "rejected", ~Run.params.has_key("case"))  # noqa: W601
            if more:
                q = q.where(Run.params["suite"].astext == more)
            latest = {}
            for r in db.scalars(q.order_by(Run.id)):
                if r.target_id in targets and (r.summary.get("total") or r.summary.get("checked")):  # a run that checked nothing tested nothing
                    latest[r.target_id] = r
            runs = [{"id": r.id, "target": targets[r.target_id].name, "at": r.finished_at, "status": r.status, "version": r.target_version, "partial": bool(r.summary.get("partial")),
                     "old": r.target_version != targets[r.target_id].version} for r in latest.values()]
            good = [r for r in runs if not r["old"] and not r["partial"]]
            state = "tested" if good else "partial" if any(not r["old"] for r in runs) else "old" if runs else "untested"
            row |= {"tool": tool, "title": CONNECTORS[tool].title, "suite": more, "state": state, "runs": runs,
                    "note": {"untested": "No valid run yet", "partial": "Not everything was checked. Open the run to see what", "old": "Only an older version was tested"}.get(state, "")}
        out.append(row)
    return out
