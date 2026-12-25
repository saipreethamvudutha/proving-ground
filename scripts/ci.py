"""Starts runs on a Proving Ground server from a pipeline, waits for them, checks the release gate and saves the evidence.

  ci.py run --target 2 --tool promptfoo --suite security --out results
  ci.py gate --target 2 --out results
  ci.py keep --days 8 --out /srv/archive        (copies pipeline evidence out of GitHub before it expires)
Reads PG_URL and PG_TOKEN. Tokens are made on the Administration page. Exit codes: 0 passed, 1 not passed, 2 could not be tested.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path


def call(path: str, body: dict | None = None) -> bytes:
    base = os.environ.get("PG_URL", "").rstrip("/")
    if not base.startswith(("https://", "http://127.0.0.1:")) or not os.environ.get("PG_TOKEN"):
        print("Set PG_TOKEN, and PG_URL with https, because the token would otherwise travel in the clear")
        sys.exit(2)
    req = urllib.request.Request(base + path, None if body is None else json.dumps(body).encode(),
                                 {"Authorization": f"Bearer {os.environ['PG_TOKEN']}", "Content-Type": "application/json", "X-PG-Request": "1"})
    for wait in (2, 5, 15, 0):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            print(f"The server refused ({e.code}): {e.read(500).decode('utf-8', 'replace')}")
            sys.exit(2)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if body is not None or not wait:  # starting a run twice would be wrong, so only reading is tried again
                print(f"The server cannot be reached: {e}")
                sys.exit(2)
            time.sleep(wait)
    raise AssertionError


def save(run: int, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / f"run-{run}.zip").write_bytes(call(f"/api/reports/runs/{run}.zip"))


def do_run(a) -> int:
    params = {k: v for k, v in {"suite": a.suite, "repeats": a.repeats, "minutes": a.minutes}.items() if v}
    run = json.loads(call("/api/runs", {"target_id": a.target, "tool": a.tool, "params": params}))["id"]
    print(f"Run {run} is queued", flush=True)
    end = time.monotonic() + a.wait * 60
    while (r := json.loads(call(f"/api/runs/{run}")))["status"] in ("queued", "running"):
        if time.monotonic() > end:
            print(f"Run {run} did not finish within {a.wait} minutes")
            return 2
        time.sleep(5)
    save(run, Path(a.out))
    s = r["summary"]
    print(f"Run {run}: {r['status']}. {s.get('passed', 0)} of {s.get('total', 0)} passed. {' '.join(r['error'].split())[-300:]}")  # one line, so tool output cannot give orders to the pipeline
    if r["status"] in ("error", "cancelled"):
        return 2
    return 0 if r["status"] == "passed" or a.report_only else 1


def do_gate(a) -> int:
    g = json.loads(call(f"/api/gate/{a.target}"))
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "gate.json").write_text(json.dumps(g, indent=1), "utf-8")
    for part in ("eval", "security"):
        print(f"{part}: {'passed' if g[part]['passed'] else 'BLOCKED'}")
        for reason in g[part]["reasons"]:
            print(f"  - {reason}")
        if g[part]["run_id"]:
            save(g[part]["run_id"], Path(a.out))
    if a.version and a.version.removeprefix("agent-").removeprefix("v") != g["version"]:
        print(f"BLOCKED: this release is {a.version}, but the target runs version {g['version']}")
        return 1
    return 0 if g["passed"] else 1


def do_keep(a) -> int:
    """GitHub deletes artifacts after some time. Copies them with their checksum. Existing copies are never replaced."""
    if not Path(a.out).is_absolute():
        print("Give --out a full path outside the checkout. The checkout is emptied by the next job")
        return 2
    repo, since = os.environ["GITHUB_REPOSITORY"], datetime.now(timezone.utc) - timedelta(days=a.days)
    out, new = Path(a.out), 0
    out.mkdir(parents=True, exist_ok=True)
    listed = subprocess.run(["gh", "api", "--paginate", f"repos/{repo}/actions/artifacts?per_page=100", "--jq", ".artifacts[] | {id, name, created_at, expired, run: .workflow_run.id, commit: .workflow_run.head_sha}"],
                            check=True, capture_output=True, text=True, encoding="utf-8", timeout=300).stdout
    for x in map(json.loads, listed.splitlines()):
        file = out / f"github-{int(x['id'])}.zip"
        if x["expired"] or not x["name"].startswith("evidence-") or datetime.fromisoformat(x["created_at"]) < since or file.exists():
            continue
        with (part := file.with_suffix(".part")).open("wb") as f:
            subprocess.run(["gh", "api", f"repos/{repo}/actions/artifacts/{int(x['id'])}/zip"], check=True, stdout=f, timeout=600)
        with part.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        part.rename(file)
        with (out / "index.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(x | {"file": file.name, "sha256": digest, "copied_at": datetime.now(timezone.utc).isoformat()}) + "\n")
        new += 1
    print(f"{new} evidence files copied")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)
    run = sub.add_parser("run")
    run.add_argument("--tool", required=True)
    run.add_argument("--suite")
    run.add_argument("--repeats", type=int)
    run.add_argument("--minutes", type=int)
    run.add_argument("--wait", type=int, default=60, help="minutes")
    run.add_argument("--report-only", action="store_true", help="problems found do not fail this step, the gate decides")
    run.set_defaults(do=do_run)
    gate = sub.add_parser("gate")
    gate.add_argument("--version", default="", help="the release tag. It must be the version that was tested")
    gate.set_defaults(do=do_gate)
    keep = sub.add_parser("keep")
    keep.add_argument("--days", type=int, default=8)
    keep.set_defaults(do=do_keep)
    for x in (run, gate, keep):
        x.add_argument("--out", default="results")
    for x in (run, gate):
        x.add_argument("--target", type=int, required=True)
    a = p.parse_args()
    return a.do(a)


if __name__ == "__main__":
    sys.exit(main())
