"""Worker: claims one run at a time and executes it in its own process tree."""
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import psutil

from . import evidence, queue
from .connectors.base import Command, Connector
from .db import Session
from .models import Activity, Result, Run, Target

log = logging.getLogger("pg.worker")
# Only these reach a tool. The database password and other secrets never do.
PASS_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR", "HOME", "LANG",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE")


def kill_tree(pid: int) -> None:
    try:
        parent = psutil.Process(pid)
        procs = parent.children(recursive=True) + [parent]
    except psutil.NoSuchProcess:
        return
    for p in procs:
        try:
            p.kill()
        except psutil.NoSuchProcess:
            pass
    psutil.wait_procs(procs, timeout=10)


def tree_memory_mb(pid: int) -> float:
    total = 0
    try:
        parent = psutil.Process(pid)
        for p in [parent, *parent.children(recursive=True)]:
            try:
                total += p.memory_info().rss
            except psutil.Error:
                pass
    except psutil.NoSuchProcess:
        pass
    return total / 1048576


def tail(path: Path, size: int = 4000) -> str:
    with path.open("rb") as f:
        f.seek(max(0, path.stat().st_size - size))
        return f.read().decode("utf-8", "replace")


class Worker:
    def __init__(self, connectors: dict[str, Connector], worker_id: str | None = None, poll_s: float = 1.0):
        self.connectors = connectors
        self.id = worker_id or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.poll_s = poll_s

    def run_once(self) -> int | None:
        with Session.begin() as db:
            run = queue.claim(db, self.id)
        if run is None:
            return None
        work = Path(tempfile.mkdtemp(prefix=f"pg{run.id}-"))
        try:
            self._execute(run, work)
        except Exception as exc:  # one bad job must never stop the worker
            log.exception("run %s failed", run.id)
            self._finish(run, "error", error=f"{type(exc).__name__}: {exc}"[:2000])
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return run.id

    def forever(self) -> None:
        while True:
            try:
                if self.run_once() is None:
                    time.sleep(self.poll_s)
            except Exception:  # for example the database restarting
                log.exception("worker loop error")
                time.sleep(5)

    def _finish(self, run: Run, status: str, **values) -> None:
        with Session.begin() as db:
            if queue.finish(db, run.id, self.id, status, **values):
                db.add(Activity(actor=self.id, action=f"run.{status}", detail={"run": run.id}))

    def _execute(self, run: Run, work: Path) -> None:
        with Session() as db:
            target = db.get(Target, run.target_id)
        if not target.approved:  # approval may have been withdrawn while queued
            return self._finish(run, "error", error="target is not on the approved list")
        tool = self.connectors.get(run.tool)
        health = tool.health() if tool else None
        if not health or not health.installed:
            return self._finish(run, "error", error=f"tool not installed: {run.tool}. {health.message if health else ''}")

        logfile = work / "console.log"
        stop, code = self._supervise(run, tool, tool.command(run, target, work), work, logfile)
        if stop == "lost":
            return  # another worker owns the run now
        if stop or code is None:
            self._save_log(run, logfile)
            return self._finish(run, "cancelled" if stop == "cancelled" else "error",
                                error="" if stop == "cancelled" else stop, tool_version=health.version)
        outcome = tool.collect(run, work)
        with Session.begin() as db:
            saved = {p.name: evidence.store(db, run.id, p) for p in [*outcome.files, logfile]}
            for c in outcome.cases:
                db.add(Result(run_id=run.id, case_id=c.case_id[:200], passed=c.passed,
                              detail=c.detail, evidence_id=saved[c.source].id))
            passed = sum(c.passed for c in outcome.cases)
            total = len(outcome.cases)
            # No tests ran is a failure, never a pass.
            status, error = ("failed", "no tests ran") if total == 0 else ("passed" if passed == total else "failed", "")
            if outcome.broken:
                status, error = "error", outcome.broken[:2000]
            owned = queue.finish(db, run.id, self.id, status, error=error, tool_version=health.version,
                                 dataset_version=outcome.dataset_version,
                                 summary={**outcome.summary, "passed": passed, "total": total})
            if not owned:
                raise RuntimeError("lease lost before results were saved")
            db.add(Activity(actor=self.id, action=f"run.{status}", detail={"run": run.id}))

    def _save_log(self, run: Run, logfile: Path) -> None:
        with Session.begin() as db:
            evidence.store(db, run.id, logfile)

    def _supervise(self, run: Run, tool: Connector, cmd: Command, work: Path, logfile: Path) -> tuple[str, int | None]:
        env = {k: v for k, v in os.environ.items() if k.upper() in PASS_ENV}
        env |= {"TEMP": str(work), "TMP": str(work), "PYTHONUTF8": "1", "NO_COLOR": "1"} | cmd.env
        deadline = time.monotonic() + run.timeout_s
        with logfile.open("wb") as out:
            proc = subprocess.Popen(cmd.argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
        stop = ""
        try:
            while proc.poll() is None:
                with Session.begin() as db:
                    state = queue.heartbeat(db, run.id, self.id, tool.progress(tail(logfile)))
                if state != "ok":
                    stop = "cancelled" if state == "cancel" else "lost"
                elif time.monotonic() > deadline:
                    stop = f"time limit of {run.timeout_s}s exceeded"
                elif (used := tree_memory_mb(proc.pid)) > run.memory_mb:
                    stop = f"memory limit of {run.memory_mb} MB exceeded ({used:.0f} MB used)"
                if stop:
                    break
                time.sleep(self.poll_s)
        finally:
            kill_tree(proc.pid)
        if not stop and proc.returncode not in cmd.ok_codes:
            stop = f"tool exited with code {proc.returncode}: {tail(logfile, 800).strip()}"
        return stop, proc.returncode
