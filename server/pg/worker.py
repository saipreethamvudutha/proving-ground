"""Worker: claims one run at a time and executes it inside its own container."""
import ctypes
import json
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from . import alarms, evidence, findings, fixes, keys, notify, queue, report, schedules, stream, tracing, versions
from .clean import clean
from .config import settings
from .connectors.base import Command, Connector, tool_env
from .contain import Contained
from .db import Session
from .models import RUN_LIMIT, Activity, ModelCall, Result, Run, Target
from .sandbox import LIMIT

log = logging.getLogger("pg.worker")


def tail(path: Path, size: int = 4000) -> str:
    if not path.is_file():
        return ""
    with path.open("rb") as f:
        f.seek(max(0, path.stat().st_size - size))
        return clean(f.read().decode("utf-8", "replace"))


def folder_size(folder: Path) -> int:
    """Tools create and delete files while we count, so a missing file is normal."""
    total = 0
    for parent, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.stat(os.path.join(parent, name)).st_size
            except OSError:
                pass
    return total


class Lease:
    """Renews the lease from its own thread, so slow parsing cannot lose the run."""

    def __init__(self, run_id: int, worker_id: str, every: float, progress):
        self.args, self.every, self.progress = (run_id, worker_id), every, progress
        self.state = "ok"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._renew, daemon=True)

    def _renew(self) -> None:
        good = time.monotonic()
        while not self._stop.wait(self.every):
            try:
                with Session.begin() as db:
                    self.state = queue.heartbeat(db, *self.args, self.progress())
                good = time.monotonic()
            except Exception:
                log.exception("lease renewal failed")
                if time.monotonic() - good > settings.lease_seconds:
                    self.state = "lost"
            if self.state == "lost":
                return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join(10)


class Worker:
    def __init__(self, connectors: dict[str, Connector], worker_id: str | None = None, poll_s: float = 1.0):
        self.connectors = connectors
        self.id = worker_id or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.poll_s = poll_s
        self.current: int | None = None
        self.told = 0.0  # when the tools were reported last
        self.stop = threading.Event()

    def run_once(self) -> int | None:
        with Session.begin() as db:
            run = queue.claim(db, self.id)
        if run is None:
            return None
        self.current = run.id
        work = Path(tempfile.mkdtemp(prefix=f"pg{run.id}-"))
        logfile = work / "console.log"
        tool = self.connectors.get(run.tool)
        try:
            with Lease(run.id, self.id, self.poll_s, lambda: tool.progress(tail(logfile)) if tool else "") as lease:
                self._execute(run, tool, work, logfile, lease)
        except Exception as exc:  # one bad job must never stop the worker
            log.exception("run %s failed", run.id)
            self._finish(run, "error", error=f"{type(exc).__name__}: {exc}")
        finally:
            if tool and tool.boxed:
                tool.cleanup(run)
            shutil.rmtree(work, ignore_errors=True)
            self.current = None
        return run.id

    def sweep(self) -> None:
        """Remove containers left by a worker that was killed. Runs of living workers are left alone."""
        for tool in {t.name: t for t in self.connectors.values() if t.boxed}.values():
            for run_id, attempt in tool.orphans():
                with Session() as db:
                    run = db.get(Run, run_id)
                if run is None or run.status != "running" or run.attempts != attempt:
                    tool.cleanup(Run(id=run_id, attempts=attempt))
            return  # all of them share one list

    def housekeeping(self) -> None:
        """Plans, messages and the sign of life. It has its own thread, because one run can take hours."""
        info = None
        if time.monotonic() - self.told > 30 or not self.told:
            info, self.told = report.collect(self.connectors), time.monotonic()
        with Session.begin() as db:  # on its own, so that nothing else can hold up an alarm
            alarms.tell(db)
        with Session.begin() as db:
            schedules.seen(db, self.id, self.current, info)
            findings.expire_risks(db)
            schedules.tick(db)
        end = time.monotonic() + 5  # a service that does not answer must not hold up the plans and the sign of life
        while time.monotonic() < end and not self.stop.is_set() and notify.deliver_one():
            pass
        while time.monotonic() < end and not self.stop.is_set() and fixes.tick():
            pass
        while time.monotonic() < end and not self.stop.is_set() and stream.tick():
            pass

    def _keep_house(self) -> None:
        while not self.stop.is_set():
            try:
                self.housekeeping()
            except Exception:  # for example the database restarting
                log.exception("housekeeping failed")
            self.stop.wait(max(self.poll_s, 1))

    def forever(self) -> None:
        if hasattr(os, "getuid"):  # tools run as the same user, so /proc must not show them the settings of this process
            ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE
        threading.Thread(target=self._keep_house, daemon=True).start()
        swept = 0.0
        while not self.stop.is_set():
            try:
                if time.monotonic() - swept > 45 or not swept:  # longer than a lease, so the containers of a dead worker go soon
                    self.sweep()
                    swept = time.monotonic()
                if self.run_once() is None:
                    time.sleep(self.poll_s)
            except Exception:
                log.exception("worker loop error")
                time.sleep(5)

    def _finish(self, run: Run, status: str, error: str = "", **values) -> None:
        with Session.begin() as db:
            if queue.finish(db, run.id, self.id, status, error=clean(error)[:4000], **values):
                db.add(Activity(actor=self.id, action=f"run.{status}", detail={"run": run.id}, project_id=run.project_id))
                notify.about_run(db, run.id)

    def _execute(self, run: Run, tool: Connector | None, work: Path, logfile: Path, lease: Lease) -> None:
        with Session() as db:
            target = db.get(Target, run.target_id)
        if not target.approved:  # approval may have been withdrawn while queued
            return self._finish(run, "error", "target is not on the approved list")
        health = tool.health() if tool else None
        if not health or not health.installed:
            return self._finish(run, "error", f"tool not installed: {run.tool}. {health.message if health else ''}")
        with fixes.folder_for(run, target), keys.door(target, run):
            self._test(run, tool, target, health, work, logfile, lease)

    def _test(self, run: Run, tool: Connector, target: Target, health, work: Path, logfile: Path, lease: Lease) -> None:
        # The version may have changed while the run waited, so the one that is tested now is recorded.
        about = {"tool_version": health.version, "target_version": target.version, **versions.check(target, tool.uses_model, run)}
        verified = target.kind not in ("web", "api") or versions.reported(target) is not None

        stop = self._supervise(run, tool.command(run, target, work), work, logfile, lease)
        if lease.state == "lost":
            return  # another worker owns the run now
        # Raw files are saved before anything tries to understand them.
        saved = self._save(run, [*([sent] if (sent := work / "requests.jsonl").is_file() and sent.stat().st_size else []), logfile, *tool.files(work)])
        if stop:
            return self._finish(run, "cancelled" if stop == "cancelled" else "error",
                                "" if stop == "cancelled" else stop, **about)
        outcome = tool.collect(run, work)
        tool.show(work)
        if (gone := work / "left-out.json").is_file():
            names = json.loads(gone.read_text("utf-8"))
            outcome.summary["partial"] = f"{outcome.summary.get('partial', '')} {len(names)} links or special files in the source were not checked, for example {str(names[0])[:200]}.".strip()
        if not all(s.alive() for s in (run.session, run.second) if s):
            gone = "The test account was signed out during the test, so later requests may have run without it."
            if "retest_finding" in run.params:  # silence proves nothing then
                outcome.broken = f"{outcome.broken}; {gone}".strip("; ")
            else:
                outcome.summary["partial"] = f"{outcome.summary.get('partial', '')} {gone}".strip()
        if not verified:
            outcome.summary["version_unverified"] = True
        try:  # a target that fell over during the test gives quiet results that look good
            versions.check(target, False)
        except versions.VersionMismatch as exc:
            outcome.broken = f"{outcome.broken}; after the test: {exc}".strip("; ")
        passed, total = sum(c.passed for c in outcome.cases), len(outcome.cases)
        # No tests ran is a failure, never a pass. Untrustworthy results are an error.
        good = passed == total if outcome.passed is None else outcome.passed
        status, error = ("failed", "no tests ran") if total + outcome.checked == 0 else ("passed" if good else "failed", "")
        if outcome.broken:
            status, error = "error", outcome.broken
        with Session.begin() as db:
            for c in outcome.cases:
                row = Result(run_id=run.id, case_id=clean(c.case_id)[:200], passed=c.passed,
                             detail=clean(c.detail), evidence_id=saved[c.source])
                db.add(row)
                if c.finding and not c.passed and c.usable and "fix" not in run.params:  # an attack that worked counts, even if another request broke
                    db.flush()
                    findings.ingest(db, run, row, c.finding)
            if "retest_finding" in run.params:
                db.flush()
                findings.settle_retest(db, run, status, outcome)
            if "fix" in run.params:
                fixes.settle(db, run, status, outcome)
            if not queue.finish(db, run.id, self.id, status, error=clean(error)[:4000],
                                dataset_version=clean(outcome.dataset_version)[:80],
                                summary=clean({"passed": passed, "total": total, "checked": outcome.checked, **outcome.summary}), **about):
                raise RuntimeError("lease lost before results were saved")
            db.add(Activity(actor=self.id, action=f"run.{status}", detail={"run": run.id}, project_id=run.project_id))
            notify.about_run(db, run.id)
        tracing.export(run.id)

    def _save(self, run: Run, files: list[Path]) -> dict[str, int]:
        saved = {}
        for p in files:
            if not p.is_file():
                continue
            if p.stat().st_size > settings.max_evidence_mb * 1048576:
                raise RuntimeError(f"{p.name} is larger than {settings.max_evidence_mb} MB")
            with Session.begin() as db:
                saved[p.name] = evidence.store(db, run.id, p).id
        return saved

    def _alarms(self, run: Run, work: Path, told: set[str], last: bool = False) -> None:
        for wait in (1, 3, 10, 0) if last else (0,):  # the folder is deleted afterwards, so the last chance is a patient one
            try:
                return alarms.from_run(run, work / "alarm.json", told, last)
            except Exception:
                log.exception("an alarm of run %s could not be stored", run.id)
                time.sleep(wait)

    def _limit(self, run: Run, work: Path) -> str:
        """The limit that this run reached. A tool may carry on after a refusal, but its result would be worth nothing."""
        if (file := work / LIMIT).is_file():
            return file.read_text("utf-8")
        mine = ModelCall.run_id == run.id, ModelCall.at >= run.started_at  # an attempt before this one has nothing to do with it
        with Session() as db:
            reason = db.scalar(select(ModelCall.reason).where(*mine, ModelCall.reason.startswith(RUN_LIMIT)).limit(1))
            steps, tokens = db.execute(select(func.count(), func.coalesce(func.sum(ModelCall.tokens_in + ModelCall.tokens_out), 0)).where(*mine, ModelCall.tries > 0)).one()
        if not reason and steps > settings.run_max_steps:  # calls at the same time can pass the gateway together
            reason = f"{RUN_LIMIT}{settings.run_max_steps} model calls"
        if not reason and tokens > settings.run_max_tokens:
            reason = f"{RUN_LIMIT}{settings.run_max_tokens} tokens"
        return f"limit of {reason[len(RUN_LIMIT):]} in one run reached" if reason else ""

    def _supervise(self, run: Run, cmd: Command, work: Path, logfile: Path, lease: Lease) -> str:
        """Returns why the tool was stopped, or '' when it ended normally."""
        env = tool_env() | {"TEMP": str(work), "TMP": str(work)} | cmd.env
        deadline, told, looked = time.monotonic() + run.timeout_s, set(), time.monotonic()
        with logfile.open("wb") as out:
            box = Contained(cmd.argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        stop = ""
        try:
            while not stop and box.proc.poll() is None:
                self._alarms(run, work, told)
                if lease.state != "ok":
                    stop = "cancelled" if lease.state == "cancel" else "lost"
                elif time.monotonic() > deadline:
                    stop = f"time limit of {run.timeout_s}s exceeded"
                elif (used := box.memory_mb()) > run.memory_mb:
                    stop = f"memory limit of {run.memory_mb} MB exceeded ({used:.0f} MB used)"
                elif folder_size(work) > settings.max_work_mb * 1048576:
                    stop = f"output limit of {settings.max_work_mb} MB exceeded"
                elif time.monotonic() - looked > 2:
                    try:
                        stop = self._limit(run, work)
                    except SQLAlchemyError:  # the database may be starting again. The last look below has to work
                        log.warning("the limits of run %s could not be checked", run.id)
                    looked = time.monotonic()
                else:
                    time.sleep(min(self.poll_s, 0.5))
            code = box.proc.returncode
        finally:
            box.close()
            self._alarms(run, work, told, last=True)  # also when the run was lost or stopped
        for wait in (1, 3, 10, None):
            try:
                stop = stop or self._limit(run, work)
                break
            except SQLAlchemyError:
                if wait is None:
                    raise
                time.sleep(wait)
        if not stop and code not in cmd.ok_codes:
            stop = f"tool exited with code {code}" + (". The log is hidden, because it may show the hidden test set" if run.params.get("suite") == "holdout" else f": {tail(logfile, 800).strip()}")
        return stop
