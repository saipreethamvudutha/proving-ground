import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from fake_tool import FakeTool
from pg import evidence, queue
from pg.config import settings
from pg.contain import Contained
from pg.db import Session
from pg.models import Evidence, Result, Run, Target
from pg.worker import Worker


def add(target, mode, **kw):
    with Session.begin() as db:
        run = queue.enqueue(db, target_id=target.id, tool="fake", category="eval", trigger="Dashboard",
                            actor="test", params={"mode": mode}, **kw)
        run.memory_mb = kw.get("memory_mb", 300)
    return run.id


def get(run_id):
    with Session() as db:
        return db.get(Run, run_id)


def worker(**kw):
    return Worker({"fake": FakeTool(**kw)}, poll_s=0.1)


def wait(check, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if value := check():
            return value
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


@pytest.mark.parametrize("mode,status,error", [
    ("ok", "passed", ""), ("bad", "failed", ""), ("none", "failed", "no tests ran"),
    ("broken", "error", "check threw"), ("crash", "error", "code 3"), ("memory", "error", "memory limit"), ("env", "passed", "")])
def test_outcomes(target, mode, status, error):
    run_id = add(target, mode)
    worker().run_once()
    run = get(run_id)
    assert run.status == status and error in run.error


def test_bad_job_does_not_stop_the_next(target):
    first, second = add(target, "crash"), add(target, "ok")
    w = worker()
    w.run_once(), w.run_once()
    assert (get(first).status, get(second).status) == ("error", "passed")


def test_time_limit_kills_job(target):
    run_id = add(target, "hang", timeout_s=2)
    worker().run_once()
    assert "time limit" in get(run_id).error


def test_cancel_kills_whole_process_tree(target):
    run_id = add(target, "hang")
    t = threading.Thread(target=worker().run_once)
    t.start()
    child = int(wait(lambda: (p := get(run_id).progress).startswith("CHILD") and p.split()[1]))
    assert psutil.pid_exists(child)
    with Session.begin() as db:
        assert queue.cancel(db, run_id, "test")
    t.join(15)
    assert get(run_id).status == "cancelled" and not psutil.pid_exists(child)


def test_tool_not_installed(target):
    run_id = add(target, "ok")
    worker(installed=False).run_once()
    assert "not installed" in get(run_id).error


def test_unapproved_target_refused_by_queue_and_worker(target):
    run_id = add(target, "ok")
    with Session.begin() as db:
        db.get(Target, target.id).approved = False
    with pytest.raises(queue.NotApproved):
        add(target, "ok")
    worker().run_once()
    assert "approved list" in get(run_id).error


def test_killed_worker_process_is_recovered(target, monkeypatch):
    """Kill a real worker process mid-run; another worker must finish the run."""
    run_id = add(target, "hang")
    code = ("import sys;sys.path[:0]=['.','tests'];from pg.config import settings;settings.lease_seconds=2;"
            "from pg.worker import Worker;from fake_tool import FakeTool;Worker({'fake':FakeTool()},poll_s=.1).run_once()")
    p = subprocess.Popen([sys.executable, "-c", code], cwd=Path(__file__).parents[1])
    wait(lambda: get(run_id).progress.startswith("CHILD"))
    tools = psutil.Process(p.pid).children(recursive=True)
    psutil.Process(p.pid).kill()  # only the worker: its tool must die with it
    p.wait()
    assert tools and not psutil.wait_procs(tools, timeout=5)[1]
    assert get(run_id).status == "running"
    with Session.begin() as db:
        db.get(Run, run_id).params = {"mode": "ok"}
    assert wait(lambda: worker().run_once()) == run_id
    assert get(run_id).status == "passed" and get(run_id).attempts == 2


def test_two_workers_never_share_a_run_or_a_target(target):
    with Session.begin() as db:
        others = [Target(project_id=target.project_id, name=f"{target.name}-{n}", kind="fake", base_url="http://127.0.0.1:1", model="m", version="1", approved=True) for n in range(3)]
        db.add_all(others)
    first = {add(t, "ok") for t in (target, *others)}
    [add(t, "ok") for t in (target, *others)]
    seen, lock = [], threading.Lock()

    def claim(n):
        with Session.begin() as db:
            run = queue.claim(db, f"w{n}")
        with lock:
            seen.append(run and run.id)
    threads = [threading.Thread(target=claim, args=(n,)) for n in range(6)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert {x for x in seen if x} == first and seen.count(None) == 2  # the second run of each target waits for the first


def test_evidence_tampering_is_detected_and_rows_are_append_only(target):
    run_id = add(target, "ok")
    worker().run_once()
    with Session() as db:
        ev = db.scalar(select(Evidence).where(Evidence.run_id == run_id, Evidence.name == "out.json"))
        assert db.scalar(select(Result).where(Result.run_id == run_id)).evidence_id == ev.id
    assert evidence.verify(ev)
    (settings.evidence_dir / ev.path).write_text("[false]")
    assert not evidence.verify(ev)
    for sql in ("UPDATE evidence SET sha256=''", "DELETE FROM results", "TRUNCATE activity CASCADE"):
        with pytest.raises(DBAPIError, match="append-only"), Session.begin() as db:
            db.execute(text(sql))


def files_of(run_id):
    with Session() as db:
        return {e.name for e in db.scalars(select(Evidence).where(Evidence.run_id == run_id))}


def test_files_that_vanish_do_not_break_a_run(target):
    run_id = add(target, "churn")
    worker().run_once()
    assert get(run_id).status == "passed"


@pytest.mark.parametrize("cancelled", [False, True])
def test_orphaned_grandchild_dies(target, cancelled):
    run_id = add(target, "orphan")
    t = threading.Thread(target=worker().run_once)
    t.start()
    pid = int(wait(lambda: (p := get(run_id).progress).startswith("ORPHAN") and p.split()[1]))
    assert psutil.pid_exists(pid)
    if cancelled:
        with Session.begin() as db:
            queue.cancel(db, run_id, "test")
    t.join(15)
    assert get(run_id).status == ("cancelled" if cancelled else "passed")
    wait(lambda: not psutil.pid_exists(pid), 5)


def test_unreadable_output_is_an_error_with_evidence(target):
    run_id = add(target, "garbage")
    worker().run_once()
    assert get(run_id).status == "error" and files_of(run_id) == {"console.log", "out.json"}


def test_partial_output_is_kept_after_a_crash(target):
    run_id = add(target, "partial")
    worker().run_once()
    assert get(run_id).status == "error" and "out.json" in files_of(run_id)


def test_hostile_characters_do_not_break_a_run(target):
    run_id = add(target, "hostile")
    worker().run_once()
    assert get(run_id).status == "passed"


def test_slow_parsing_keeps_the_lease(target, monkeypatch):
    monkeypatch.setattr(settings, "lease_seconds", 2)
    run_id = add(target, "slow")
    t = threading.Thread(target=worker().run_once)
    t.start()
    time.sleep(3.2)
    assert worker().run_once() is None
    t.join(10)
    assert (get(run_id).status, get(run_id).attempts) == ("passed", 1)


def test_the_version_that_was_tested_is_recorded(target):
    run_id = add(target, "ok")
    with Session.begin() as db:  # somebody registers a new version while the run waits
        db.get(Target, target.id).version = "2"
    worker().run_once()
    assert get(run_id).target_version == "2"


@pytest.mark.parametrize("how", ["missing tool", "crash", "lost worker"])
def test_a_run_that_breaks_sends_a_message(target, monkeypatch, how):
    from pg.models import Activity, Outbox
    monkeypatch.setattr(settings, "slack_webhook", "http://127.0.0.1:9/x")
    run_id = add(target, "crash")
    with Session.begin() as db:
        run = db.get(Run, run_id)
        run.trigger = "Scheduled"
        if how == "lost worker":
            run.status, run.attempts, run.max_attempts, run.lease_until = "running", 1, 1, text("now() - interval '1 minute'")
    worker(installed=how != "missing tool").run_once()
    assert get(run_id).status == "error"
    with Session() as db:
        said = [m.subject for m in db.scalars(select(Outbox).where(Outbox.project_id == target.project_id))]
        logged = db.scalars(select(Activity.action).where(Activity.project_id == target.project_id)).all()
    assert len(said) == 1 and f"Run {run_id} gave no valid result" in said[0] and logged.count("run.error") == 1


def test_a_silent_message_service_does_not_stop_the_housekeeping(monkeypatch):
    from pg import notify
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(notify, "deliver_one", lambda: now.__setitem__(0, now[0] + 15) or True)  # always one more, and each takes 15 seconds
    w = worker()
    w.told = -1
    w.housekeeping()
    assert now[0] == 15


@pytest.mark.skipif(os.name == "nt", reason="Windows ends a run with a job object, which never holds other processes")
def test_ending_a_run_leaves_the_health_checks_of_the_worker_alone(tmp_path):
    check = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1); print('1.2.3')"], stdout=subprocess.PIPE, text=True)
    note = tmp_path / "pid"  # the tool leaves a child behind in a session of its own
    child = f"import os, time; open({str(note)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    box = Contained([sys.executable, "-c", f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}], start_new_session=True); time.sleep(60)"])
    for _ in range(100):
        if note.exists() and note.read_text():
            break
        time.sleep(0.05)
    left = int(note.read_text())
    assert left in box.pids() and check.pid not in box.pids()
    box.close()
    assert not psutil.pid_exists(left) or psutil.Process(left).status() == psutil.STATUS_ZOMBIE
    assert check.communicate(timeout=10)[0].strip() == "1.2.3" and check.returncode == 0
