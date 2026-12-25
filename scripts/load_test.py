"""Measures what the platform can carry, with a fake model server. No real model, target or live data is used.

Takes about a minute. Writes docs/LOAD.md with --write. Numbers from a busy machine are lower.
"""
import asyncio
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

import httpx
import psutil
import psycopg
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
from pg.config import settings  # noqa: E402
from pg.contain import Contained  # noqa: E402

DB, API, GATE, FAKE = "pg_load", 8112, 8196, 8197
url = make_url(settings.database_url)
state = {"now": 0, "most": 0, "calls": 0, "delay": 0.05, "bad": 0.0, "off": False}
lines: list[str] = []


def database(create: bool) -> None:
    with psycopg.connect(url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False), autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        if create:
            c.execute(f"CREATE DATABASE {DB}")


async def fake(reader, writer):
    """A model that answers after a fixed time, and fails as often as it is told to."""
    try:
        while head := await reader.readuntil(b"\r\n\r\n"):
            size = next(int(x.split(b":")[1]) for x in head.split(b"\r\n") if x.lower().startswith(b"content-length"))
            await reader.readexactly(size)
            state["calls"] += 1
            state["now"] += 1
            state["most"] = max(state["most"], state["now"])
            await asyncio.sleep(state["delay"])
            state["now"] -= 1
            code = b"503 no" if state["off"] or random.random() < state["bad"] else b"200 OK"
            body = json.dumps({"choices": [{"message": {"content": "fake"}}], "usage": {"prompt_tokens": 200, "completion_tokens": 50}}).encode()
            writer.write(b"HTTP/1.1 " + code + b"\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def push(send, callers: int, seconds: float) -> tuple[float, float, float, dict[int, int]]:
    delays, codes, end = [], {}, time.monotonic() + seconds

    async def caller():
        while time.monotonic() < end:
            at = time.monotonic()
            code = (await send()).status_code
            codes[code] = codes.get(code, 0) + 1
            if code < 300:
                delays.append(time.monotonic() - at)
            else:
                await asyncio.sleep(0.05)
    began = time.monotonic()
    await asyncio.gather(*(caller() for _ in range(callers)))
    took, cut = time.monotonic() - began, statistics.quantiles(delays, n=100) if len(delays) > 1 else [0] * 99
    return len(delays) / took, cut[49] * 1000, cut[94] * 1000, codes


def say(line: str) -> None:
    print(line, flush=True)
    lines.append(line)


async def measure(env: dict, work: Path) -> bool:
    good = True
    server = await asyncio.start_server(fake, "127.0.0.1", FAKE, limit=2**22)
    procs = {}
    for name, extra in (("api", {}), ("gateway", {})):
        procs[name] = Contained([sys.executable, "-m", "pg", name], cwd=ROOT / "server", env=env | extra, stdout=(work / f"{name}.log").open("wb"), stderr=subprocess.STDOUT)

    def memory(name: str) -> float:
        p = psutil.Process(procs[name].proc.pid)
        return sum(x.memory_info().rss for x in [p, *p.children(recursive=True)]) / 2**20

    try:
        async with httpx.AsyncClient(timeout=60, limits=httpx.Limits(max_connections=300)) as c:
            for port, path in ((API, "/api/health"), (GATE, "/health")):
                for _ in range(80):
                    try:
                        await c.get(f"http://127.0.0.1:{port}{path}")
                        break
                    except httpx.TransportError:
                        await asyncio.sleep(0.25)
            say("## Interface\n\n5,000 runs, 20,000 results and 2,000 findings are stored.\n\n| Page data | People at once | Answers a second | Median | 95% within | Errors |\n|---|---|---|---|---|---|")
            for title, path in (("Command center", "/api/status"), ("Runs", "/api/runs?limit=50"), ("Findings", "/api/findings?view=open&limit=100"), ("Counts of findings", "/api/findings/summary")):
                for callers in (1, 20):
                    rate, p50, p95, codes = await push(lambda p=path: c.get(f"http://127.0.0.1:{API}{p}"), callers, 3)
                    bad = sum(n for k, n in codes.items() if k != 200)
                    good &= not bad
                    say(f"| {title} | {callers} | {rate:.0f} | {p50:.0f} ms | {p95:.0f} ms | {bad} |")
            say(f"\nMemory of the API afterwards: {memory('api'):.0f} MB.\n")
            say("## Model gateway\n\nThe fake model needs 50 ms for each answer, and at most 8 calls run at once. Callers that are turned away try again after 50 ms.\n\n| Situation | Callers | Answers a second | Median | 95% within | Refused | Most at the model at once |\n|---|---|---|---|---|---|---|")
            body = {"model": "fake", "messages": [{"role": "user", "content": "x" * 2000}]}
            ask = lambda: c.post(f"http://127.0.0.1:{GATE}/agent/0/v1/chat/completions", json=body, headers={"Authorization": "Bearer load"})  # noqa: E731
            for title, callers, bad in (("Normal", 1, 0), ("Normal", 8, 0), ("Normal", 60, 0), ("Slow model (1 s), more callers than the 8 places and 64 in line", 200, 0), ("1 of 10 answers fails for a moment", 8, 0.1)):
                state.update(most=0, bad=bad, delay=1.0 if callers == 200 else 0.05)
                rate, p50, p95, codes = await push(ask, callers, 4)
                refused = sum(n for k, n in codes.items() if k != 200)
                good &= state["most"] <= 8 and set(codes) <= ({200, 429} if callers > 72 else {200, 503} if bad else {200}) and refused <= (sum(codes.values()) * 0.02 if bad else 10**9)
                say(f"| {title} | {callers} | {rate:.0f} | {p50:.0f} ms | {p95:.0f} ms | {refused} | {state['most']} |")
                good &= callers < 200 or refused > 0  # the limit has to be reached, or nothing was tested
            state.update(bad=0, off=True, calls=0)
            sent = 0
            for _ in range(50):
                sent += 1
                await ask()
            say(f"\nWhen the model server fails completely, {sent} requests led to only {state['calls']} calls, because the gateway stops asking after 5 failures in a row.")
            good &= state["calls"] <= 6
            say(f"Memory of the gateway afterwards: {memory('gateway'):.0f} MB.")
        with psycopg.connect(url.set(drivername="postgresql", database=DB).render_as_string(hide_password=False)) as db:
            n, most = db.execute("SELECT count(*), max(tries) FROM model_calls").fetchone()
        say(f"Every one of the {n} calls was written down, with up to {most} tries.\n")
        good &= most <= 3
    finally:
        for p in procs.values():
            p.close()
        server.close()
    return good


def queue_speed(env: dict) -> bool:
    """Four workers take jobs from the queue at the same time. No job may be taken twice."""
    code = """
import sys, time
from pg import queue
from pg.db import Session
got = []
while True:
    with Session.begin() as db:
        run = queue.claim(db, sys.argv[1])
        if run is None: break
        got.append(run.id); run.status = 'passed'
print(*got)
"""
    began = time.monotonic()
    ps = [subprocess.Popen([sys.executable, "-c", code, f"w{i}"], cwd=ROOT / "server", env=env, stdout=subprocess.PIPE, text=True) for i in range(4)]
    taken = [int(x) for p in ps for x in p.communicate(timeout=60)[0].split()]
    took = time.monotonic() - began
    say(f"## Queue\n\n4 workers took {len(taken)} waiting jobs in {took:.1f} s, starting the workers included. Taken twice: {len(taken) - len(set(taken))}.")
    return len(taken) == len(set(taken)) == 400


def main() -> int:
    if set(sys.argv[1:]) - {"--write"}:
        sys.exit("usage: load_test.py [--write]   measures the limits, and writes them to docs/LOAD.md")
    work = Path(tempfile.mkdtemp(prefix="pgload-"))
    env = os.environ | {"PG_DATABASE_URL": url.set(database=DB).render_as_string(hide_password=False), "PG_PORT": str(API), "PG_TRACE_URL": "", "PG_EVIDENCE_DIR": str(work), "PG_MODEL": "fake", "PG_OIDC_ISSUER": "",
                        "PG_MODEL_URL": f"http://127.0.0.1:{FAKE}", "PG_PRACTICE_KEY": "load", "PG_GATEWAY_URL": f"http://127.0.0.1:{GATE}", "PG_MODEL_CONCURRENCY": "8", "PG_PROJECT_CONCURRENCY": "8", "PG_MODEL_WAITING": "64",
                        "PG_MODEL_REQUESTS_PER_MINUTE": "0", "PG_PROJECT_REQUESTS_PER_MINUTE": "0", "PG_MODEL_TOKENS_PER_MINUTE": "0"}
    database(True)
    try:
        for module in (["alembic", "upgrade", "head"], ["pg.seed"]):
            subprocess.run([sys.executable, "-m", *module], cwd=ROOT / "server", env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with psycopg.connect(url.set(drivername="postgresql", database=DB).render_as_string(hide_password=False)) as db:
            db.execute("""INSERT INTO runs (project_id, target_id, tool, category, trigger, status, params, summary, timeout_s, memory_mb, max_attempts, dataset_version, target_version, finished_at)
                          SELECT 1, 1 + n % 2, 'promptfoo', 'eval', 'Scheduled', 'passed', '{"suite": "quality"}', '{"total": 65, "passed": 60}', 900, 1024, 2, 'x', '1', now() - n * interval '1 hour' FROM generate_series(1, 5000) n""")
            db.execute("INSERT INTO evidence (run_id, name, path, sha256, size) SELECT id, 'x', id || '/x', repeat('0', 64), 1 FROM runs")
            db.execute("INSERT INTO results (run_id, case_id, passed, detail, evidence_id) SELECT e.run_id, 'c' || n, true, '{}', e.id FROM evidence e, generate_series(1, 4) n")
            db.execute("""INSERT INTO findings (project_id, target_id, key, title, category, severity, status, owner, due_at, location)
                          SELECT 1, 1 + n % 7, 'k' || n, 'Finding ' || n, 'web', (ARRAY['high','medium','low'])[1 + n % 3], 'New', 'o', now() + interval '9 days', 'a.py' FROM generate_series(1, 2000) n""")
            db.execute("""INSERT INTO runs (project_id, target_id, tool, category, trigger, status, params, summary, timeout_s, memory_mb, max_attempts)
                          SELECT 1, 1 + n % 7, 'gitleaks', 'security', 'Scheduled', 'queued', '{}', '{}', 900, 1024, 2 FROM generate_series(1, 400) n""")
            db.commit()
            db.autocommit = True
            db.execute("ANALYZE")
        good = asyncio.run(measure(env, work)) & queue_speed(env)
    finally:
        database(False)
    if "--write" in sys.argv:
        cpu = f"{psutil.cpu_count(False)} cores, {psutil.virtual_memory().total / 2**30:.0f} GB memory, {platform.system()}"
        (ROOT / "docs/LOAD.md").write_text(f"# Measured limits\n\nMeasured on {date.today()} with `scripts/load_test.py --write` on one computer ({cpu}). The load came from the same computer, so a server can do more.\n"
                                           "One API process was used.\n\n" + "\n".join(lines) + "\n", "utf-8", newline="\n")
    print("\nall limits held" if good else "\nA LIMIT DID NOT HOLD")
    return not good


if __name__ == "__main__":
    sys.exit(main())
