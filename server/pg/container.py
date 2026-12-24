"""Runs one tool in a throwaway, locked-down container: files are copied in, results are copied out, nothing is mounted.

Used as `python -m pg.container spec.json`, so cancelling the job ends this process. The worker then calls `remove`,
because ending the client does not stop the container.
"""
import json
import os
import re
import shutil
import subprocess
import sys

LABEL = "provingground.db"
MISSING = "the tool did not write"


def engine_env() -> dict[str, str]:
    host = os.environ.get("DOCKER_HOST") or ("npipe:////./pipe/docker_engine" if os.name == "nt" else "")
    return {"DOCKER_HOST": host} if host else {}


def docker(*args: str, timeout: int = 60, **kw) -> subprocess.CompletedProcess:
    return subprocess.run([shutil.which("docker") or "docker", *args], env=os.environ | engine_env(), timeout=timeout, text=True, encoding="utf-8", errors="replace", **kw)


def has_image(image: str) -> bool:
    try:
        return docker("image", "inspect", image, capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def name_of(scope: str, run_id: int, attempt: int) -> str:
    """The attempt is part of the name, so a worker that lost a run can not remove the container of the next one."""
    return f"pg-run-{scope}-{run_id}-{attempt}"


def remove(scope: str, run_id: int, attempt: int) -> None:
    """Only ever names containers this project made."""
    try:
        docker("rm", "-f", name_of(scope, run_id, attempt), capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        pass


def leftovers(scope: str) -> list[tuple[int, int]]:
    """Run id and attempt of our containers that still exist, for example after the worker was killed."""
    try:
        out = docker("ps", "-a", "--filter", f"label={LABEL}={scope}", "--format", "{{.Names}}", capture_output=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    names = (re.fullmatch(rf"pg-run-{re.escape(scope)}-(\d+)-(\d+)", n) for n in out.split())
    return [(int(n[1]), int(n[2])) for n in names if n]


def main(path: str) -> int:
    spec = json.load(open(path, encoding="utf-8"))
    name = spec["name"]
    docker("rm", "-f", name, *spec.get("earlier", []), capture_output=True)
    limits = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", f"{spec['memory_mb']}m", "--network", spec["network"]]
    env = [x for k, v in spec.get("env", {}).items() for x in ("-e", f"{k}={v}")]
    entry = ["--entrypoint", spec["entrypoint"]] if spec.get("entrypoint") else []
    try:
        made = docker("create", "--name", name, "--label", f"{LABEL}={spec['scope']}", "--pull", "never", *limits, *env, *entry, spec["image"], *spec["args"],
                      capture_output=True)
        if made.returncode:
            print("could not create the container:", made.stderr.strip()[-600:], flush=True)
            return 125
        for src, dst in spec.get("copy_in", []):
            if docker("cp", src, f"{name}:{dst}", stdout=subprocess.DEVNULL, timeout=300).returncode:
                print("could not copy files into the container", flush=True)
                return 125
        try:
            code = docker("start", "-a", name, timeout=spec["timeout_s"]).returncode
        except subprocess.TimeoutExpired:
            print("the container did not end in time", flush=True)
            return 124
        for src, dst in spec.get("copy_out", []):
            got = docker("cp", f"{name}:{src}", dst, capture_output=True, timeout=300)
            if got.returncode:  # a report that was never written and a copy that failed are different things
                never = re.search(r"no such file|could not find|not found", got.stderr or "", re.I)
                print(f"{MISSING if never else 'could not copy'} {src}: {(got.stderr or '').strip()[-300:]}", flush=True)
                if not never:
                    return 125
        return code
    finally:
        docker("rm", "-f", name, capture_output=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
