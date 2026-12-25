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
import threading

from .clean import hide, parts_of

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


def cpus() -> list[str]:
    """Four at most. An engine refuses more than it has, and a rootless one may not be able to limit them."""
    said = docker("info", "--format", "{{.NCPU}} {{.CPUCfsQuota}}", capture_output=True, timeout=20).stdout.split()
    return ["--cpus", str(min(4, int(said[0])))] if len(said) == 2 and said[0].isdigit() and said[1] == "true" else []


def watch(name: str, timeout: int, secret: list[bytes]) -> int:
    """Start the container and show what it prints, without the secrets."""
    argv, env = [shutil.which("docker") or "docker", "start", "-a", name], os.environ | engine_env()
    if not secret:
        return subprocess.run(argv, env=env, timeout=timeout).returncode
    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as p:
        ended = []
        late = threading.Timer(timeout, lambda: (ended.append(1), p.kill()))
        late.start()
        try:
            for line in p.stdout:
                sys.stdout.buffer.write(hide(line, secret))
                sys.stdout.buffer.flush()
            code = p.wait()
        finally:
            late.cancel()
        if ended:
            raise subprocess.TimeoutExpired(argv, timeout)
        return code


def main(path: str) -> int:
    spec = json.load(open(path, encoding="utf-8"))
    name = spec["name"]
    docker("rm", "-f", name, *spec.get("earlier", []), capture_output=True)
    limits = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", f"{spec['memory_mb']}m", "--memory-swap", f"{spec['memory_mb']}m", *cpus(), "--network", spec["network"],
              *(["--user", spec["user"]] if spec.get("user") else [])]
    env = [x for k, v in spec.get("env", {}).items() for x in ("-e", f"{k}={v}")]
    secrets = spec.get("secret_env", [])  # only the names stand here. The values come from the environment of this process
    env += [x for k in secrets for x in ("-e", k)]
    secret = sorted({p for k in secrets for p in parts_of(os.environ.get(k, "")) if p}, key=len, reverse=True)
    if spec["network"] != "none" and docker("network", "inspect", "--format", "{{.Internal}}", spec["network"], capture_output=True).stdout.strip() != "true":
        print(f"note: the network {spec['network']} is not closed, so only your firewall keeps the scanner at its target", flush=True)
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
            code = watch(name, spec["timeout_s"], secret)
        except subprocess.TimeoutExpired:
            print("the container did not end in time", flush=True)
            return 124
        for src, dst in spec.get("copy_out", []):
            raw = f"{dst}.raw" if secret else dst  # only a cleaned file gets the name that is kept as evidence
            got = docker("cp", f"{name}:{src}", raw, capture_output=True, timeout=300)
            if got.returncode:  # a report that was never written and a copy that failed are different things
                never = re.search(r"no such file|could not find|not found", got.stderr or "", re.I)
                print(f"{MISSING if never else 'could not copy'} {src}: {(got.stderr or '').strip()[-300:]}", flush=True)
                if not never:
                    return 125
            elif secret:
                with open(raw, "rb") as f:
                    data = hide(f.read(), secret)
                with open(raw, "wb") as f:
                    f.write(data)
                os.replace(raw, dst)
        return code
    finally:
        docker("rm", "-f", name, capture_output=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
