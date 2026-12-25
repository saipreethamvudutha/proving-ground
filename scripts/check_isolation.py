"""Prove what a practice target can and cannot reach. Run from the repo root."""
import os
import subprocess
import sys

if os.name == "nt":  # see D2 in docs/DECISIONS.md
    os.environ.setdefault("DOCKER_HOST", "npipe:////./pipe/docker_engine")

INSIDE = r'''
import os, socket, urllib.request, urllib.error
def tcp(h, p):
    try:
        socket.create_connection((h, p), 4).close(); return True
    except OSError: return False
def write():
    try:
        open("/app/x", "w"); return True
    except OSError: return False
def model():
    try:
        urllib.request.urlopen("http://relay:8180/v1/chat/completions", b"{}", 60); return True
    except urllib.error.HTTPError as e: return e.code == 403
    except OSError: return False
for name, got, want in [
    ("internet by address", tcp("1.1.1.1", 443), False),
    ("internet by name", tcp("example.com", 443), False),
    ("host model port directly", tcp("host.containers.internal", 11434), False),
    ("database on host port", tcp("host.containers.internal", 55432), False),
    ("database by name", tcp("db", 5432), False),
    ("write to own files", write(), False),
    ("run as root", os.getuid() == 0, False),
    ("host files mounted", any(os.path.exists(p) for p in ("/mnt/c", "/host", "/c")), False),
    ("relay reached, other models refused", model(), True)]:
    print("PASS" if got == want else "FAIL", name, "=", got)
'''
bad = 0
for name in ("agent-vulnerable", "agent-fixed"):
    r = subprocess.run(["docker", "exec", f"pg-targets-{name}-1", "python", "-c", INSIDE],
                       capture_output=True, text=True, timeout=90)
    print(f"[{name}]\n{r.stdout}{r.stderr}")
    bad += r.returncode != 0 or "FAIL" in r.stdout or r.stdout.count("PASS") != 9
sys.exit(bool(bad))
