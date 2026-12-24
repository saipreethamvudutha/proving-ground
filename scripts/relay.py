"""Run the host side of the model relay with settings from .env."""
import os
import runpy
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line)
os.environ |= {"PG_RELAY_TOKEN": env["PG_RELAY_TOKEN"], "MODEL": env["PG_MODEL"]}
sys.argv = ["relay.py", "dial"]
runpy.run_path(str(root / "targets/agent/relay.py"), run_name="__main__")
