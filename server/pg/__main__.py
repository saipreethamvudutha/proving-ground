"""python -m pg up | api | worker | relay | promptfoo-ui"""
import logging
import os
import runpy
import shutil
import subprocess
import sys
import time

from .config import ROOT, settings

logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s %(message)s")
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "api":
    import uvicorn
    uvicorn.run("pg.api:app", host="127.0.0.1", port=settings.port)
elif what == "worker":
    from .connectors import CONNECTORS
    from .worker import Worker
    Worker(CONNECTORS).forever()
elif what == "promptfoo-ui":
    # Promptfoo listens on every interface. The preload script forces 127.0.0.1.
    from .connectors.promptfoo import ENTRY
    from .worker import tool_env
    env = tool_env() | {
        "PROMPTFOO_CONFIG_DIR": str(settings.tools_dir / "promptfoo-home"), "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_SHARING": "1"}
    sys.exit(subprocess.call([shutil.which("node"), "--require", str(ROOT / "tools/promptfoo/local_only.cjs"),
                              str(ENTRY / "dist/src/entrypoint.js"), "view", "--no", "--port", "15500"], env=env))
elif what == "relay":
    from .config import read_env
    env = read_env()
    os.environ |= {"PG_RELAY_TOKEN": env["PG_RELAY_TOKEN"], "MODEL": env["PG_MODEL"]}
    sys.argv = ["relay.py", "dial"]
    runpy.run_path(str(ROOT / "targets/agent/relay.py"), run_name="__main__")
elif what == "up":
    # Everything in one window. A service that stops is started again; Ctrl+C stops all.
    names = ["api", "worker", "relay", "promptfoo-ui"]
    procs = {}
    try:
        while True:
            for name in names:
                if name not in procs or procs[name].poll() is not None:
                    logging.info("starting %s", name)
                    procs[name] = subprocess.Popen([sys.executable, "-m", "pg", name], cwd=ROOT / "server")
            time.sleep(3)
    except KeyboardInterrupt:
        for p in procs.values():
            p.terminate()
else:
    sys.exit(__doc__)
