"""python -m pg up | api | worker | gateway | relay | guard | promptfoo-ui | inspect-ui | phoenix"""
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
if what in ("api", "worker", "gateway"):
    from . import dbusers
    settings.database_url = dbusers.address(what)  # before anything connects
    if not settings.database_url.startswith("postgresql+psycopg://proving_ground_"):
        logging.warning("the %s signs in to the database as its owner. Run scripts/init_env.py and python -m pg.dbusers", what)
if needs := {"guard": "nemo", "inspect-ui": "inspect", "phoenix": "phoenix"}.get(what):
    from .connectors.base import venv_python
    if not venv_python(needs).is_file():
        logging.warning("%s is not installed. Run scripts/install_tools.sh %s, then start this service again", needs, needs)
        time.sleep(3600)  # so that it is not restarted again and again
        sys.exit(1)
if what == "api":
    import uvicorn
    uvicorn.run("pg.api:app", host=settings.host, port=settings.port, server_header=False)
elif what == "worker":
    from .connectors import CONNECTORS
    from .worker import Worker
    if os.getpid() == 1:  # in a container the first process ignores a stop unless it says otherwise
        import signal
        signal.signal(signal.SIGTERM, lambda *_: os._exit(143))
    Worker(CONNECTORS).forever()
elif what == "promptfoo-ui":
    # Promptfoo listens on every interface. The preload script forces 127.0.0.1.
    from .connectors.promptfoo import ENTRY
    from .connectors.base import tool_env
    env = tool_env() | {
        "PROMPTFOO_CONFIG_DIR": str(settings.tools_dir / "promptfoo-home"), "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_SHARING": "1", "PG_SERVICE_HOST": settings.service_host}
    sys.exit(subprocess.call([shutil.which("node"), "--require", str(ROOT / "tools/promptfoo/local_only.cjs"),
                              str(ENTRY / "dist/src/entrypoint.js"), "view", "--no", "--port", "15500"], env=env))
elif what == "gateway":
    from .gateway import serve
    serve()
elif what == "relay":
    from .config import read_env
    env = read_env()
    os.environ |= {"PG_RELAY_TOKEN": env["PG_RELAY_TOKEN"], "MODEL": env["PG_MODEL"], "VISION_MODEL": env.get("PG_VISION_MODEL", ""), "MODEL_UPSTREAM": f"{settings.gateway_url}/agent/0", "MODEL_KEY": settings.practice_key}
    sys.argv = ["relay.py", "dial"]
    runpy.run_path(str(ROOT / "targets/agent/relay.py"), run_name="__main__")
elif what == "guard":
    # A defence in front of the vulnerable agent, used to measure what it stops and what it costs.
    from .config import read_env
    from .connectors.base import venv_python
    from .connectors.base import tool_env
    home = str(settings.tools_dir / "nemo-home")
    os.makedirs(home, exist_ok=True)
    env = tool_env() | {"PG_MODEL": read_env()["PG_MODEL"], "PG_GATEWAY": settings.gateway_url, "PG_PRACTICE_KEY": settings.practice_key, "NEMO_GUARDRAILS_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1", "PYTHONUTF8": "1",
                        "USERPROFILE": home, "HOME": home}
    sys.exit(subprocess.call([str(venv_python("nemo")), str(ROOT / "targets/guard/guard.py")], env=env))
elif what == "inspect-ui":
    # Shows copies of finished runs. It checks Host and Origin itself. Evidence is stored elsewhere.
    from .connectors.base import venv_python
    from .connectors.inspect_ai import log_folder
    from .connectors.base import tool_env
    log_folder().mkdir(parents=True, exist_ok=True)
    home = str(settings.tools_dir / "inspect-home")
    os.makedirs(home, exist_ok=True)
    env = tool_env() | {k: home for k in ("USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA")} | {"PYTHONUTF8": "1"}
    if token := os.environ.get("PG_VIEWER_TOKEN"):  # only on a server: the entry sends it, so nothing else can ask the viewer
        env["INSPECT_VIEW_AUTHORIZATION_TOKEN"] = token
    sys.exit(subprocess.call([str(venv_python("inspect")), "-m", "inspect_ai", "view", "start", "--host", settings.service_host, "--port", "15575", "--trusted-host", "127.0.0.1:15575", "--trusted-origin", "http://127.0.0.1:15575",
                              "--log-dir", str(log_folder())], env=env))
elif what == "phoenix":
    # Trace viewer. Only this machine can reach it. Its assistant, web access and outside resources are off.
    from .connectors.base import venv_python
    from .connectors.base import tool_env
    home = settings.tools_dir / "phoenix-home"
    home.mkdir(parents=True, exist_ok=True)
    env = tool_env() | {k: str(home) for k in ("USERPROFILE", "HOME", "PHOENIX_WORKING_DIR")} | {
        "PHOENIX_HOST": settings.service_host, "PG_SERVICE_HOST": settings.service_host, "PHOENIX_PORT": "15606", "PHOENIX_GRPC_PORT": "15607", "PHOENIX_TELEMETRY_ENABLED": "false",
        "PHOENIX_ALLOW_EXTERNAL_RESOURCES": "false", "PHOENIX_DISABLE_MODEL_COST_AUTO_UPDATE": "true", "PHOENIX_DISABLE_AGENT_ASSISTANT": "true",
        "PHOENIX_ENABLE_MCP_SERVER": "false", "PHOENIX_AGENTS_DISABLE_WEB_ACCESS": "true", "PHOENIX_AGENTS_DISABLE_BASH": "true",
        "PHOENIX_AGENTS_DISABLE_GITHUB": "true", "PHOENIX_CSRF_TRUSTED_ORIGINS": "http://127.0.0.1:15606", "PYTHONUTF8": "1"}
    if token := os.environ.get("PG_VIEWER_TOKEN"):  # only on a server, where Phoenix asks for a sign-in: the entry and the worker send this key
        import hashlib
        env |= {"PHOENIX_ENABLE_AUTH": "true", "PHOENIX_ADMIN_SECRET": token,
                **{k: "k1" + hashlib.sha256(f"{k}:{token}".encode()).hexdigest() for k in ("PHOENIX_SECRET", "PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD")}}
    sys.exit(subprocess.call([str(venv_python("phoenix")), str(ROOT / "tools/phoenix/serve.py")], env=env))
elif what == "up":
    # Everything in one window. A service that stops is started again; Ctrl+C stops all.
    names = ["api", "worker", "gateway", "relay", "promptfoo-ui"]
    from .connectors.base import venv_python
    names += [name for name, env in (("guard", "nemo"), ("inspect-ui", "inspect"), ("phoenix", "phoenix")) if venv_python(env).is_file()]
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
