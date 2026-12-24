"""python -m pg worker | api | promptfoo-ui"""
import logging
import os
import shutil
import subprocess
import sys

from .config import ROOT, settings

logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s %(message)s")
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "api":
    import uvicorn
    uvicorn.run("pg.api:app", host="127.0.0.1", port=8100)
elif what == "worker":
    from .connectors import CONNECTORS
    from .worker import Worker
    Worker(CONNECTORS).forever()
elif what == "promptfoo-ui":
    # Promptfoo listens on every interface. The preload script forces 127.0.0.1.
    from .connectors.promptfoo import ENTRY
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG_")} | {
        "PROMPTFOO_CONFIG_DIR": str(settings.tools_dir / "promptfoo-home"), "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_SHARING": "1"}
    sys.exit(subprocess.call([shutil.which("node"), "--require", str(ROOT / "tools/promptfoo/local_only.cjs"),
                              str(ENTRY / "dist/src/entrypoint.js"), "view", "--no", "--port", "15500"], env=env))
else:
    sys.exit(__doc__)
