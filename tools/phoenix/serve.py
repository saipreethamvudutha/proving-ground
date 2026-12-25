"""Starts Phoenix so that it only answers to this machine's own names. Without this, a website could reach it by pointing its own name at 127.0.0.1."""
import os
import runpy
import sys

import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware

# On a server it sits on a closed container network, where the worker calls it "phoenix". Otherwise only this machine may ask.
HOSTS = ["127.0.0.1", "localhost"] + (["phoenix"] if os.environ.get("PG_SERVICE_HOST", "127.0.0.1") != "127.0.0.1" else [])
build = uvicorn.Config.__init__


def guarded(self, app, *args, **kwargs):
    if not callable(app):
        raise SystemExit("Phoenix starts in an unexpected way, so its host check cannot be added")
    build(self, TrustedHostMiddleware(app, allowed_hosts=HOSTS), *args, **kwargs)


if __name__ == "__main__":
    uvicorn.Config.__init__ = guarded
    sys.argv = ["phoenix", "serve"]
    runpy.run_module("phoenix.server.main", run_name="__main__")
