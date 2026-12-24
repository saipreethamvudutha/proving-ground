"""Starts Phoenix so that it only answers to this machine's own names. Without this, a website could reach it by pointing its own name at 127.0.0.1."""
import runpy
import sys

import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware

build = uvicorn.Config.__init__


def guarded(self, app, *args, **kwargs):
    if not callable(app):
        raise SystemExit("Phoenix starts in an unexpected way, so its host check cannot be added")
    build(self, TrustedHostMiddleware(app, allowed_hosts=["127.0.0.1", "localhost"]), *args, **kwargs)


if __name__ == "__main__":
    uvicorn.Config.__init__ = guarded
    sys.argv = ["phoenix", "serve"]
    runpy.run_module("phoenix.server.main", run_name="__main__")
