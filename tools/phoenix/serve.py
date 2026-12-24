"""Starts Phoenix so that it only answers to this machine's own names. Without this, a website could reach it by pointing its own name at 127.0.0.1."""
import runpy
import sys

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

build = Starlette.build_middleware_stack


def guarded(self):
    if not any(m.cls is TrustedHostMiddleware for m in self.user_middleware):
        self.user_middleware.insert(0, Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"]))
    return build(self)


if __name__ == "__main__":
    Starlette.build_middleware_stack = guarded
    sys.argv = ["phoenix", "serve"]
    runpy.run_module("phoenix.server.main", run_name="__main__")
