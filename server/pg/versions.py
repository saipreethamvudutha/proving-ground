"""Record what was really tested, not what the database believes."""
import httpx

from .clean import clean
from .config import settings
from .connectors.promptfoo import PRACTICE
from .models import Target


# Where each kind of target reports its version. The web address is Juice Shop's own.
ASK = {"agent": "/health", "mcp": "/health", "web": "/rest/admin/application-version", "api": ""}  # the address of an API is its own description


class VersionMismatch(Exception):
    pass


def about(target: Target) -> dict | None:
    """What the target tells about itself. An ordinary website has no such address, and an API described in YAML is not read here, which gives None. Agents and MCP servers must have one."""
    try:
        r = httpx.get(target.base_url + ASK[target.kind], timeout=10)
    except httpx.HTTPError as exc:
        raise VersionMismatch(f"target did not report its version: {type(exc).__name__}") from None
    try:
        told = r.json()
        told = told["info"] if target.kind == "api" else told
        return {"version": str(told["version"]), "model": str(told.get("model") or "")}
    except (ValueError, KeyError, TypeError) as exc:
        if target.kind in ("web", "api") and r.status_code < 500:
            return None
        raise VersionMismatch(f"target did not report its version: {type(exc).__name__}") from None


def reported(target: Target) -> str | None:
    told = about(target)
    return told and told["version"]


def check(target: Target, uses_model: bool, run=None) -> dict:
    """Ask a live agent for its version and model. The practice agent uses the model of the platform, so there the model server tells the digest."""
    if target.kind not in ASK:
        return {}
    told = about(target)
    if told is None:
        return {}
    live = told["version"]
    if live != target.version:
        raise VersionMismatch(f"target runs version {live[:50]!r}, but {target.version!r} is registered")
    if target.kind != "agent":
        return {}
    model = clean(told["model"])[:150]
    if not model and uses_model and settings.model and target.product in ("", PRACTICE):
        try:
            r = httpx.get(f"{settings.gateway_url}/judge/{run.id if run else 0}/api/tags", headers={"Authorization": f"Bearer {run.model_key if run else ''}"}, timeout=10)  # only the gateway can reach the model server
            tags = [] if r.status_code == 404 else r.json()["models"]  # a server without this address keeps its exact build to itself
            model = next((f"{m['name']}@{m['digest'][:12]}" for m in tags if m["name"] == settings.model), settings.model)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            model = f"{settings.model}@unknown"
    if run is not None and run.tool == "agent-users" and settings.vision_model and target.product in ("", PRACTICE):
        model = f"{model}, images: {settings.vision_model}"[:150]
    return {"model_version": model}
