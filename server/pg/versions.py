"""Record what was really tested, not what the database believes."""
import httpx

from .config import settings
from .models import Target


# Where each kind of target reports its version. The web address is Juice Shop's own.
ASK = {"agent": "/health", "mcp": "/health", "web": "/rest/admin/application-version"}


class VersionMismatch(Exception):
    pass


def reported(target: Target) -> str | None:
    """The version the target tells. An ordinary website has no such address, which gives None. Agents and MCP servers must have one."""
    try:
        r = httpx.get(target.base_url + ASK[target.kind], timeout=10)
    except httpx.HTTPError as exc:
        raise VersionMismatch(f"target did not report its version: {type(exc).__name__}") from None
    try:
        return str(r.json()["version"])
    except (ValueError, KeyError, TypeError) as exc:
        if target.kind == "web" and r.status_code < 500:
            return None
        raise VersionMismatch(f"target did not report its version: {type(exc).__name__}") from None


def check(target: Target, uses_model: bool) -> dict:
    """Ask a live agent for its version and the model server for the model digest."""
    if target.kind not in ASK:
        return {}
    live = reported(target)
    if live is None:
        return {}
    if live != target.version:
        raise VersionMismatch(f"target runs version {live[:50]!r}, but {target.version!r} is registered")
    if target.kind != "agent":
        return {}
    model = ""
    if uses_model and settings.model:
        try:
            tags = httpx.get(f"{settings.model_url}/api/tags", timeout=10).json()["models"]
            model = next((f"{m['name']}@{m['digest'][:12]}" for m in tags if m["name"] == settings.model), settings.model)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            model = f"{settings.model}@unknown"
    return {"model_version": model}
