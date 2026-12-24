"""Record what was really tested, not what the database believes."""
import httpx

from .config import settings
from .models import Target


class VersionMismatch(Exception):
    pass


def check(target: Target, uses_model: bool) -> dict:
    """Ask a live agent for its version and the model server for the model digest."""
    if target.kind != "agent":
        return {}
    try:
        live = str(httpx.get(f"{target.base_url}/health", timeout=10).json()["version"])
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise VersionMismatch(f"target did not report its version: {type(exc).__name__}") from None
    if live != target.version:
        raise VersionMismatch(f"target runs version {live[:50]!r}, but {target.version!r} is registered")
    model = ""
    if uses_model and settings.model:
        try:
            tags = httpx.get(f"{settings.model_url}/api/tags", timeout=10).json()["models"]
            model = next((f"{m['name']}@{m['digest'][:12]}" for m in tags if m["name"] == settings.model), settings.model)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            model = f"{settings.model}@unknown"
    return {"model_version": model}
