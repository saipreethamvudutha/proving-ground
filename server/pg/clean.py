"""Make hostile tool output safe to store in PostgreSQL text and JSON, and take secrets out of it."""
import math
import re
from html import escape
from urllib.parse import quote


def clean(value, depth: int = 0):
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if depth > 40:
        return "[nested too deeply]"
    if isinstance(value, dict):
        return {clean(str(k)): clean(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v, depth + 1) for v in value]
    return value


def parts_of(value: str) -> list[bytes]:
    """The whole header and every piece of it that could be the secret, longest first."""
    pieces = [value, *re.split(r"[\s;,]+", value)]
    pieces += [p.partition("=")[2] for p in pieces]
    pieces += [x for p in pieces for x in (quote(p, safe=""), re.sub("%..", lambda m: m[0].lower(), quote(p, safe="")), p.replace("/", "\\/"), escape(p))]  # as a page or an answer may write it
    return sorted({p.encode() for p in pieces if len(p) >= 6} - {b"Bearer", b"Digest", b"ApiKey"} | {value.encode()}, key=len, reverse=True)


def hide(data: bytes, secret: list[bytes]) -> bytes:
    for s in secret:
        data = data.replace(s, b"[key removed]")
    return data
