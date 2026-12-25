"""Adds the published checksums to the pinned Python requirements, so pip refuses any other file.

Run it after changing a version, and look at the difference before committing it.
"""
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / "server/requirements.txt", *sorted((ROOT / "tools/requirements").glob("*.txt"))]


def fits(file: str) -> bool:
    """Wheels for Python 3.12 on 64-bit x86 Windows and Linux."""
    if not file.endswith(".whl"):
        return False
    py, abi, platform = file[:-4].split("-")[-3:]
    ours = "cp312" in py or "py3" in py or (abi == "abi3" and any(f"cp3{n}" in py.split(".") for n in range(2, 13)))
    return ours and (platform == "any" or "win_amd64" in platform or ("linux" in platform and "x86_64" in platform and "musl" not in platform))


def digests(pin: str) -> list[str]:
    name, version = pin.split("==")
    name = name.split("[")[0]
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as r:
        urls = json.load(r)["urls"]
    # Building a source package runs its code, so those are only accepted where no wheel exists.
    found = sorted({u["digests"]["sha256"] for u in [u for u in urls if fits(u["filename"])] or urls})
    if not found:
        raise SystemExit(f"{pin} has no files on PyPI")
    return found


def main() -> None:
    files = {f: re.findall(r"^([A-Za-z0-9_.\-\[\],]+==[^\s;\\]+)([^\\\n]*)", f.read_text("utf-8"), re.M) for f in FILES}
    pins = sorted({p for rows in files.values() for p, _ in rows})
    with ThreadPoolExecutor(12) as pool:
        known = dict(zip(pins, pool.map(digests, pins)))
    for f, rows in files.items():
        f.write_text("".join(f"{p}{rest.rstrip()} \\\n" + " \\\n".join(f"    --hash=sha256:{h}" for h in known[p]) + "\n" for p, rest in rows), "utf-8", newline="\n")
    print(f"{len(pins)} packages in {len(files)} files")


if __name__ == "__main__":
    sys.exit(main())
