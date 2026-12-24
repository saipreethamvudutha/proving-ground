"""Published vulnerability data. A missing score stays missing; nothing is estimated."""
import csv
import gzip
import json
from functools import lru_cache

from .config import settings


@lru_cache(maxsize=1)
def _kev(mtime: float) -> dict[str, str]:
    data = json.loads((settings.tools_dir / "feeds/kev.json").read_text("utf-8"))
    return {v["cveID"]: v["dateAdded"] for v in data["vulnerabilities"]}


@lru_cache(maxsize=1)
def _epss(mtime: float) -> tuple[str, dict[str, float]]:
    with gzip.open(settings.tools_dir / "feeds/epss.csv.gz", "rt") as f:
        date = f.readline().split("score_date:")[-1].strip()[:10]
        return date, {row["cve"]: float(row["epss"]) for row in csv.DictReader(f)}


def lookup(cve: str) -> dict:
    out: dict = {}
    kev, epss = settings.tools_dir / "feeds/kev.json", settings.tools_dir / "feeds/epss.csv.gz"
    if kev.is_file():
        added = _kev(kev.stat().st_mtime).get(cve)
        out |= {"kev": added is not None, "kev_added": added}
    if epss.is_file():
        date, scores = _epss(epss.stat().st_mtime)
        if cve in scores:
            out |= {"epss": scores[cve], "epss_date": date}
    return out


def cvss(vuln: dict) -> tuple[float | None, str | None]:
    scores = vuln.get("CVSS") or {}
    for source in ("nvd", "ghsa", *sorted(scores)):
        for field in ("V40Score", "V3Score"):
            if (value := scores.get(source, {}).get(field)) is not None:
                return value, f"{source} {'v4.0' if field == 'V40Score' else 'v3'}"
    return None, None
