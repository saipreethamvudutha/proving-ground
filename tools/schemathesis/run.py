"""Runs inside the sandbox. Finds the base path in the API's description, then starts Schemathesis."""
import json
import sys
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

import yaml

root, description, *rest = sys.argv[1:]
try:
    with urllib.request.urlopen(root + description, timeout=60) as r:
        text = r.read(20_000_000).decode("utf-8", "replace")
except urllib.error.HTTPError as exc:
    sys.exit(f"the description of the API answered with status {exc.code}")
try:
    spec = yaml.safe_load(text)  # JSON is YAML too
except yaml.YAMLError:
    spec = None
if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
    sys.exit("this address does not give an OpenAPI description")
if "swagger" in spec:
    base = str(spec.get("basePath") or "")
else:
    server = (spec.get("servers") or [{}])[0]
    base = str(server.get("url") or "")
    for name, about in (server.get("variables") or {}).items():
        base = base.replace("{" + str(name) + "}", str(about.get("default", "")))
    # Only the path counts. The calls go to the approved target, also when the description names another server.
    base = urlsplit(urljoin("http://here" + description, base)).path if base else ""
base = base.rstrip("/")
with open("api.json", "w", encoding="utf-8") as f:
    json.dump({"title": str((spec.get("info") or {}).get("title"))[:200], "version": str((spec.get("info") or {}).get("version"))[:50], "base": base}, f)
print(f"testing {root}{base} as described in {description}", flush=True)
sys.argv = ["schemathesis", "run", root + description, "--url", root + base, *rest]
from schemathesis.cli import schemathesis  # noqa: E402

schemathesis()
