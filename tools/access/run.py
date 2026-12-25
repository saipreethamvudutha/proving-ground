"""Runs inside the sandbox. Two test accounts of the same API: can one of them read what belongs to the other?

It only reads (GET). First each account asks for its own lists. Then the other account, and a visitor without one, ask for the
same single things. Answers are compared, but only their size and a hash are written down, because they can hold personal data.
"""
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

root, description, header, first, second, only = sys.argv[1:7]
MOST_THINGS = 5  # of each list


def ask(path, who=None):
    """Status and body. 0 means that no answer came."""
    try:
        with urllib.request.urlopen(urllib.request.Request(root + path, headers={header: who, "Accept": "application/json"} if who else {}), timeout=30) as r:
            return r.status, r.read(5_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(100_000)
    except (OSError, ValueError):
        return 0, b""


def parsed(body):
    try:
        return json.loads(body)
    except ValueError:
        return None


def things(value):
    """The first list of objects in an answer, also when it is wrapped, as in {"data": [...]}."""
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        for v in value.values():
            if isinstance(v, list) and any(isinstance(x, dict) for x in v):
                return [x for x in v if isinstance(x, dict)]
    return []


def number(thing, name):
    """The id of a thing. `orderId` in the address is often just `id` in the answer."""
    for k in (name, "id", "uuid", "_id", "Id", "ID"):
        if isinstance(thing.get(k), (str, int)) and not isinstance(thing.get(k), bool) and str(thing[k]):
            return str(thing[k])
    return None


status, text = ask(description)
if status != 200:
    sys.exit(f"the description of the API answered with status {status}")
spec = parsed(text)
if spec is None:
    import yaml  # only the sandbox image has it, and a description in JSON does not need it
    try:
        spec = yaml.safe_load(text.decode("utf-8", "replace"))
    except yaml.YAMLError:
        pass
if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
    sys.exit("this address does not give an OpenAPI description")
if "swagger" in spec:
    base = str(spec.get("basePath") or "")
else:
    server = (spec.get("servers") or [{}])[0]
    base = str(server.get("url") or "")
    for name, about in (server.get("variables") or {}).items():
        base = base.replace("{" + str(name) + "}", str(about.get("default", "")))
    base = urllib.parse.urlsplit(urllib.parse.urljoin("http://here" + description, base)).path if base else ""
base = base.rstrip("/")


def needs(path):
    """Names of the values that a GET needs apart from the address itself."""
    about = spec["paths"][path]
    rows = [p for p in (about.get("parameters") or []) + (about["get"].get("parameters") or []) if isinstance(p, dict)]
    return [p.get("name") for p in rows if p.get("required") and p.get("in") != "path"]


reads = sorted(p for p, about in spec["paths"].items() if isinstance(about, dict) and isinstance(about.get("get"), dict))
lists, public = {}, set()
for path in reads:
    if "{" not in path and not needs(path):
        rows = {}
        for who, key in (("first", first), ("second", second)):
            code, body = ask(base + path, key)
            rows[who] = things(parsed(body)) if code == 200 else []
        lists[path] = rows
        if rows["first"] == rows["second"] and ask(base + path)[0] == 200:
            public.add(path)

out = []
for path in reads:
    names = re.findall(r"{([^}]+)}", path)
    if not names or (only and only != path):
        continue
    row = {"path": path, "tried": [], "note": ""}
    out.append(row)
    parent = path[:path.index("{")].rstrip("/")
    if len(names) > 1 or needs(path):
        row["note"] = "it needs more than one value"
        continue
    if parent in public:
        row["note"] = "public"
        continue
    if parent not in lists:
        row["note"] = f"{parent or '/'} gives no list to take an id from"
        continue
    ids = {who: [n for t in lists[parent][who] if (n := number(t, names[0]))] for who in ("first", "second")}
    for owner, other, key, stranger in (("first", "second", first, second), ("second", "first", second, first)):
        for n in [n for n in ids[owner] if n not in ids[other]][:MOST_THINGS]:
            place = base + path.replace("{" + names[0] + "}", urllib.parse.quote(n, safe=""))
            (own, mine), (code, got), (visitor, open_) = ask(place, key), ask(place, stranger), ask(place)
            row["tried"].append({"owner": owner, "id": n, "own": own, "other": code, "visitor": visitor, "same": bool(mine) and mine == got, "visitor_same": bool(mine) and mine == open_,
                                 "bytes": len(got), "sha256": hashlib.sha256(got).hexdigest()})
    if not row["tried"]:
        row["note"] = "no account has a thing here that the other one does not have"

same = [p for p, rows in lists.items() if rows["first"] and rows["first"] == rows["second"] and p not in public]
json.dump({"title": str((spec.get("info") or {}).get("title"))[:200], "version": str((spec.get("info") or {}).get("version"))[:50], "operations": out, "same_lists": same}, open("access.json", "w", encoding="utf-8"), indent=1)
print(f"{sum(len(r['tried']) for r in out)} things tried at {sum(bool(r['tried']) for r in out)} of {len(out)} addresses", flush=True)
