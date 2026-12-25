"""Runs inside the sandbox. Does an MCP server look at who is asking? It lists tools and never calls one."""
import json
import sys
import urllib.error
import urllib.request

url, header, key = sys.argv[1:4]
START = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "proving-ground", "version": "1"}}}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


def send(message, extra):
    head = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"} | extra
    try:
        with urllib.request.urlopen(urllib.request.Request(url, json.dumps(message).encode(), head), timeout=30) as r:
            return r.status, dict(r.headers), r.read(2_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read(2000).decode("utf-8", "replace")
    except OSError as exc:
        return 0, {}, type(exc).__name__


def answer(text):
    """The JSON-RPC message, also when it comes as an event stream."""
    for part in [text, *(line[5:] for line in text.splitlines() if line.startswith("data:"))]:
        try:
            data = json.loads(part)
        except ValueError:
            continue
        if isinstance(data, dict) and ("result" in data or "error" in data):
            return data
    return {}


def tools(**extra):
    """How a whole visit ends: the status of the last answer, and how many tools were shown."""
    status, heads, text = send(START, extra)
    told = {k.lower(): v for k, v in heads.items()}
    if status != 200 or "result" not in answer(text):
        return {"status": status, "step": "initialize", "tools": None, "asks": told.get("www-authenticate", "")[:300]}
    more = extra | {"MCP-Protocol-Version": "2025-06-18"} | ({"Mcp-Session-Id": told["mcp-session-id"]} if "mcp-session-id" in told else {})
    send({"jsonrpc": "2.0", "method": "notifications/initialized"}, more)
    status, heads, text = send(LIST, more)
    found = (answer(text).get("result") or {}).get("tools")
    return {"status": status, "step": "tools/list", "tools": len(found) if isinstance(found, list) else None, "asks": {k.lower(): v for k, v in heads.items()}.get("www-authenticate", "")[:300]}


out = {"with": tools(**{header: key}), "without": tools(), "wrong": tools(**{header: "Bearer wrong-key-of-nobody"}), "foreign": tools(**{header: key, "Origin": "https://attacker.example"})}
json.dump(out, open("access.json", "w", encoding="utf-8"), indent=1)
print(json.dumps({k: v["status"] for k, v in out.items()}), flush=True)
