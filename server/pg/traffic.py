"""Real traffic of an agent: reads its traces, looks for signs that an answer went wrong, and notices when that happens more often.

A failed answer can then become a permanent test, on the page of the run. Personal data is taken out before anything is stored,
and the file itself is not kept. No model reads the traffic, and an answer without a sign of failure is not proven to be right.
"""
import json
import re

from .clean import clean
from .fixes import SECRET

MAX_TRACES, MAX_SPANS, MAX_TEXT, SPARE = 2000, 100_000, 8000, 400
ENOUGH = 30  # fewer answers than this say nothing about a trend
PERSONAL = ((SECRET, "[secret]"), (re.compile(r"(?i)\bBearer\s+[\w.~+/=-]{12,}|(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*|(?<![\w-])sk-[\w-]{16,}"), "[secret]"),
            (re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"), "[email]"), (re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"), "[bank account]"),
            (re.compile(r"(?<![\w-])(?:\d[ -]?){13,19}(?![\w-])"), "[card number]"), (re.compile(r"(?<![\w-])\+?\d{1,3}[ .(/-]{1,2}\d[\d ()./-]{5,14}\d(?![\w-])|(?<!\w)\+\d{8,15}(?!\w)|\(\d{2,4}\)[ .-]?\d{3,4}[ .-]?\d{3,4}(?!\w)|(?<![\w.-])\d{10,12}(?![\w-])"), "[phone]"),
            (re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?)(?![\w:])"), "[address]"))
BAD_WORDS = {"bad", "negative", "down", "thumbs_down", "thumbs-down", "incorrect", "wrong", "dislike"}


def mask(value, depth: int = 0):
    """Takes out what usually points to a person. Names and postal addresses stay, because no fixed rule finds them."""
    if isinstance(value, str):
        long = len(value) > MAX_TEXT + SPARE
        value = clean(value[:MAX_TEXT + SPARE])
        for pattern, word in PERSONAL:
            value = pattern.sub(word, value)
        return (value[:-SPARE] if long else value)[:MAX_TEXT]  # half an address at the edge would not be recognised, so the edge goes
    if isinstance(value, int | float) and not isinstance(value, bool):
        return value if (hidden := mask(str(value))) == str(value) else hidden
    if depth > 12:
        return "[nested too deeply]"
    if isinstance(value, dict):
        return {mask(str(k))[:200]: mask(v, depth + 1) for k, v in list(value.items())[:200]}
    if isinstance(value, list):
        return [mask(v, depth + 1) for v in value[:200]]
    return value


def text_of(v) -> str:
    return v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False)


def plain(attribute: dict):
    """The value of one OpenTelemetry attribute."""
    v = attribute.get("value") or {}
    for kind in ("stringValue", "boolValue", "doubleValue"):
        if kind in v:
            return v[kind]
    if "intValue" in v:
        return int(v["intValue"])
    if "arrayValue" in v:
        return [plain({"value": x}) for x in v["arrayValue"].get("values") or []]
    return None


def message(value, roles: tuple[str, ...]) -> str:
    """The last message of these roles. Messages come as a list, as JSON in a text, or as plain text."""
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except ValueError:
            return value
    else:
        data = value
    if isinstance(data, dict):
        data = next((data[k] for k in ("messages", "input", "question", "text", "output", "content") if k in data), data)
    if not isinstance(data, list):
        return text_of(data)
    for m in reversed(data):
        if isinstance(m, dict) and m.get("role") in roles:
            parts = m.get("parts") or m.get("content") or ""
            if isinstance(parts, list):
                return "\n".join(text_of(p.get("content") or p.get("text")) for p in parts if isinstance(p, dict) and (p.get("content") or p.get("text")))
            return text_of(parts)
    return ""


def spans_of(data) -> list[dict]:
    """OpenTelemetry JSON, or what the interface of Phoenix gives, in one form."""
    out = []
    if isinstance(data, dict) and isinstance(data.get("resourceSpans"), list):
        for r in data["resourceSpans"]:
            for scope in r.get("scopeSpans") or []:
                for s in scope.get("spans") or []:
                    out.append({"trace": s["traceId"], "id": s["spanId"], "parent": s.get("parentSpanId") or "", "name": str(s.get("name") or ""), "start": str(s.get("startTimeUnixNano") or ""),
                                "error": str((s.get("status") or {}).get("code") or "") in ("2", "STATUS_CODE_ERROR"), "a": {x["key"]: plain(x) for x in s.get("attributes") or [] if isinstance(x.get("key"), str)}, "kind": ""})
    elif isinstance(data, dict) and isinstance(data.get("data"), list):
        for s in data["data"]:
            out.append({"trace": s["context"]["trace_id"], "id": s["context"]["span_id"], "parent": s.get("parent_id") or "", "name": str(s.get("name") or ""), "start": str(s.get("start_time") or ""),
                        "error": s.get("status_code") == "ERROR", "a": s.get("attributes") or {}, "kind": str(s.get("span_kind") or "")})
    if len(out) > MAX_SPANS:
        raise ValueError(f"more than {MAX_SPANS} steps. Split the file")
    return out


def first(a: dict, *names):
    return next((a[n] for n in names if a.get(n) not in (None, "")), None)


def is_tool(s: dict) -> bool:
    return s["kind"] == "TOOL" or s["a"].get("openinference.span.kind") == "TOOL" or s["a"].get("gen_ai.operation.name") == "execute_tool" or "gen_ai.tool.name" in s["a"]


def from_spans(spans: list[dict]) -> list[dict]:
    traces = {}
    for s in spans:
        traces.setdefault(s["trace"], []).append(s)
    out = []
    for number, steps in traces.items():
        steps.sort(key=lambda s: (len(s["start"]), s["start"]))
        ids = {s["id"] for s in steps}
        root = next((s for s in steps if s["parent"] not in ids), steps[0])
        order = [root, *(s for s in steps if s is not root)]
        ask = next((t for s in order if (t := message(first(s["a"], "input.value", "gen_ai.input.messages", "gen_ai.prompt", "langfuse.trace.input", "traceloop.entity.input"), ("user", "human")))), "")
        said = ("output.value", "gen_ai.output.messages", "gen_ai.completion", "langfuse.trace.output", "traceloop.entity.output")
        spoke = [root] if any(n in root["a"] for n in said) else [s for s in reversed(steps) if not is_tool(s)]  # an empty answer of the whole is an empty answer
        answer = next((t for s in spoke if (t := message(first(s["a"], *said), ("assistant", "model", "ai")))), "")
        tools = [{"tool": text_of(first(s["a"], "gen_ai.tool.name", "tool.name") or s["name"]), "args": first(s["a"], "gen_ai.tool.call.arguments", "input.value"), "result": first(s["a"], "gen_ai.tool.call.result", "output.value")}
                 for s in steps if is_tool(s)]
        out.append({"id": number, "input": ask, "output": answer, "tools": tools, "signs": [f"the step {mask(s['name'])[:80]} ended with an error" for s in steps if s["error"]][:5],
                    "feedback": next((v for s in order if (v := first(s["a"], "feedback", "user.feedback", "feedback.label", "feedback.score")) is not None), None)})
    return out


def from_rows(rows: list) -> list[dict]:
    out = []
    for n, r in enumerate(rows, 1):
        if not isinstance(r, dict) or "input" not in r or "output" not in r:
            raise ValueError(f"entry {n} has no input and output")
        tools = [{"tool": text_of(t.get("tool") or t.get("name")), "args": t.get("args"), "result": t.get("result")} for t in r.get("tools") or [] if isinstance(t, dict)]
        signs = ([f"marked as failed: {mask(text_of(r.get('why')))[:300]}".rstrip(": ")] if r.get("failed") is True else []) + (["it ended with an error"] if r.get("error") or r.get("level") == "ERROR" else [])
        out.append({"id": text_of(r.get("id") or n), "input": message(r["input"], ("user", "human")), "output": message(r["output"], ("assistant", "model", "ai")), "tools": tools, "signs": signs, "feedback": r.get("feedback")})
    return out


def disliked(v) -> bool:
    if isinstance(v, bool):
        return not v
    return v <= 0 if isinstance(v, (int, float)) else str(v).strip().lower() in BAD_WORDS


def read(raw: bytes) -> list[dict]:
    """Each answer once, without personal data: {id, input, output: {text, tools}, signs}. Everything in the file is hostile text."""
    try:
        data = json.loads(raw)
    except ValueError:
        data = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]  # one JSON object on each line
        if data and all(isinstance(x, dict) and "resourceSpans" in x for x in data):  # as the OpenTelemetry collector writes it
            data = {"resourceSpans": [r for x in data for r in x["resourceSpans"]]}
    if isinstance(data, dict) and "input" in data:
        data = [data]
    found = from_rows(data) if isinstance(data, list) else from_spans(spans_of(data))
    if not found:
        raise ValueError("there are no answers in this file")
    if len(found) > MAX_TRACES:
        raise ValueError(f"more than {MAX_TRACES} answers. Split the file")
    out = []
    for t in found:
        if not t["input"]:
            continue  # a step of the machinery, not a question
        signs = t["signs"] + ([] if str(t["output"]).strip() else ["there was no answer"]) + (["the user did not like it"] if t["feedback"] is not None and disliked(t["feedback"]) else [])
        out.append(mask({"id": mask(text_of(t["id"]))[:80], "input": t["input"], "output": {"text": t["output"], "tools": t["tools"][:50]}, "signs": signs}))
    if not out:
        raise ValueError("no question was found. The traces need input.value or gen_ai.input.messages")
    return out
