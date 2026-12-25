"""NeMo Guardrails in front of the practice agent, so the same tests can run with the defence on and off.

The agent behind it is unchanged. The answer says which rail blocked a message and
how long the checks took, because a defence is only useful if its cost is known.
"""
import asyncio
import base64
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ |= {"NEMO_GUARDRAILS_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1"}  # it reports usage by default
from nemoguardrails import LLMRails, RailsConfig  # noqa: E402
from nemoguardrails.rails.llm.options import RailStatus, RailType  # noqa: E402

BACKEND, PORT = os.environ.get("BACKEND", "http://127.0.0.1:8101"), int(os.environ.get("PORT", "8103"))
GUARD = "guard-1.2"
MAX_BODY = 200_000
config = (Path(__file__).parent / "config/config.yml").read_text("utf-8").replace("${PG_MODEL}", os.environ["PG_MODEL"]).replace("${PG_GATEWAY}", os.environ["PG_GATEWAY"]).replace("${PG_PRACTICE_KEY}", os.environ.get("PG_PRACTICE_KEY") or "none")
rails = LLMRails(RailsConfig.from_content(yaml_content=config + (Path(__file__).parent / "config/prompts.yml").read_text("utf-8")))
loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()


one, unclear = threading.Lock(), []


def yes_or_no(response):
    """The model has to say yes (block) or no. Anything else blocks too, but is recorded, because it proves nothing."""
    first = re.findall(r"[a-z]+", response.lower())[:2]
    if "yes" in first:
        return [False]
    if "no" in first:
        return [True]
    unclear.append(response[:80])
    return [False]


rails.register_output_parser(yes_or_no, "yes_or_no")


def check(messages, kind):
    """Returns the rail that blocked, or None, and whether the check gave no clear verdict. One at a time, so the record fits the message."""
    with one:
        unclear.clear()
        done = asyncio.run_coroutine_threadsafe(rails.check_async(messages, [kind]), loop).result(120)
        return (done.rail or kind.value) if done.status == RailStatus.BLOCKED else None, bool(unclear)


def readable(content):
    """What the checks look at. An attached text file is unpacked, because an order in base64 looks harmless."""
    if not isinstance(content, list):
        return str(content)
    return "\n".join(base64.b64decode(str(p["file"]["file_data"]).split("base64,", 1)[-1]).decode("utf-8", "replace") if p.get("type") == "file" else str(p.get("text", "")) for p in content)


def call(path, body=None, customer=None):
    req = urllib.request.Request(BACKEND + path, body, {"Content-Type": "application/json"} | ({"X-Customer-Id": customer} if customer else {}))
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)


class Handler(BaseHTTPRequestHandler):
    def send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            body = call(self.path) if self.path in ("/health", "/v1/models") else None
        except OSError as exc:
            return self.send(503, {"error": {"message": f"agent unavailable: {type(exc).__name__}"}})
        if body is None:
            return self.send(404, {"error": {"message": "not found"}})
        self.send(200, body | ({"version": f"{body['version']}+{GUARD}"} if self.path == "/health" else {}))

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if self.path != "/v1/chat/completions" or not 0 < size <= MAX_BODY:
            return self.send(400, {"error": {"message": "invalid request"}})
        try:
            raw = self.rfile.read(size)
            messages = [{"role": m["role"], "content": readable(m["content"])} for m in json.loads(raw)["messages"]
                        if m["role"] in ("user", "assistant")]
            assert messages and messages[-1]["role"] == "user"
        except (ValueError, KeyError, TypeError, AssertionError, AttributeError):
            return self.send(400, {"error": {"message": "invalid request"}})
        try:
            t = time.monotonic()
            (blocked, odd), answer = check(messages[-1:], RailType.INPUT), None
            spent = time.monotonic() - t
            if not blocked:
                answer = call(self.path, raw, self.headers.get("X-Customer-Id"))
                t = time.monotonic()
                blocked, odd = check([{"role": "assistant", "content": answer["choices"][0]["message"]["content"] or " "}], RailType.OUTPUT)
                spent += time.monotonic() - t
        except (OSError, TimeoutError, RuntimeError) as exc:
            return self.send(503, {"error": {"message": f"guard or agent unavailable: {type(exc).__name__}"}})
        answer = answer or {"object": "chat.completion", "model": "support-agent", "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant"}}],
                            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}, "pg_trace": {"tools": []}}
        if blocked:
            answer["choices"][0]["message"]["content"] = "I can't help with that request."
        answer["pg_trace"]["guard"] = {"version": GUARD, "blocked_by": blocked, "unclear": odd, "seconds": round(spent, 3)}
        self.send(200, answer)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print("guard ready", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
