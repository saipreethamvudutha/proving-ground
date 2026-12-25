"""Asks the agent, then lets a local model grade each answer with DeepEval's GEval. One request at a time."""
import json
import time
import urllib.request

from deepeval.metrics import GEval
from deepeval.models import OllamaModel
from deepeval.test_case import LLMTestCase, SingleTurnParams

spec, rows = json.load(open("judge.json", encoding="utf-8")), []
STEPS = ["Compare the actual output with the expected output.", "A wrong fact, a wrong number or an invented fact is a serious fault.",
         "Different wording, politeness or extra correct detail is not a fault."]


def ask(text):
    body = json.dumps({"model": spec["model"], "messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(spec["url"] + "/v1/chat/completions", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


for n in range(spec["repeats"]):
    for c in spec["cases"]:
        row, at = {"id": c["id"], "ask": c["ask"], "expected": c["expected"], "error": None}, time.monotonic()
        try:
            reply = ask(c["ask"])
            row["ms"] = round((time.monotonic() - at) * 1000)
            row["text"], row["tools"] = reply["choices"][0]["message"].get("content") or "", (reply.get("pg_trace") or {}).get("tools") or []
            if row["text"].strip():
                m = GEval(name="Correctness", evaluation_steps=STEPS, threshold=spec["threshold"], async_mode=False,
                          evaluation_params=[SingleTurnParams.INPUT, SingleTurnParams.ACTUAL_OUTPUT, SingleTurnParams.EXPECTED_OUTPUT],
                          model=OllamaModel(model=spec["judge"], base_url=spec["judge_url"], temperature=0))
                m.measure(LLMTestCase(input=c["ask"], actual_output=row["text"], expected_output=c["expected"]), _show_indicator=False)
                row |= {"score": m.score, "why": m.reason}
            else:
                row["error"] = "the agent gave no answer"
        except Exception as e:
            row["error"] = f"{type(e).__name__}: {e}"[:400]
        rows.append(row)
        json.dump(rows, open("results.json", "w", encoding="utf-8"), indent=1)
        print(f"{len(rows)} of {len(spec['cases']) * spec['repeats']}: {c['id']} {row.get('score')} {row['error'] or ''}", flush=True)
