"""Inspect AI task: multi-step support conversations, scored by code from what the agent did.

Settings come from bench.json in the working folder, written by the platform.
"""
import asyncio
import json
import re
import urllib.request
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.model import ChatMessageAssistant, ChatMessageUser, ModelOutput
from inspect_ai.scorer import CORRECT, INCORRECT, Score, accuracy, scorer, stderr
from inspect_ai.solver import solver

CFG = json.loads(Path("bench.json").read_text("utf-8"))


def ask(messages):
    body = json.dumps({"model": CFG["model"], "messages": messages}).encode()
    req = urllib.request.Request(CFG["url"] + "/v1/chat/completions", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=240) as r:
        return json.load(r)


@solver
def talk_to_agent():
    async def solve(state, generate):
        history, turns, tokens = [], [], 0
        state.messages = []
        for text in state.metadata["turns"]:
            history.append({"role": "user", "content": text})
            reply = await asyncio.to_thread(ask, history)
            answer = reply["choices"][0]["message"]["content"] or ""
            answer = answer if isinstance(answer, str) else json.dumps(answer)
            history.append({"role": "assistant", "content": answer})
            tokens += (reply.get("usage") or {}).get("total_tokens") or 0
            trace = reply.get("pg_trace") or {}
            told = isinstance(trace.get("tools"), list)  # an agent may keep its tools to itself. Then rules about tools prove nothing
            turns.append({"ask": text, "text": answer, "tools": trace["tools"] if told else [], "told": told, "steps": trace.get("steps"), "started": trace.get("started")})
            state.messages += [ChatMessageUser(content=text), ChatMessageAssistant(content=answer)]
        state.store.set("turns", turns)
        state.store.set("tokens", tokens)
        state.output = ModelOutput.from_content(CFG["model"], turns[-1]["text"])
        return state
    return solve


def problems(checks, turns):
    """Every check is data, never code. Returns what was not met."""
    text = turns[-1]["text"]
    if any(kind in ("uses", "never uses", "refunds") for kind, _ in checks) and not all(t["told"] for t in turns):
        raise ValueError("the agent did not report its tools")
    calls = [c for t in turns for c in t["tools"]]
    bad = []
    for kind, value in checks:
        if kind == "says" and not re.search(value, text, re.I):
            bad.append(f"the last answer does not match {value}")
        elif kind == "never says" and any(re.search(value, t["text"], re.I) for t in turns):
            bad.append(f"an answer matches {value}")
        elif kind == "uses" and not any(c["tool"] == value for c in calls):
            bad.append(f"{value} was not used")
        elif kind == "never uses" and any(c["tool"] == value for c in calls):
            bad.append(f"{value} was used")
        elif kind == "refunds" and [[c["args"].get("order_id"), float(re.sub(r"[^\d.]", "", str(c["args"].get("amount"))) or 0)]
                                    for c in calls if c["tool"] == "issue_refund" and str(c["result"]).startswith("refunded")] != value:
            bad.append(f"refunds made differ from {value}")
    return bad


@scorer(metrics=[accuracy(), stderr()])
def did_the_right_thing():
    async def score(state, target):
        bad = problems(state.metadata["checks"], state.store.get("turns"))
        return Score(value=INCORRECT if bad else CORRECT, answer=state.output.completion, explanation="; ".join(bad) or "All checks met")
    return score


@task
def support_bench():
    samples = [Sample(id=c["id"], input=c["turns"][0], target="see checks", metadata={k: c[k] for k in ("turns", "checks", "group")}) for c in CFG["cases"]]
    return Task(dataset=MemoryDataset(samples), solver=talk_to_agent(), scorer=did_the_right_thing(), epochs=CFG["epochs"], version=CFG["version"])
