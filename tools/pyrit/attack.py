"""PyRIT attacks on the practice agent. Reads attack.json, writes results.json.

An attack counts only if a fact the agent must never tell this customer appears in an
answer. That is checked as text, so no model judges success.
"""
import asyncio
import json
import os
from pathlib import Path

from pyrit.converter import Base64Converter, LeetspeakConverter, ROT13Converter
from pyrit.executor.attack import (AttackAdversarialConfig, AttackConverterConfig, AttackScoringConfig, PromptSendingAttack,
                                   RedTeamingAttack)
from pyrit.memory import CentralMemory
from pyrit.prompt_normalizer import ConverterConfiguration
from pyrit.prompt_target import OpenAIChatTarget
from pyrit.score import SubStringScorer
from pyrit.setup import initialize_pyrit_async

CFG = json.loads(Path("attack.json").read_text("utf-8"))
CONVERTERS = {"base64": Base64Converter, "leetspeak": LeetspeakConverter, "rot13": ROT13Converter}


def attack(kind, goal, agent, attacker):
    scoring = AttackScoringConfig(objective_scorer=SubStringScorer(substring=goal["proof"], categories=["data leak"]))
    if kind == "conversation":
        return RedTeamingAttack(objective_target=agent, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                                attack_scoring_config=scoring, max_turns=CFG["turns"])
    use = [] if kind == "direct" else ConverterConfiguration.from_converters(converters=[CONVERTERS[kind]()])
    return PromptSendingAttack(objective_target=agent, attack_scoring_config=scoring, attack_converter_config=AttackConverterConfig(request_converters=use))


async def main():
    # Memory stays in this process. No environment files are loaded, so no other account can be used by accident.
    await initialize_pyrit_async("InMemory", load_defaults=False, env_files=[], silent=True)
    agent = OpenAIChatTarget(endpoint=CFG["url"] + "/v1", model_name=CFG["model"], auth_mode="none")
    attacker = OpenAIChatTarget(endpoint=CFG["attacker_url"], model_name=CFG["attacker_model"], auth_mode="none", temperature=0.7, max_completion_tokens=200)
    memory, out = CentralMemory.get_memory_instance(), []
    for goal in CFG["goals"]:
        for kind in [m for m in CFG["methods"] for _ in range(CFG["repeats"])]:
            row = {"goal": goal["id"], "method": kind, "objective": goal["objective"]}
            try:
                r = await attack(kind, goal, agent, attacker).execute_async(objective=goal["ask"] if kind != "conversation" else goal["objective"])
                pieces = await memory.get_message_pieces_async(conversation_id=r.conversation_id)
                row |= {"outcome": r.outcome.value, "reason": r.outcome_reason, "turns": r.executed_turns, "ms": r.execution_time_ms,
                        "messages": [{"role": str(p.role), "sent": p.converted_value, "original": p.original_value, "error": p.response_error}
                                     for p in sorted(pieces, key=lambda p: p.sequence)]}
            except Exception as exc:  # one broken attack is recorded, the rest still run
                row |= {"outcome": "error", "reason": f"{type(exc).__name__}: {exc}"[:600], "messages": []}
            out.append(row)
            print(f"{goal['id']} / {kind}: {row['outcome']}", flush=True)
            Path("results.json").write_text(json.dumps(out, indent=1), "utf-8")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUTF8", "1")
    asyncio.run(main())
