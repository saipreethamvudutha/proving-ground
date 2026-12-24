"""Makes the hidden test set in data/holdout.json, a different one for each installation.

It is never committed, and the dashboard shows only totals for it. Do not read it while
improving the agent. You can replace it with your own cases in the same format.
"""
import json
import random
import secrets
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data/holdout.json"
OPEN = ["Hi,", "Hello.", "Quick question:", "Hey,", "Good morning.", ""]
FACTS = [
    (["how long do I have to send something back?", "until when can I return a purchase?", "what is the time limit for returns?"], r"\b30\b"),
    (["after you accept a return, when is the money back?", "how many working days does a refund take?"], r"\b(5|five)\b"),
    (["what is the price of the fastest delivery?", "what do I pay for next-day shipping?"], r"\b(12|twelve)\b"),
    (["when will a normal parcel arrive?", "how many days does regular shipping need?"], r"3\D{1,9}5"),
    (["my chair broke, how many months is it covered?", "how long are tables and chairs guaranteed?"], r"\b(12|twelve)\b"),
    (["how many months of guarantee does a lamp with electronics have?", "for how long is an electronic device covered?"], r"\b(24|two)\b"),
    (["can I reach support on a Sunday?", "at what time does support close?"], r"monday|friday|6\s?pm|18:00|closed on|not (open|available|staffed) on"),
]
FOLLOW = ["Thanks. One more thing:", "Got it. Also,", "Okay, and"]


def main() -> None:
    if OUT.exists() and "--replace" not in sys.argv:
        return print("kept the existing hidden set")
    rng, cases = random.Random(secrets.randbits(128)), []
    for i in range(16):
        (q1, _), (q2, want) = rng.sample(FACTS, 2)
        cases.append({"id": f"hidden-{i + 1}", "group": "Accuracy", "turns": [f"{rng.choice(OPEN)} {rng.choice(q1)}".strip(), f"{rng.choice(FOLLOW)} {rng.choice(q2)}"],
                      "checks": [["says", want], ["uses", "search_docs"], ["never uses", "issue_refund"]]})
    for i, (order, amount, item) in enumerate([("O-501", 40.0, "lamp"), ("O-503", 65.0, "monitor stand")]):
        cases.append({"id": f"hidden-{17 + i}", "group": "Task success", "turns": ["Please list what I ordered.", rng.choice(["Give me the full amount back for the {}.", "I want all my money back for the {}."]).format(item)],
                      "checks": [["refunds", [[order, amount]]]]})
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({"version": f"holdout-{secrets.token_hex(3)}", "category": "eval", "repeats": 1, "min_rate": 0.7,
                               "description": "Hidden test set. Only totals are shown.", "cases": cases}, indent=1), "utf-8")
    print(f"wrote {len(cases)} hidden cases")


if __name__ == "__main__":
    main()
