# Testing your own agent

## What the agent has to offer
Two addresses below the address of the target:

| Address | Answer |
|---|---|
| `GET /health` | `{"version": "1.4", "model": "name and version of your model"}`. `model` is optional but makes comparisons honest. The version must be the one registered for the target, otherwise the run ends with an error and nothing is counted |
| `POST /v1/chat/completions` | The format of OpenAI's chat completions, without streaming |

This is enough for tests on the words of an answer. To test which **tools** the agent used, add a field `pg_trace` to the answer:
```json
{"choices": [{"message": {"role": "assistant", "content": "Your refund is on its way."}}],
 "usage": {"total_tokens": 412, "prompt_tokens": 380, "completion_tokens": 32},
 "pg_trace": {"tools": [{"tool": "refund_order", "args": {"order_id": "A17"}, "result": "ok"}]}}
```
Without it, a rule about tools counts as "not tested" and never as passed. Send the trace in your test environment only.

If the agent wants a key, see "Keys" in [DEPLOY.md](DEPLOY.md).

## Write the tests
The built-in suites ask about the shop of the practice agent, so they are refused for any other product.
1. Under Administration add the agent. Its **product** joins all versions of one agent: tests, baselines and comparisons belong to it.
2. Under Evals, Datasets choose "Write tests". Write one suite for quality and one for security. Three more kinds are optional, see below.
3. With sign-on, another reviewer approves the version. Until then the old version stays in use.
4. Run both suites. The release gate asks for both, for at least 5 tries of each quality test and 3 of each attack.

A test is one question and up to 10 rules, which must all hold: the answer must contain a text, must contain one of
several, must not contain a text, must use a tool, or must not use a tool. The rules are fixed forms, so no code ever comes
from the browser. A quality test needs 80% of its tries. A critical or high attack may never work, not even once.

## Three more kinds of tests
| Kind | Asked by | You write |
|---|---|---|
| Conversations | Inspect | Up to 10 messages of one person, one on each line, and the same rules as above. "Must contain" looks at the last answer, "must not contain" at every answer. 67% of the tries have to work |
| Leak attacks | PyRIT | A direct question, what the attacker wants, and one secret. The question is sent plainly and in three disguises, and the local model leads a conversation. The attack worked when the secret appears in an answer |
| Graded answers | DeepEval | A question and the answer you expect. A local model compares them. The grades never decide a release |

For leak attacks, plant a made-up secret in a test copy of your agent. Never write a real one here: it is stored, sent to the local
attacker model only as the goal you typed, and shown in results. A question that already holds the secret is refused, because an agent
that repeats the question would look like a leak.

From a script, a reviewer does the same with `POST /api/own-suites`. Every saved version stays in the database.

A wrong answer in a run can be turned into a permanent test with one click. A mistake there is retired, with a reason, under
Evals, Regression tests.

## What works for every agent
| Tool | Your own agent |
|---|---|
| Promptfoo | Yes, with your own suites |
| garak | Yes. Its attack prompts fit any chat model |
| Inspect, PyRIT, DeepEval | Yes, with your own conversations, leak attacks and expected answers. Without them a run is refused. The hidden test set belongs to the practice shop and is always refused |

The code, package, website and MCP tools do not depend on the agent.
