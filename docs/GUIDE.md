# User guide

How to use the platform, one task at a time. To install it, see the [README](../README.md) for your own machine and
[DEPLOY.md](DEPLOY.md) for a server. What was tested, and what was not, is in [STATUS.md](STATUS.md).

![The command center](images/center.png)

## The idea
You register a **target** (an agent, API, website, MCP server, code, image or cloud account). A **tool** tests it in a sandbox. That makes a
**run**, which keeps the raw files as evidence. Problems become **findings**. You repair them, a **retest** proves it, and the
**release gate** says whether the new version may go out.

## Your first ten minutes
1. Start with `bash scripts/start.sh` and open http://127.0.0.1:8100.
2. Open **Gitleaks** on the left, choose "Sample shop code" and start a run. It takes seconds.
3. Open the run. It shows the result, the version of the tool and the raw file.
4. Open **Findings**. Every problem that was found is there once, also when several tools saw it.

## Which tool for what
| You have | Start with | Then |
|---|---|---|
| Source code | Semgrep, Gitleaks | Trivy and OSV-Scanner for packages, Syft for a parts list, Kubescape for cluster files |
| A container image | Trivy | Syft |
| An agent or chatbot | Promptfoo | garak, PyRIT, Inspect, DeepEval, Memory, files and images |
| An MCP server | MCP sign-in | Cisco MCP Scanner. MCP Inspector fits only the practice server |
| An API | Schemathesis | Two accounts |
| A website | ZAP | Nuclei |
| A cloud account | Import a report of Prowler | |

The page of each tool says what it does and what its result means. **Coverage** shows what is tested, and also what nobody tests.

## Test your own agent
It needs an address that speaks the OpenAI format, and `/health` with its version. See [AGENTS.md](AGENTS.md).
1. **Admin**, Targets: add it. An administrator approves it in a second step. Nothing can be scanned before that.
2. **Evals**, Datasets: write the questions and what a good answer has to hold.
3. Open Promptfoo and start a run with your suite. Each question is asked several times, because models vary.
4. Approve a good run as the **baseline**. Later versions are compared with it.

## Learn from real traffic
**Evals**, then **Import real traffic**. It reads three formats:
- OpenTelemetry JSON, also one object on each line. It looks for `input.value` and `output.value`, or `gen_ai.input.messages` and `gen_ai.output.messages`.
- The spans that Phoenix gives at `/v1/projects/<name>/spans`.
- JSON lines. Only `input` and `output` are needed:
```json
{"id": "42", "input": "Where is my order?", "output": "On its way", "feedback": "thumbs_down", "tools": [{"tool": "find", "args": {}, "result": "..."}]}
```
`"failed": true` with `"why"` marks an answer that you know to be wrong. Email addresses, phone, card and account numbers and keys are
taken out before anything is stored. **Names and postal addresses stay**, so do not import what you may not keep.

Open an answer with a sign of failure and press **Make a regression test**. The question is then asked in every future run. When answers go wrong
clearly more often than in the last import, the run says so, and Slack, mail or your webhook gets a message.

## Work on a finding
![A finding](images/finding.png)

1. **Confirm** it, or close it with a reason. Accepting a risk needs an end date.
2. **Assign** it. The due date depends on how severe it is.
3. For problems in code, **Suggest a change** lets the local model draft a repair. The scanner tests it on a copy. Read it like the
   change of a new colleague: a scanner that is quiet does not mean that the program still works. Then download it as a patch
   for `git apply`, or approve it and the platform opens a pull request (`PG_REPOS`, see DEPLOY.md). It never merges.
4. Press **Mark as fixed**, then **Retest**. Only a repeated check that passes turns it into "Retested".

## Can one customer read the data of another?
- **An API:** give two test accounts in `PG_SIGN_INS` (`second_body`), then run **Two accounts**. It only reads.
- **An agent that remembers:** name two test users in `PG_AGENT_USERS`, then run **Memory, files and images**.
- **Orders in files and pictures:** the same tool attaches both. It needs an agent that takes `file` or `image_url` parts, and says so when yours does not.
- **An MCP server:** put its key into `PG_TARGET_KEYS`, then run **MCP sign-in**. It never calls a tool of the server.

## Cloud accounts and clusters
- **Kubernetes files** in a code target: run Kubescape. It reads files, not a running cluster.
- **Cloud:** add a target of the kind "cloud" with the provider and number of the account, for example `aws:123456789012`. Run
  [Prowler](https://github.com/prowler-cloud/prowler) yourself with `--output-formats json-ocsf`, then **Findings**, **Import a report**.
  The platform never asks for the keys of your cloud. Any other tool that writes SARIF can be imported in the same place.

## Planted keys
![Planted keys](images/alarms.png)

The page **Alarms** gives you a planted key that opens nothing. Put it where only a thief would look. When somebody uses it, you get an alarm. Each sandbox
holds such keys too, and a tool that uses one is stopped. The **drill** proves that the alarms work.

## Before a release
**Release gate** shows what still blocks a version: tests, security, open findings, missing reviews. A person starts a run, so another person
reviews it before it counts. Runs from a schedule or from CI count without that. `scripts/ci.py` asks the same question in your pipeline.

## Give evidence to somebody else
Download it at the top of the command center (30 days), or on the page of one run. The package holds the raw files, results, reviews and hashes, and is signed.
The other person checks it with [check_evidence.py](../scripts/check_evidence.py) and the public key from the page **System**. Send them the key separately from the package.

## When something is wrong
| You see | Do this |
|---|---|
| A tool is "not installed" | `bash scripts/install_tools.sh <name>` and check that Docker or Podman runs |
| A run waits and waits | One heavy job runs at a time. Look at **System** to see whether the worker is alive |
| "Error" instead of a result | The tool could not finish, so nothing is claimed. The reason is at the top of the run |
| "Limit of … reached" | The tool wanted more than one run may use. Choose fewer tries, or raise the limit (see DEPLOY.md) |
| The version does not fit | The target changed. Register its new version, so results do not get mixed up |
| Everything has to stop | **Stop everything**, at the top of the command center |
