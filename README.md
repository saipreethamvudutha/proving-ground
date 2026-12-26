<p align="center"><img src="web/public/logo-live.svg" width="150" alt="The Proving Ground logo: an impossible triangle in the stance of a shield, with a green tick as one of its beams"></p>

<h1 align="center">Proving Ground</h1>

<p align="center"><i>It looks solid. Follow the edges.</i></p>

A self-hosted command center for AI evals, security testing and vulnerability management.
It runs well-known open-source tools as queued jobs, keeps their raw output as hashed
evidence, and answers three questions: does the agent do its work, can it be attacked, and
was the problem really repaired.

**Status: work in progress.** What was tested, and what was not, is in
[docs/STATUS.md](docs/STATUS.md).

![The command center](docs/images/center.png)

## What it does
- **Runs the tools for you.** Promptfoo, garak, PyRIT, Inspect AI, DeepEval, NeMo Guardrails,
  MCP Inspector, Cisco MCP Scanner, Semgrep, Gitleaks, Trivy, OSV-Scanner, Syft, ModelScan,
  ZAP, Nuclei, Kubescape and Schemathesis, with limits on time, memory and output.
- **Keeps evals and security apart.** A release has to pass both. Scores of different tools
  are never averaged.
- **Proves repairs.** A finding becomes "Retested" only when the check that found it was
  repeated and passed.
- **Suggests repairs.** A local model drafts a small change, the scanner tests it on a copy, and a person approves it before it
  becomes a pull request.
- **Learns from real use.** Import the traces of your agent, turn a failed answer into a permanent test, and hear about it when
  quality drops. Personal data that fixed rules can find is taken out first.
- **Asks who is asking.** Can one customer read the data of another, in an API, in the memory of an agent, or on an MCP server?
- **Measures defences and scanners.** It compares the same attacks with a guard on and off,
  and compares what each scanner found with a list of planted flaws.
- **Notices thieves.** Each sandbox holds planted keys, and you can put more wherever you like. Using one
  raises an alarm and ends the tool.
- **Keeps evidence.** Files are hashed, never changed, and exported as a signed package. Runs that
  a person starts count only after somebody else reviewed them.
- **Fits into a company.** OpenID Connect sign-on, four roles, separate projects, schedules,
  an emergency stop, an activity log that can go to your log system, a CI release gate, SARIF, PDF and CSV.

## Try it on your own machine
Needs Python 3.12, Node 24, Git, Docker or Podman with Compose, and
[Ollama](https://ollama.com) with a small model that can call tools. 16 GB of memory is enough
when one job runs at a time.

```bash
git clone https://github.com/saipreethamvudutha/proving-ground && cd proving-ground
bash scripts/start.sh          # a few tools to begin with. Add --all for every tool (many GB)
```
The first start takes a while, because it downloads tools and the model. Later ones skip what is up to date.
On Windows, run it in Git Bash. The script says what is missing on your machine, installs the rest into this folder, and starts
practice agents, an API and a website that are vulnerable on purpose and reachable from this machine only.
The single steps are in [CONTRIBUTING.md](CONTRIBUTING.md).

Open http://127.0.0.1:8100. Without sign-on it listens on this machine only and has one local user.

## Read more
| | |
|---|---|
| **[User guide](docs/GUIDE.md)** | How to use everything, with pictures |
| [Deployment guide](docs/DEPLOY.md) | Run it on a server, with sign-on, HTTPS, backups and updates |
| [Your own agent](docs/AGENTS.md) | What it has to offer, and how to write its tests |
| [Threat model](docs/THREAT-MODEL.md) | What could go wrong, what prevents it, what remains |
| [Limits measured](docs/LOAD.md) | Load test results |
| [Decisions](docs/DECISIONS.md) | Why things are the way they are |
| [Contributing](CONTRIBUTING.md) | Set up, test and add a tool |
| [Third-party software](THIRD-PARTY.md) | Licences of everything used |
| [Security policy](SECURITY.md) | How to report a problem |

## Safety
Test only systems you own or have written permission to test. The practice targets are
vulnerable on purpose: never put them on a server. Evidence and suggestions for audits help
you prepare. They do not make anyone compliant, so confirm them with your auditor.

## Licence
[Apache License 2.0](LICENSE). The tools belong to their own projects, which have not
endorsed this one. See [THIRD-PARTY.md](THIRD-PARTY.md).
