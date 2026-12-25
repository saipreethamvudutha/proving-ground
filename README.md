# Proving Ground

A self-hosted command center for AI evals, security testing and vulnerability management.
It runs well-known open-source tools as queued jobs, keeps their raw output as hashed
evidence, and answers three questions: does the agent do its work, can it be attacked, and
was the problem really repaired.

**Status: work in progress.** What was tested, and what was not, is in
[docs/STATUS.md](docs/STATUS.md).

## What it does
- **Runs the tools for you.** Promptfoo, garak, PyRIT, Inspect AI, DeepEval, NeMo Guardrails,
  MCP Inspector, Cisco MCP Scanner, Semgrep, Gitleaks, Trivy, OSV-Scanner, Syft, ModelScan,
  ZAP, Nuclei and Schemathesis, with limits on time, memory and output.
- **Keeps evals and security apart.** A release has to pass both. Scores of different tools
  are never averaged.
- **Proves repairs.** A finding becomes "Retested" only when the check that found it was
  repeated and passed.
- **Measures defences and scanners.** It compares the same attacks with a guard on and off,
  and compares what each scanner found with a list of planted flaws.
- **Keeps evidence.** Files are hashed, never changed, and exported with a manifest. Runs that
  a person starts count only after somebody else reviewed them.
- **Fits into a company.** OpenID Connect sign-on, four roles, separate projects, schedules,
  an emergency stop, an activity log, a CI release gate, SARIF, PDF and CSV.

## Try it on your own machine
Needs Python 3.12, Node 24, Git, Docker or Podman with Compose, and
[Ollama](https://ollama.com) with a small model that can call tools. 16 GB of memory is enough
when one job runs at a time.

```bash
git clone https://github.com/saipreethamvudutha/proving-ground && cd proving-ground
python -m venv .venv
.venv/bin/python -m pip install --require-hashes --no-deps -r server/requirements.txt   # Windows: .venv/Scripts/python
.venv/bin/python scripts/init_env.py          # writes .env with random passwords
ollama pull ibm/granite4:tiny-h
bash scripts/install_tools.sh gitleaks trivy feeds semgrep promptfoo   # or no names for all tools (many GB)
.venv/bin/python scripts/make_samples.py      # sample code with planted flaws
.venv/bin/python scripts/make_holdout.py      # a hidden test set that only this machine has
(cd web && npm ci && npm run build)
docker compose --env-file .env -f deploy/compose.yml up -d --wait
docker compose --env-file .env -f targets/compose.yml up -d --build   # vulnerable on purpose, this machine only
cd server && ../.venv/bin/alembic upgrade head && ../.venv/bin/python -m pg.seed && ../.venv/bin/python -m pg up
```
With Podman, build the practice images first and start them without building, because Compose cannot build there:
```bash
podman build -t localhost/pg-agent:1.3 targets/agent && podman build -t localhost/pg-mcp:1.0 targets/mcp && podman build -t localhost/pg-api:1.0 targets/api
docker compose --env-file .env -f targets/compose.yml up -d --no-build
```
On Windows, use Git Bash and write `.venv/Scripts/` instead of `.venv/bin/`. With Podman, also run
`export DOCKER_HOST=npipe:////./pipe/docker_engine`.

Open http://127.0.0.1:8100. Without sign-on it listens on this machine only and has one local user.

## Read more
| | |
|---|---|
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
