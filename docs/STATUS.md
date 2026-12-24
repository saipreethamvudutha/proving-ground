# Status

Updated 2026-12-24.

## Done
- Public GitHub repo created with licence and README only
- Environment checked (see DECISIONS.md)
- PLAN.md written
- M1 built and tested by the lead: 18 server tests, 8 browser tests, 9 isolation
  checks on each agent, real Promptfoo and garak runs on both agents

## In progress
- M1 review by a fresh agent. M1 is not passed until its real problems are fixed.

## Not tested yet
- Platform services in Linux containers (planned for M6)
- Docker Desktop, because it does not start
- 1.5 through the browser. It is tested through the API and the worker.

## Next
- M2 Findings and evals

## Blocked or waiting on the owner
- Docker Desktop crashes on start. Work continues on Podman (D2).
- Pushing is not approved. All work after the first commit is local.

## Resume steps
1. `git switch build/m1-foundation` and read PLAN.md, STATUS.md, DECISIONS.md
2. `git log --oneline -5` and `git status` to compare with this file
3. Start the services listed in CLAUDE.md
4. Continue with the first unfinished check in PLAN.md
