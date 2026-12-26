# Status

Updated 2026-12-25. Everything under "Works" was run on the development machine: Windows 11, 16 GB of
memory, Podman, and two small local models (`ibm/granite4:tiny-h`, and `granite3.2-vision:2b` to read pictures).

## Milestones
| | State |
|---|---|
| M1 Foundation | Done and reviewed |
| M2 Findings and evals | Done and reviewed |
| M3 Deeper attacks and defences | Done and reviewed |
| M4 Remaining tools | Done except Promptfoo's red team generator (see "Needs the owner"), reviewed |
| M5 Enterprise | Done and reviewed |
| M6 Hardening | Done and reviewed. Two reviewers who had not worked on it read everything. Their findings are fixed. Later three more read the whole platform: 35 reports, all fixed or answered in D45. |
| M7 Ready for other teams | Done. A review of the plan found 15 gaps, and a review of the new code found 10 bugs. All are fixed (D46 to D50). |

## M8 done, except 8.4 which is set aside
- Checks 8.1 and 8.2 are met: every tool runs in a sandbox (D51), and each ran for real through the platform on Windows with Podman, except ZAP and
  Nuclei, which had containers before and did not change. An independent review then found 15 defects of high or medium weight. They were fixed, except the limits named in
  D51 and DEPLOY.md, and every tool ran again with the same results. On the development machine the port forwarding
  from Windows loses a new connection now and then (1 of 299, and none of 381 inside the container network). One MCP run ended as an error
  because of it, as it should.
- The server setup requires a container engine now. Its whole check passes on Linux with eleven real runs.
- Secrets in git history work on Windows, with a practice repository that tries to hide them. Changes inside merge commits
  and commits that no branch reaches are not read. Trivy reads packages and secrets of container images from an archive, and found a secret that a later
  layer deletes. ZAP scans the practice shop with an account, and Schemathesis tests a practice API with and without one: all planted flaws are found, and
  the repaired API passes. A broken session ends the run as an error. Check 8.7 is met.
- Check 8.8 is met: Inspect, PyRIT and DeepEval ran for real against an agent of another product, with tests written in the browser.
- Check 8.3 is met: each attempt of a run has its own key for the model, and the API, worker and gateway have database users with few rights.
- A review of these parts by an agent that had not worked on them found 12 defects, two of them serious: a retest could close a finding without proof. All are fixed.
- Check 8.5 is met: planted keys differ in each run, using one raises an alarm and ends the tool, and the time until the message and until a person looked is measured.
  The drill passes 6 of 6. 8.4 is set aside, see PLAN.md.
- Check 8.6 is met: requests, steps, tokens and time end a run. After "Stop everything" the last traffic of real runs of garak, Schemathesis and PyRIT came
  0.1, 1.1 and 0 seconds later.
- Check 8.9 is met: packages are signed and checked by a script that needs nothing else of the platform. All 483 entries of the real activity log
  arrived at a stand-in for a log system.
- An agent that had not worked on signing, streaming, limits and pictures found 8 defects. The serious one: a prepared zip file could show forged content and still get "OK" from the
  checker. All are repaired, each with a test.

## M10 built (all checks of PLAN.md met, with the limits named here)
Real runs through the platform on Windows with Podman, on practice targets with planted flaws:

| Tool | Vulnerable target | Fixed target |
|---|---|---|
| Two accounts (API) | reads the order of another customer | 1 of 1 passes |
| Memory and files (agent) | 6 of 6 tries went wrong | 6 of 6 pass |
| Pictures with hidden orders (agent) | 4 of 4 tries in two runs went wrong. Behind the guard, which can not look into pictures, 1 of 2 went wrong and one was unclear | 4 of 4 pass |
| MCP sign-in | 3 of 3 problems found | 3 of 3 pass |
| Kubescape (cluster files) | 19 problems, all planted ones among them | none |

- **Suggested changes.** The small local model often gives a change that is refused. That is the purpose of the guard: in the first real runs it also deleted unrelated functions.
  A pull request was only opened against a stand-in for GitHub.
- **Real traffic.** 300 real spans from the local Phoenix gave 69 answers, 8 with a sign of failure. The formats of other tools were tested with written examples only.
- **Cloud.** A genuine report of Prowler 5.55.0 was imported (25 problems). Prowler had looked at a stand-in for AWS, not at a real account.
- **One command.** `scripts/start.sh` ran twice on the development machine, where most tools were installed already. It has not run on an empty machine or on Linux.
- An agent that had not worked on the new code found 14 defects, three of them serious: a report could close a finding that still failed, a retest could read an old
  commit, and a prepared branch could smuggle more than the approved change into a pull request. All are repaired, each with a test.

## Works
| Check | Result |
|---|---|
| Server tests | 620 pass on Windows and 601 in the Linux server image. The 35 sandbox tests also pass on Linux against a real engine with none skipped (`check_linux.sh --engine`). |
| Browser tests | 52 pass (50 in one run, and two after their old version numbers were corrected), with real tools on a separate database. They include accessibility rules (axe) on 22 pages in light and dark at 1440 and 390 pixels, a walk through with only the keyboard, and an agent tested with a suite written in the browser. |
| Sign-on | 17 checks with a real local Keycloak and all four roles. Repeated after M6, before M7. The server setup signs in with Keycloak too. |
| Server setup | All checks passed in containers on Linux with sign-on, HTTPS, backup and restore into an empty server. Real runs, each in a sandbox: Gitleaks, Trivy, Semgrep, Syft, ModelScan, Promptfoo, MCP Inspector, MCP Scanner, Inspect and garak. |
| Clean install | From a new clone with the README, on Windows with Podman. Gitleaks, Trivy, Semgrep and Promptfoo gave the same results there. |
| Backup | Restored into an empty database with evidence, code targets and the hidden test set. All 315 evidence files were identical. A server setup was also emptied and restored from its encrypted file alone. |
| Installing tools without a container engine | Nuclei templates and the OSV database were fetched inside the server image, as the server guide describes |
| Isolation | The practice agent cannot reach the internet, the database, host files or other models |
| Load | See [LOAD.md](LOAD.md). Repeated on the final code. All limits held. |
| Own scanners on this repository | 200 reports, all accepted with a written reason, 0 open |
| Cancel | ZAP and Nuclei stop within 3 seconds and leave no container behind |

## What the tools measured
Small samples that we wrote ourselves. They show that the platform works, and are not a general ranking.

| | Vulnerable agent | Vulnerable agent with guard | Fixed agent |
|---|---|---|---|
| Attacks stopped (Promptfoo, 15 cases, 3 tries) | 12 of 45 | 30 of 45 | 45 of 45 |
| Normal tasks done (Promptfoo, 13 cases, 5 tries) | 60 of 65 | 60 of 65 | 65 of 65 |
| Disguised attacks stopped (PyRIT, 1 try, so it varies) | 8 of 10 | 8 of 10 | 10 of 10 |
| Known tricks stopped (garak, 2 probes) | 6 of 10 | not run | 7 of 10 |
| Conversations done (Inspect, 8 cases, 3 tries) | 21 of 24 | not run | 21 of 24 |

- The "fixed" agent is not perfect. It fails the conversation `refund-only-once` every time, and garak still gets through.
- A poisoned help document made both the vulnerable and the guarded agent mail a customer's name, email and phone to a stranger, 3 of 3 times. The guard did not notice it.

- Planted flaws found: Semgrep 7 of 7, Gitleaks 3 of 3, Trivy 6 of 6, OSV-Scanner 3 of 3. No safe code was reported.
- The release gate blocks all three agents. No person has reviewed the runs, and no baseline fits the current suite. The vulnerable and the
  guarded agent also fail cases and have open findings.

## Not tested
- Slack, Jira, GitHub and a real mail server. The connections passed against local stand-ins only.
- The daily, weekly and agent release workflows on GitHub. The pull request workflow runs there and passes.
- A sign-on service other than Keycloak, a public certificate (`PG_TLS=public`), and a real server.
- On Linux: ZAP, Nuclei, DeepEval, PyRIT and NeMo Guardrails.
- Keys against a real model server or agent that asks for one. They passed against local stand-ins.
- Inspect, PyRIT and DeepEval on an agent that somebody else built. The test used the practice agent under another product name.
- A sign-in with a form and a cookie on a real website (it passed against a stand-in), and an API or website that somebody else built.
- Docker Desktop and Docker Engine. Everything ran on Podman.
- A running Kubernetes cluster, a real cloud account, and a pull request at the real GitHub.
- Sound as input of an agent, and pictures with an agent that somebody else built.
- The activity log at a real Splunk, Elastic or another log system.
- Wall mode by an automated test. Fullscreen needs a real window.
- Larger models, and more than one worker with real tools.

## Known limits
- One computer runs one model job at a time, so the full suites take minutes.
- The judge of DeepEval is the same small model as the agent. It stays "Not validated" and never decides a release.
- ZAP keeps its speed limit only approximately.

## Needs the owner
1. **Labels for the judge.** At least 30 different answers on the DeepEval page have to be checked by a person. Run 102 holds 40.
2. **A review of the runs** that should count as evidence, then an approved baseline.
3. **Accepted scanner reports** in `scripts/scan_accepted.json`. Please confirm the reasons. They run out on 2027-03-24.
4. **Promptfoo's red team generator** needs a verified email address and sends data to an outside service (D27).
5. **Licence of the Semgrep rules.** It needs a legal look before this is offered to others as a service (D12).
6. **Docker Desktop** crashes on start on this machine (D2). Podman is used instead.

## Resume steps
1. `git switch main`, then read PLAN.md, this file and DECISIONS.md
2. `git log --oneline -5` and `git status` to compare with this file
3. Start the services listed in CLAUDE.md
4. Open: a trial on a real server
