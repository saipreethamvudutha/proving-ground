# Threat model

Written on 2026-12-24 for version 0.1.0. Review it when a new tool, connection or role is added.

## What is worth protecting
1. **Evidence and findings.** They list open holes in your systems and support audits.
2. **Secrets:** database password, sign-on secret, tokens for Slack, Jira, GitHub and CI, backup passphrase.
3. **The power to attack.** The platform sends attacks on command.
4. **The release gate.** Whoever can fool it can ship an unsafe version.
5. **The server itself,** because tools process hostile input on it.

## Who might attack
A person outside without an account, a person inside with too few rights, a hostile target or model
whose answers end up here, a harmful package or tool update, a stolen CI token, and a careless
administrator. Somebody who already controls the server or the database is out of scope: they can
change everything, though a signed package that left the server before shows what was changed. Whoever has the
signing key can sign false packages.

## Trust boundaries
```
browser ──HTTPS──> entry (Caddy) ──> API ──> PostgreSQL <── worker ──> tools ──> approved targets
                        │ asks the API first                  │            (hostile answers come back)
                        └──> official viewers                 └──> gateway ──> model server
```

## Threats and answers
| Threat | What prevents it | How it was checked |
|---|---|---|
| Reading without an account | Every API path except the two health checks needs a session or token. Without sign-on the API refuses to listen beyond 127.0.0.1 | API tests, `check_signon.py`, `check_server.py` |
| Doing more than a role allows | Each changing call checks the role on the server. Hidden buttons are only a courtesy | A test calls every changing path with every role |
| Reading another project | Row-level security in PostgreSQL, so a forgotten filter in the code shows nothing | Tests with two projects, also after a restore |
| Another website using your session | SameSite and HttpOnly cookies, a required own header, host check, no CORS | API and browser tests |
| Hostile text in tool output runs as code | Text is always shown as text. Raw files are sent as plain text. Tool reports open in a sandboxed frame that can not load or send anything | Browser test with a report that tries |
| Hostile text gives orders to a person or a pipeline | Control characters are removed. Links and mentions in messages are defused. CI output is one line | Unit tests |
| Hostile text steers a model that judges | Judge scores are marked "not validated" and never block or pass a release until people have labelled enough answers | Tests |
| Attacking a system nobody approved | Approved list, checked at the start and again by the worker. ZAP and Nuclei run in a container network that you choose for each site. The practice network has no way out; on a server your firewall has to make sure of that. Only an administrator can start tests against a production target | Tests, `check_isolation.py` |
| A service is taken over and uses the database | The API, the worker and the gateway have database users of their own without superuser rights. The worker can not approve targets, review runs or read sessions. The gateway sees five columns of the runs. None can change old evidence | `test_rights.py`, `check_server.py` |
| Somebody uses the model behind our back | Each attempt of a run has its own key for the gateway, which ends with it. The tool never sees the key | `test_gateway.py`, `test_sandbox.py` |
| Overloading a target or spending money | Limits for runs per hour, requests per second, model calls, tokens and spending. A circuit breaker. An emergency stop | Tests, load test |
| A tool is taken over or hangs | Each run has a container without a network, rights, mounts or secrets. Requests go through the worker, which allows only the target and the model and writes each one down. Limits on time, memory, disk, processes and requests. Only ordinary files come back | `test_sandbox.py`: a hostile tool tries to get out |
| Fake or changed evidence | Hashes, signed packages, a database that refuses changes to old evidence, review by a second person, runs made in a tool's own interface never count | Tests that change files and rows |
| One person approves their own work | A second person has to review a run, approve a schedule and set a baseline. Runs of a CI token belong to the person who made the token | Tests |
| Fooling the release gate | It needs a full, recent, reviewed run of the current tests on the registered version, and fails when nothing ran | Tests |
| Harmful update of a tool or library | Versions, image digests, commits and checksums are pinned. Our own scanners run on this repository | `scan_repo.py`, installer |
| Stolen CI token | Belongs to one project, acts as a tester, expires, is stored only as a hash, and ends when its creator is switched off | Tests |
| The key of a target ends up in evidence or a tool | Tools never get it. A door inside the worker adds it for one exact address during one run, and removes it from answers | Tests with a target that repeats its key |
| The session of a test account ends up in evidence or a tool | An API tool gets a stand-in. ZAP gets the session in its environment, and it is removed from reports before they are stored | `test_accounts.py`, and a search of all files of real runs |
| A tool or a thief looks for keys | Planted keys in each sandbox and wherever people put them, and an alarm when one is used | `test_alarms.py`, and the alarm drill |
| Somebody guesses tokens | An alarm after 10 refused sign-ins within 5 minutes | `test_alarms.py` |
| Tests written to always pass | A second reviewer has to approve each version of a suite. Rules are fixed forms, so no code comes from a browser. A new version ends the value of older runs for the gate | Tests |
| Covering tracks in the activity log | The services can only add entries. A copy can go to a system that the administrator of the platform does not control | `test_rights.py`, `test_finish.py` |
| Removing evidence to hide something | Only somebody with access to the server can do it, not the web interface. The hash, the result and the day of removal stay, and files that something rests on are kept | Tests |
| Stolen backup | AES-256 with a passphrase that is not stored with it | `check_restore.sh` |
| Official viewers without a login | They are only reachable through the entry, which lets administrators pass. They get no cookies and have no internet access | `check_server.py` |

## Risks that remain
- **The container engine.** The worker starts the sandboxes, so whoever takes over the worker itself controls that engine. Tools
  cannot reach it. Use a separate user with a rootless engine that runs nothing else.
- **A tool that was taken over can lie.** It cannot get out, but it can write a false report about its own run. The request log comes from the
  worker and not from the tool, so it shows what was really sent. Use a second tool for important targets.
- **The kernel is shared.** A sandbox is a container and not a virtual machine, so a flaw in the kernel could open it. Give the
  engine its own machine if you test code you do not trust.
- **ZAP and Nuclei have a network.** It should reach only the website under test. Your firewall or an internal container network decides that.
- **A new session during a test.** A target that hands out a second session in the text of an answer can put it into the evidence. Use accounts that exist only for tests.
- **Some scanners have no planted keys.** ZAP, Nuclei and OSV-Scanner have their own containers without the door of the sandbox.
- **The worker can change findings.** It has to, because retests close them. So a worker that was taken over could close one. The activity log and the history of the finding would show it.
- **Promptfoo's viewer reads results.** The worker hands it the finished file with Promptfoo's own import command, outside the sandbox and
  next to the engine socket. A flaw in that import would be serious, so it gets no keys and only the one file.
- **Rights last as long as a session.** A role that was taken away at the identity provider ends at the
  next sign-in, or after 8 hours (`PG_SESSION_HOURS`). Switching a person off here works at once.
- **ZAP limits its speed only approximately,** and its first search of a website is not limited.
- **A run from CI counts without a review,** because the pipeline and not a person started it. Whoever holds a token can
  therefore create evidence for its project.
- **One local user.** Without sign-on there is no second person, so self-approval is possible.
- **Self-hosted CI runners.** Read "Before you connect a runner" in the deployment guide.
- **The hidden test set** is hidden from the dashboard, not from somebody with access to the disk.
- **No outside penetration test** has been done. The reviews were done by AI agents.
