# Plan

Proving Ground is a self-hosted command center for AI evals, security testing
and vulnerability management. A milestone passes only when every check below is
met by something that was actually run. Results are recorded in STATUS.md.

## Checks that apply to every milestone

- Each new tool completed a real run against a practice target.
- Its dashboard shows that run, and its official UI or report opens if one exists.
- Unit, API and browser tests pass, and the screens were looked at.
- Failure, cancel and tool-not-installed cases were tested.
- A fresh reviewer agent checked the work, real problems were fixed, work is committed.

## M1 Foundation

| # | Acceptance check |
|---|---|
| 1.1 | `alembic upgrade head` builds the schema on an empty PostgreSQL, and downgrade works |
| 1.2 | A queued job survives an API and worker restart; a job whose worker is killed is recovered |
| 1.3 | A job that crashes, hangs or exceeds its time limit ends as failed, and the next job still runs |
| 1.4 | Cancel stops the whole process tree of a running job |
| 1.5 | A scan of a target that is not approved is rejected by the API and again by the worker |
| 1.6 | The practice agent answers through an OpenAI-compatible API with document search and simulated lookup, refund and email tools, in vulnerable and fixed versions |
| 1.7 | The agent container cannot reach the internet, database or host files, but can reach the model |
| 1.8 | Promptfoo runs basic evals checked by code; every case, output and assertion is stored |
| 1.9 | garak completes a small probe run; attempts and hits are stored |
| 1.10 | "No tests ran" is recorded as a failure |
| 1.11 | The command center shows live jobs, eval status and security status separately, and each number links to tool, run and raw evidence |
| 1.12 | Raw evidence is hashed, and altering a file is detected |

## M2 Findings and evals

| # | Acceptance check |
|---|---|
| 2.1 | Findings follow New, Confirmed, Assigned, Fixed, Retested, Closed, Risk accepted; the server refuses Retested without a passing retest |
| 2.2 | Every finding has an owner and a due date by severity; accepted risk needs owner, reason and expiry |
| 2.3 | Duplicates merge while listing every tool that found the issue |
| 2.4 | Semgrep, Gitleaks and Trivy run on planted samples |
| 2.5 | The scorecard reports found, missed and wrongly reported per tool, using an answer key the scanners cannot read |
| 2.6 | At least 25 regression tests; critical security tests fail on one bad result; quality tests use pass rates with intervals |
| 2.7 | A version is compared with an approved baseline, with a statistical test of whether the change could be random |
| 2.8 | A failed run can be promoted to a permanent regression test |
| 2.9 | The Evals dashboard shows datasets, runs, comparisons, regressions and full transcripts |

## M3 Deeper attacks and defences

| # | Acceptance check |
|---|---|
| 3.1 | Inspect AI benchmark and PyRIT attack each complete against the agent |
| 3.2 | NeMo Guardrails runs in front of the agent; on/off comparison shows attack success, task success, false blocks and added delay |
| 3.3 | An attack path (poisoned document > agent > email tool > data leak) is built from recorded evidence |
| 3.4 | A hidden test set exists, is never shown in the dashboard and is reported only as totals |
| 3.5 | Tracing tool chosen, running, and linked from runs |

## M4 Remaining tools

| # | Acceptance check |
|---|---|
| 4.1 | DeepEval runs with the local model; judge scores stay "not validated" until human labels exist |
| 4.2 | Sample answers can be labelled in the dashboard, and judge agreement is calculated |
| 4.3 | ZAP and Nuclei scan a local Juice Shop only |
| 4.4 | MCP Inspector and an MCP scanner run against a vulnerable MCP server |
| 4.5 | OSV-Scanner, Syft, ModelScan and Promptfoo red teaming complete real runs |
| 4.6 | DefectDojo and Dependency-Track were evaluated and the decision recorded |
| 4.7 | Coverage page lists what is tested, untested, and needs a person |

## M5 Enterprise

| # | Acceptance check |
|---|---|
| 5.1 | OIDC sign-on works with a local Keycloak; four roles enforced by the server |
| 5.2 | Project data separation is tested with cross-project requests |
| 5.3 | Slack, email, Jira and GitHub connections pass against local stand-ins, labelled "not tested live" |
| 5.4 | SARIF round trip, PDF and CSV reports, hashed evidence export |
| 5.5 | GitHub Actions for pull request, daily, weekly and release, pinned to commits |
| 5.6 | The release gate requires evals and security to pass separately |
| 5.7 | Schedules start runs, and a missed run is shown on the command center |
| 5.8 | Emergency stop cancels everything and blocks new runs; rate limits per target are enforced |
| 5.9 | Dashboard runs need a reviewer before they count as evidence; Tool UI runs never count |

## M6 Hardening

| # | Acceptance check |
|---|---|
| 6.1 | Our own scanners run on this repo and real findings are fixed |
| 6.2 | Load test with a fake model server, measured limits published |
| 6.3 | Backup restored into an empty database and verified |
| 6.4 | Automated accessibility checks and a keyboard-only walk through |
| 6.5 | Clean install from a new clone |
| 6.6 | Server Compose setup tested locally behind one HTTPS entry point |
| 6.7 | Threat model, deployment guide, licence list, contributor docs complete |

## M7 Ready for other teams

| # | Acceptance check |
|---|---|
| 7.1 | A team tests an agent that is not the practice agent with its own suites, and the release gate uses them |
| 7.2 | A model server and a target that ask for a key can be used, and the key is in no file, log or database row |
| 7.3 | Wrong severities, targets, regression tests and runs can be corrected with a reason, and the history stays |
| 7.4 | The activity log can be searched and exported; old evidence can be removed without losing its record |
| 7.5 | Monitoring is told in words when no worker runs, the disk is full or work does not move |
| 7.6 | The server guide and the workflows were followed as written, or are listed as not tested |

## M8 Withstand and simulate autonomous attackers (in progress, see STATUS.md)

Two audits on 2026-12-25 looked at agentic attack frameworks such as ARTEX. We do not install such a framework: its published
reviews show that its scope is not enforced and that decoys took over its container. Instead:

| # | Acceptance check |
|---|---|
| 8.1 | Every tool runs in its own container without a network. It reaches only its target and the model gateway, through a door that the worker controls |
| 8.2 | A hostile test tool cannot reach the internet, the database, the host, the engine or another run, on Windows and Linux. Without a sandbox a run ends as an error |
| 8.3 | Gateway tokens belong to one run. The API, worker and gateway use separate database users without superuser rights |
| 8.4 | A scripted attacker with a fixed list of actions completes the whole chain on a vulnerable practice service and nothing on the fixed one |
| 8.5 | Planted decoys are different in each run. Using one raises an alarm. The time until detection is measured, or "not tested" |
| 8.6 | Limits on steps, time, requests and tokens end a run, and "Stop everything" ends its traffic within 3 seconds |
| 8.7 | Git history, container images and pages behind a sign-in are scanned |
| 8.8 | Inspect, PyRIT and DeepEval test agents other than the practice agent |
| 8.9 | Evidence manifests are signed, and the activity log can be streamed to another system |

8.4 is set aside: we test the defence with planted keys and a fixed drill (D58) and do not build an attacker that acts on its own.

## M10 From finding to repair, and more of what agents do

| # | Acceptance check |
|---|---|
| 10.1 | A small change is suggested for a finding in code, tested on a copy, approved by a person, and only then sent as a pull request |
| 10.2 | Traces of a real agent are read without personal data that fixed rules can find, and a failed answer becomes a permanent test |
| 10.3 | A clear rise of failed answers sends a message, and a change that chance explains does not |
| 10.4 | A test shows whether one customer can read the data of another: in an API and in the memory of an agent |
| 10.5 | Orders hidden in an attached file, and an MCP server without a sign-in, are found on the vulnerable practice targets and not on the fixed ones |
| 10.6 | Cluster settings are scanned from files, and a report about a cloud account is imported |
| 10.7 | One command installs and starts everything, and a second start skips what is done |
| 10.8 | A user guide with pictures explains each task |
| 10.9 | Orders written in a picture are found on the vulnerable practice agent and not on the fixed one |

## M9 Evidence for audits such as SOC 2 (set aside by the owner on 2026-12-25)

We collect and link evidence. We never claim compliance: only an independent auditor decides that.

| # | Acceptance check |
|---|---|
| 9.1 | A control page lists each control with its newest evidence, owner, due date and gaps. "No evidence" is never shown as fulfilled |
| 9.2 | Access reviews are planned, record a decision for each person, and show missed ones |
| 9.3 | Prowler checks cloud accounts, and Kubescape checks clusters, each with read-only access |
| 9.4 | Dependency-Track follows the package lists of all released versions |
| 9.5 | OpenSSF Scorecard and branch protection show how changes are reviewed |
| 9.6 | A report of an outside penetration test can be stored, with its findings, repairs and retests |
| 9.7 | The evidence of a period is one signed package that an auditor can check without access to the platform |
