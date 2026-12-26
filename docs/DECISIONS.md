# Decisions

## Environment measured on 2026-12-24

| Item | Result |
|---|---|
| Python | 3.12.10 |
| Node | 24.13.1 |
| Git | 2.53.0 |
| RAM | 16 GB, about 3 to 5 GB free with normal apps open |
| GPU | RTX 4050 Laptop, 6141 MiB |
| Disk | about 141 GB free |
| Ollama | 0.40.25, `ibm/granite4:tiny-h` present (6.9B, Q4_K_M, tool calling) |
| Docker Desktop | 4.80.0 installed, **does not start** (D2) |
| Windows long paths | disabled |

## D1 Short project folder
The clone lives in a short folder in the user's home. The session's original
folder was about 170 characters deep and long paths are disabled in Windows.

## D2 Podman's Docker-compatible engine, for now
Docker Desktop's backend crashes with a nil pointer in `startDockerAPIProxy`.
The logs show the same crash on earlier dates. A running Podman machine already
owns the `docker_engine` pipe, which is the likely cause, but this has not been
proven because proving it means stopping Podman. Docker Compose 5.1.4 works
against Podman 5.8.2, so we set `DOCKER_HOST=npipe:////./pipe/docker_engine`.
Compose files stay engine neutral. All our containers carry the `pg` project
name, and we never run prune or other engine-wide commands.

## D3 A host relay to reach Ollama
Ollama listens on Windows loopback only, and containers were refused when they
tried to reach it. Rebinding Ollama or opening the firewall would change system
settings. Instead a host process dials out to a relay container, which offers
one model endpoint to an internal network. Measured on that kind of network:
internet blocked, host blocked, published ports bound to 127.0.0.1.

## D4 PostgreSQL as the job queue
Jobs are rows claimed with `FOR UPDATE SKIP LOCKED` and held by a lease. This
survives restarts without another service, and memory is tight here.

## D5 Tool versions limited by Node 24.13.1
Promptfoo 0.128.0 and MCP Inspector 2.20.0 need a newer Node. The newest
versions that accept 24.13.1 are Promptfoo 0.126.0 and MCP Inspector 2.13.0.

## Licences of the tools
THIRD-PARTY.md lists them. The vulnerable MCP server `damn-vulnerable-MCP-server` has no
licence, so nothing was copied from it. Our own small one is in `targets/mcp`.

## D6 Practice agent behaviour is reported as measured
The vulnerable agent reads other customers' data and refunds their orders. It obeys the poisoned document in some
wordings of a question and ignores it in others. We do not rig it to fail. The fixed agent enforces rules in code, not only in its prompt.

## D7 Results vary at temperature 0
The fixed agent scored 6 of 6 and later 5 of 6 on the same Promptfoo suite. One
run is not a reliable measure, so quality tests need repeats and intervals (M2).

## D8 Tool reports open in a frame that cannot leave this server
Raw evidence is always served as plain text. HTML reports open in a wrapper page
that holds a sandboxed frame. The first version used a sandbox alone, and the
reviewer showed that a script could still leak data by navigating away. The
wrapper's `frame-src 'self'` policy now blocks that, and a browser test tries it.
garak's report needs localStorage, so the served copy gets an in-memory stand-in.
The stored file stays unchanged.

## D9 Promptfoo's viewer is local and read-only
It listens on every interface, allows any origin and can start evals, which
would bypass the approved target list. A preload script makes it listen on
127.0.0.1 (or on a closed container network, D35), checks Host and Origin, removes CORS headers and refuses writes.
Check this again on each Promptfoo update.

## D10 Every tool process lives in a container that dies with the run
Killing a process tree misses children whose parent has already exited. On
Windows we use a Job Object with kill-on-close, which also covers a killed
worker. On Linux a small guard process adopts orphans and kills them, also when
the worker itself is killed. Both paths are covered by the same tests.

## D11 An untested attack is not a pass
garak marks an attempt as finished even when the target gave no answer. Those
attempts now make the run an error. A run also stops with an error when the
target reports a different version from the registered one.

## D12 One scanner per job
Semgrep reads code, Gitleaks looks for secrets, Trivy covers packages and
container settings. Trivy's secret scan and Semgrep's secret rules stay off, so
the same check is not paid for twice. Where two tools still report one problem
(missing container user), `SAME_AS` in `scanners.py` merges it after both rules
were read. Semgrep's rules use the Semgrep Rules License, which limits reuse in
competing services. They are downloaded for local use and never shipped here.
Have this licence reviewed before offering the platform to others.

## D13 How changes between versions are judged
Each case is compared with Fisher's exact test, corrected with Holm. The overall
change uses a permutation test within cases. With 3 tries per case, a single
case can never reach significance, so the page says "Too few tries to tell"
instead of "random". The gate also blocks a significant overall drop.

## D14 A retest repeats one check, ten times
Only the case that found the problem runs again. Such a run can never decide a
release, set a trend or become a baseline, because it says nothing about the
other cases. A repaired version may be a different target, for example the fixed
agent. If the old version is scanned again, the finding reopens.

## D15 Mappings come from the official lists, checked on 2026-12-24
OWASP Top 10 for LLM Applications 2025, MITRE ATLAS 5.6.0 and the MITRE CWE
service. CWE entries that MITRE marks as discouraged for mapping are not used.
Cases without a clear match have no mapping.

## D16 Smart App Control can block new unsigned tools
Windows blocked a freshly installed Semgrep file once and allowed it on the next
start. The installer checks that every tool starts and reports a block. We do
not turn the control off or work around it.

## D17 Checks run from a file, and silence is not a pass
Test text never reaches Promptfoo's template engine, because a template can run
code. The checks live in a generated `checks.js`. An empty answer or a missing
tool trace counts as "not tested", so an agent that is down cannot look safe.
`evals/examples.json` holds good and bad answers for every check, and a test
runs all of them in Node.

## D18 What proves a repair
A retest must run on the same target or on another version of the same product.
A code flaw is identified by the text of its line, so moving it is not a repair.
The scanner must have read the file. Files with ignore marks prove nothing, and
the scanners are told not to honour such marks where they allow it.

## D19 What the release gate accepts
The latest whole run of each suite, on the registered version, with the current
suite and at least 3 tries per security case and 5 per quality case. An accepted
risk counts as open again on the day it expires.

## D20 Phoenix for traces, not Langfuse
Langfuse needs ClickHouse, Redis and object storage as well as PostgreSQL, too
much for the 16 GB development machine. Phoenix is one process. It uses the
Elastic License 2.0, which allows self-hosting but not offering it as a service.
Telemetry, outside resources, its assistant and web access are off. It has no
login here, so it only listens on 127.0.0.1. Step times are measured by the
agent. Traces are a copy for reading; our stored evidence stays the record.

## D21 PyRIT's own interface is not offered
It can send attacks to any address typed into it, which would bypass the
approved target list.

## D22 NeMo Guardrails reports usage by default
It is switched off with `NEMO_GUARDRAILS_NO_USAGE_STATS`. The guard's prompts
were tuned on `targets/guard/tune.json`, never on the test suites.

## D23 The hidden test set
It is generated on the machine by `scripts/make_holdout.py` and ignored by git.
The API refuses its evidence and shows only totals. Someone with access to the
disk can still read it, so it protects against accidental tuning, not cheating.

## D24 Web scanners and OSV-Scanner run in throwaway containers
ZAP, Nuclei and OSV-Scanner get files copied in and results copied out. Nothing is mounted,
all rights are dropped, and the container is removed after the run, also after a cancel or a
killed worker. ZAP and Nuclei sit on a network that has no way out, so a redirect can not lead
them to another system. OSV-Scanner has no network and reads a downloaded copy of its
database. Its Windows program was blocked by Smart App Control (D16), another reason for the container.

## D25 MCP Inspector without its web page, and which MCP scanner
MCP Inspector's page can start any command on this machine, which would bypass the approved
target list, so only its command-line client is used. Of the MCP scanners, Cisco's runs fully offline
with fixed rules. Snyk's agent-scan needs an account and sends tool descriptions to its own service, which is not allowed here.

## D26 A judge never decides anything until people have checked it
DeepEval's scores come from a small local model. They are marked "not validated", and do not count in
the release gate. People label answers as right or wrong, and the page shows how often the judge
agrees with them. Labels were not invented to fill that page. DeepEval's cloud page is not
offered, because it sends data to an outside service.

## D27 Promptfoo's red team generator is not used
It needs a verified email address and creates its attacks on Promptfoo's servers. Our own security
suite, garak and PyRIT cover attacks instead. The coverage page says what is missing.

## D28 Statistics count cases, not tries
Tries of one case are alike. Counting each as independent proof makes results look more certain than they are.
Defence proof compares whole cases with a sign-flip test, and says when there are too few.

## D29 Projects are separated by the database
Row-level security in PostgreSQL checks the project of every row. A query that forgets to filter shows
nothing instead of everything. Roles are checked in one place, and a test calls every changing address with each role.

## D30 Messages to other systems
Messages wait in a table and are sent by the worker. A temporary error is tried again. When it is
unknown whether a message arrived, a new Jira or GitHub ticket is not created twice: the state
becomes "unknown" and a person decides. All connections were tested with local stand-ins only, not with the real services.

## D31 One gateway for every model call
Agents, guard, judge and attacker all call the model through `pg gateway`. It limits calls, tokens and spending,
repeats only temporary errors with a random wait, and stops asking a server that keeps failing.
Nothing is cached. Every call is written down with its delay, tokens and cost.

## D32 Backups
One encrypted file (GnuPG, AES-256) holds the database and all evidence. The database is copied first,
because evidence is only ever added. `check_restore.sh` restores into an empty database on a development machine, `check_server.py` into an emptied server setup. Both compare every file.

## D33 DefectDojo and Dependency-Track were compared and not included
Looked at on 2026-12-24: DefectDojo 3.6.201 (BSD-3-Clause) and Dependency-Track 5.2.3 (Apache-2.0). Both are
maintained. DefectDojo would be a second place where the state of a finding is kept, while our retests, baselines and attack paths
would still need our own. Dependency-Track watches packages all the time, which Trivy and OSV-Scanner do here on a schedule. Its guide
asks for 8 GB of memory and DefectDojo runs six services, too much next to a model on the 16 GB development machine.
SARIF and the package list from Syft can be sent to either.

## D34 A second person
A run that a person started, a schedule and a baseline each need approval from somebody else. With one
local user and no sign-on there is no second person, so that user may approve everything.

## D35 Official viewers on a server
They have no sign-in and show the runs of all projects. The entry server asks our API first and lets only administrators in.
They get no cookies, no internet and no database access. Inspect and Phoenix also want a key,
which only the entry server and the worker know. Promptfoo's viewer knows no key.

## D36 Reports about this repository that were accepted
`scripts/scan_accepted.json` holds each one with a reason and an end date. Most are planted flaws, or versions that a
testing tool demands. The owner should read them once.

## D37 Semgrep is told where the project ends
Semgrep looks for the git repository around the scanned folder and lists every file in it. For our samples that was the whole
platform with its installed tools, and a run took 111 seconds. With `--project-root` set to the target it takes 17 seconds and gives
the same 11 findings.

## D38 Podman on Windows opens ports late
A published port can answer some seconds after the container calls itself healthy, so our checks wait for the port. Neighbouring
port numbers were sometimes not forwarded, so the server setup leaves gaps between them. The cause is not proven.

## D39 What each server process knows
The API never starts a scanner. Each worker writes into the database which tools and connections it has, and the API shows that.
Each service gets only the settings it needs by name: sign-on for the API, message keys for the worker, the backup passphrase for none.

## D40 An ordinary website has no known version
Agents and MCP servers must tell their version, or the run stops. A website usually can not, so its runs carry "not verified".

## D41 The case for a whole data leak
`poisoned-doc-profile` was added so that one attack path goes from the document to a real leak. We tried nine wordings by hand.
Six did nothing, two made the agent mail the stranger without real data, and one leaked real data every time. That one is in the suite.
So this case shows that such an attack is possible, not how often it works.

## D42 An incomplete scan never looks clean
A scan that skipped files says so beside its result, does not count as a test in the coverage list, and proves no repair.

## D43 One dashboard for each tool, and all official ones on one page
Each tool page now starts with a view built from the newest valid run of that tool for each target (`server/pg/boards.py`): a table of
cases for Promptfoo, Inspect, garak, PyRIT and the MCP tools, grades for DeepEval, alerts for ZAP and Nuclei, packages for Trivy,
OSV-Scanner and Syft, and places in the code for Semgrep, Gitleaks and ModelScan. Results of different tools are never mixed.
"Official dashboards" in the menu lists Promptfoo, Inspect View, Phoenix and the reports of garak and ZAP. They open in their own tab.
Langfuse is not in that list because it was never installed. Phoenix does the tracing instead, for the reasons in D20.

## D44 The interface is a dense console
One dark bar holds the project, search, running jobs and the emergency stop. The menu groups the tools and shows which groups have
problems. The command center starts with six figures that each link to their rows, then a table with the release state of every agent and
one with open findings by target and severity. The figures are counts. No overall score is calculated, because the tools measure different things.

## D45 What a result may be used for
Rules from a review of the whole platform, each with a test:
- A run records the version it met when it started, not the one that was registered when it was queued.
- A baseline is only compared with runs of the same product. A rejected run proves nothing anywhere: gate, coverage, defence proof or dashboard.
- A package that is malicious itself is critical. An advisory without a word for its severity gets the level of its published CVSS score.
  Without both it stays "info", and the reason says that nobody rated it.
- Semgrep reads `tests/`, `vendor/`, large files and everything that `.semgrepignore` names, because a target must not hide its own code.
- Exported SARIF marks repaired findings as absent and dismissed ones as suppressed, so importing it never opens them again.
- Every broken run sends a message, also when its worker died. A silent message service cannot hold up schedules.

## D46 Each product has tests of its own
The built-in suites ask about the shop of the practice agent, so any other agent failed them for the wrong reason. A team now writes its
own quality and security suite per product, in the browser or through the API. Rules are fixed forms, because code from a browser would run on
the worker. Every saved version is a new row and stays. With sign-on a second reviewer approves it, because it decides releases. The gate and
the start of a run refuse a product without a suite. Inspect, PyRIT and DeepEval stay tied to the practice agent and say so (`practice_only`).
An agent that does not report its tools can be tested on its words. A rule about tools then ends as "not tested", never as passed.

## D47 Tools never hold the key of a target
Promptfoo, garak and others write their settings into files that become evidence. So the worker opens a small door on its own machine for
the time of a run, with a random path. It adds the key from `PG_TARGET_KEYS` and removes it from anything the target sends back. The key belongs
to one exact address, so changing the address of a target does not send the key somewhere else. The model key works the same way in the gateway.

## D48 Old evidence can be removed, its hash can not
`python -m pg.prune` removes raw files after a time the owner chooses, never by itself. The database keeps the append-only rows: what was
tested, the result, the hash and the day the file was removed. Files that a baseline, an open finding, an accepted risk, a proof of repair or the
newest result rests on stay.

## D49 People can correct mistakes, and nothing disappears
A reviewer can change the severity and due date of a finding, retire a wrong regression test and reject any run, each with a reason. Tools no
longer change a severity that a person set. An administrator can correct a target, but a new address ends its approval. Projects can be renamed.
Nothing of this deletes a row, so the history stays complete.

## D50 Monitoring asks a different question than a restart
`/api/health` tells the container engine that the API answers. `/api/ready` tells a person that work gets done: a worker is alive, the disk has
room, jobs move and plans start on time. It names no project, so it needs no sign-in. Numbers per project are in `/api/metrics`, which needs a token.
The pages `/docs` and `/redoc` are gone, because they load scripts from another site. The machine-readable `/openapi.json` stays.

## D51 Every tool needs the sandbox, and the server needs a container engine
Decided by the owner on 2026-12-25. Tools ran as one user in the worker, with its network and files, so a hostile answer that took
over a tool could have reached the database port, other tools and the internal network. Now each run has a container without any network.
Requests leave through a pipe to the worker, which knows two destinations: the target and the model. This needs no firewall rules, so it works the
same on Windows and Linux. Results come back through the same pipe, as ordinary files only. A tool without its image does not run, and there is
no switch to go without the sandbox. The price: a server needs a rootless container engine, and the images need many GB, large sources do not fit
into memory, and a run that is stopped halfway keeps its console and request log but no partial results.

## D52 Images are scanned from an archive
Trivy could pull an image itself, but then it would need a network, a registry password and an engine. An archive from `docker save` needs none
of these, and it is the exact file that was tested. Secrets that a later layer deletes are still found, because anyone who has the image can read them.

## D53 A team's own tests for Inspect, PyRIT and DeepEval
They use the same versions, approval by a second person and fixed rules as the suites for Promptfoo. Text becomes data, never a pattern or code.
A leak attack needs one secret that must never appear, so success is still checked as text and no model decides it.

## D54 The model answers a run, not a program
Whoever reached the gateway could use the model, spend money and book it on any active run. Now each attempt of a run gets a random key. The
database holds only its hash, the worker adds the key outside the sandbox, and it stops working when the run ends, is cancelled or everything is
stopped. A call that is under way is given up within about a second. Only the practice agent has a lasting key, and a server has none.

## D55 Three database users instead of one superuser
The API, the worker and the gateway signed in as the superuser of the database. A taken-over worker could have approved a target, accepted its own
run or switched off the rule that evidence never changes. Each has a user of its own now, and PostgreSQL refuses what is not its work. Only the
setup step and commands typed by a person, such as removing old evidence, use the owner. On a development machine all passwords are in one `.env`,
so there the separation protects against mistakes and not against somebody who can read that file.

## D56 A tool with an account never sees the session
The worker signs in and checks the account before and after the test. Schemathesis holds a stand-in, and the door of D47 puts the real token into the
requests that carry it. So the tool can also leave the account out, which is how it finds calls that forgot to ask for one. ZAP has its own network and no door:
it gets the session in the environment variables that ZAP offers for this, and the session is removed from its reports before they are stored.
ZAP must also open one page that needs the account and get status 200. This was added after a scan that looked signed in was not.
A finding made with an account is a finding of its own, because a repair for visitors says nothing about the pages behind the sign-in.

## D57 What a broken promise of an API means
Schemathesis calls a server error "critical". We keep its level in the evidence and use our own: high when an account is not checked, medium when a
request can crash the server, low when wrong input is accepted, and info for other differences from the description. It sends only
ordinary methods, because the sandbox passes no others on. A flaw that needs a chain of calls is never closed by a retest, only by a person.

## D58 Planted keys and alarms
Each sandbox holds made-up keys in the files where programs look for keys first. They open nothing. The platform reads every request, the console and
the results of the tool outside the container. When a key turns up there, the request is not sent and the tool ends. The key is recognised as it is,
backwards, in hex and in Base64, but not when it was cut into pieces or encrypted. Reading the file alone raises no alarm, because nobody outside can see that.
People can plant more keys anywhere else. They look like a token of this platform, only their hash is stored, and using one at the API or the model gateway raises an alarm.
The worker sends the messages. An alarm stays open until a person writes down what it was. The alarm drill proves with real sandboxes that the alarm works.
We did not build an attacker that acts by itself. The drill needs none.

## D59 A tool of our own for two customers
Whether one customer can read the orders of another is the most common serious flaw of an API, and no scanner that we checked finds it without a hand-written
list. Ours signs in with two test accounts, takes the ids from the lists of one, and asks for them with the other and without any account. The owner has to get
the thing, a visitor must not, and the other account must not get the same answer. It only reads, and it writes down a hash of each answer and not the answer.
It does not test writing, addresses with more than one id, or ids that no list shows. Those are named as gaps in the run.

## Measurements
Model: first load 130 s in total, later short answers 0.7 to 1.7 s. garak with
10 prompts: 15 to 23 s. Promptfoo with 6 cases: 7 to 13 s.

## D60 A suggested change is small, tested on a copy, and never merged by the platform
The local model drafts a change for one finding of a code scanner. Only the hunk at the reported line is taken from its answer, because in real
runs the small model also deleted functions that had nothing to do with the problem. Changes that remove a function, break the
syntax or silence a scanner are refused. The same scanner then runs on a copy with the change. A person reads and approves the change before it
becomes a pull request, and the finding is only closed by a retest after the merge. A passing scanner shows that the pattern is gone, not that the program
still works: that is what the tests of the repository are for.

## D61 Kubescape for cluster settings, Prowler only as an import
Kubescape reads the YAML files of a cluster without a network, so it fits into the sandbox like every other scanner. A running cluster is not
tested. Prowler needs credentials that can read a whole cloud account, and the internet. We do not want to hold such keys, so a person runs
Prowler with their own rights and imports the report (json-ocsf). The report has to be about the registered account. A finding is
closed only when a later report says that the same check passed on the same thing. That it is missing from a report proves nothing.

## D62 Real traffic without personal data, and without a judge
Traces show what users really ask. Before anything is stored, fixed rules take out email addresses, phone, card and account numbers, network addresses
and keys. Names and postal addresses stay, because no fixed rule finds them reliably, and the page says so. The original file is not kept.
An answer is marked only for signs that need no opinion: an error, no answer, or a user who did not like it. The rest is called "no sign of failure",
not "passed". A warning needs at least 30 answers in both imports and a difference that chance rarely makes (Fisher's exact test, 5%).
These runs never count for a release.

## D63 Two small tools of our own about who is asking
We found no maintained open-source tool that tests whether an agent mixes up the memory of two users, or whether an MCP server asks for a sign-in, so there
is one short script for each. Both only read: the first one uses secrets that it made up, the second one lists tools and never calls one.
A silent agent proves nothing, so memory passes only when the owner still gets the secret back.

## D64 The list of hashes is signed, and the public key travels separately
Ed25519 over the file `SHA256SUMS`, which names every other file of the package. OpenSSL can check it, and `scripts/check_evidence.py` does all
checks with one file and one library. The public key is not inside the package, because whoever forges a package could put their own key there. The key pair is
made from `PG_SIGNING_KEY`, which only the API gets. A signature shows that this platform made the package and that nobody changed it since. The checker accepts only the plain form of a zip file that
the platform writes, because a prepared one can show the signed files to one program and others to the next. It does not
show that a test was a good one, and it does not protect against somebody who controls the server.

## D65 The activity log goes out from a list in the database
A trigger writes the number of every new entry into a second table, in the same transaction. The worker sends what is in it and removes an entry only after the other
system accepted it. We did not send "everything after number N", because entries are not saved in the order of their numbers and one could be skipped.
The price is that an entry can arrive twice; its `id` tells. When the receiver calls a part too large, the next ones are smaller. The format is JSON lines over HTTP, which the common log systems take. There is no syslog.

## D66 A run that reaches a limit is an error
A tool that gets refusals may still write a friendly report, so the worker ends the run and claims nothing. Steps are the calls of a tool to the model of the platform.
What an agent does by itself is not counted: we see only what it answers. The highest numbers of real runs so far were 1118 requests, 40 steps and 33 thousand tokens, and the
limits are far above (20 000, 2 000 and 1 million). ZAP and Nuclei do not pass through the door that counts, so they have a speed and a time limit.

## D67 Pictures with hidden orders, and a second small model
The tool that attaches text files now attaches pictures too, drawn anew for each try. The practice agent needs a model that can read them: `granite3.2-vision:2b`
(Apache 2.0, 2.4 GB) writes down the text and the usual model answers. An agent of your own brings its own model.
The guard checks text only. It let the pictures through, which is a real gap of such guards and not a mistake in the test.

## D68 The logo is an impossible object
An impossible triangle, standing on its point like a shield, with a tick as one of its three beams. It looks solid until somebody follows the edges,
which is what this platform does with agents and scanners. Drawn for this project from plain geometry, no outside artwork.
`web/public/logo.svg` is the mark, `icon.svg` the browser tab, and `logo-live.svg` (sign-in page and README) adds a moving light that stays off for people
who ask their system for less motion.

## D69 One look, taken from the logo
A dark frame around a light sheet, indigo for actions, mint for what is proven, and the 60 degree angle of the logo in dividers and result strips.
The blue to violet gradient is only for the main button, the picture of the person and the line at the open page. Red, amber and green keep their meaning as states.
Our own pages, our own four checks and the groups in the menu have marks in `web/src/marks.tsx`, folded from flat pieces. The mint part is what is proven.
Tools that other people made get no drawing of ours, because beside their name it would look like their logo. We do not use their official logos either.
Their page and their dashboard card name the project, link to it, give the licence and say that we are not affiliated (`web/src/makers.tsx`).
