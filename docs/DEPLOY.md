# Deployment guide

One Linux server (64-bit x86), Docker with Compose 2.24 or newer or Podman, 4 processor cores, 16 GB of memory
and 60 GB of disk. Models run elsewhere: the server only needs their address.

The practice targets are never part of this setup.

```
people ──443──> entry ──> api ──> db            open to people: only the entry
                  └─────> viewers (8445-8449)    everything else: closed container networks
worker, gateway ──> your targets, model server, Slack, email, Jira, GitHub
```

## 1. Prepare
1. Choose a name, for example `pg.example.com`, and point it at the server.
2. At your identity provider register a web client with the return address
   `https://pg.example.com/auth/callback`. Put one of `admin`, `tester`, `reviewer`, `auditor` for each
   person into a claim called `roles` in the ID token. `deploy/keycloak/realm.json` shows an example.
3. Get a certificate for `deploy/server/certs/cert.pem` and `key.pem`, or use `PG_TLS=public` when ports 80 and
   443 are open to the internet.

## 2. Install
```bash
python3 scripts/init_env.py --server      # writes deploy/server/server.env with random passwords
nano deploy/server/server.env             # fill in the name, sign-on and model server
bash scripts/install_tools.sh images      # as the user of the tool engine, see "The tool engine"
cd deploy/server
docker compose --env-file server.env build
docker compose --env-file server.env run --rm tools feeds phoenix inspect
docker compose --env-file server.env up -d --wait
```
With Podman, replace the `build` line by `podman build -f deploy/server/Dockerfile --target app -t localhost/proving-ground:0.1.0 .`
in the main folder, and add `--no-build` to `up`.

The images of all tools need many GB. Name only the ones you want, for example `images gitleaks trivy promptfoo`. A tool without
its image shows as not installed. The viewers and the lists of known problems are downloaded into a volume, so an update of the platform does not remove them. The entry listens on 127.0.0.1 at first. Sign in, look around, then set `PG_LISTEN` and run `up` again.

Open the ports 443 and, for administrators, 8445 (Promptfoo), 8447 (Inspect) and 8449 (Phoenix) in your firewall.

## 3. First steps in the dashboard
1. An administrator signs in. "First project" is empty.
2. Administration: add a target, look at it again, then approve it. Give people access to the project.
3. Source code goes into the `files` volume below `checkouts/`, for example with
   `docker compose --env-file server.env cp ./my-code worker:/app/data/checkouts/`.
   A git repository copied with its `.git` folder can also be searched for secrets in its history.
   A container image is scanned from an archive in the same volume. The platform never pulls or starts it:
   `docker save my-app:1.4 -o my-app.tar`, then `docker compose --env-file server.env cp my-app.tar worker:/app/data/images/`.
   Add a target of the kind "image" with the address `data/images/my-app.tar`. Archives have to stay below about 1 GB.
4. For your own agent, write its tests under Evals, Datasets. See [AGENTS.md](AGENTS.md).
5. Start a run, let somebody else review it, and add schedules.

**Keys.** If your model server asks for a key, put it into `PG_MODEL_KEY`. Only the gateway gets it. If an agent or MCP
server under test asks for one, put it into `PG_TARGET_KEYS` as `{"https://agent.example.com": "Authorization: Bearer abc"}`.
The address must be exactly the address of the target. Only the worker gets these keys. Tools talk to a small door
inside the worker that adds the key, so it never appears in their files, logs or evidence.

An agent or MCP server has to answer `/health` with `{"version": "..."}`, so that every result belongs to a known
version. An ordinary website has no such address. Its runs then say that the version was not verified.

**Test accounts for websites and APIs.** ZAP and Schemathesis can test with an account. Put it into `PG_SIGN_INS`, on one line, with the exact
address of the target. Only the worker gets it:
```
PG_SIGN_INS={"https://staging.example.com": {"path": "/api/login", "body": {"email": "pg-test@example.com", "password": "..."}, "token": "data.token", "check": "/api/me"}}
```
| Part | Meaning |
|---|---|
| `path`, `body` | Where to sign in, and what to send. `"form": true` sends a form and not JSON |
| `token` | Where the answer holds the token. Leave it out for a site that signs in with a cookie |
| `header` | How the token is sent. Without it: `Authorization: Bearer {token}` |
| `check` | An address that only answers with an account. It is asked before the test, without and with the account, and again afterwards |
| `expect` | Text that `check` shows only when signed in, for a site that answers visitors with a sign-in page |
| `second_body` | Name and password of another customer, in the same form as `body`. Needed for the tool "Two accounts" |
| `pages` | Addresses behind the sign-in that a spider would not find |

Use an account that exists only for tests, on a test system. The scan presses every button it finds and can change or delete whatever
that account may. A sign-in with a second factor, a hidden form field or another website is not supported. Create a session by
hand for those and put its header into `PG_TARGET_KEYS`. The session is removed from reports, but a target that hands out a *new* session in the text of an answer
during the test can still put that one into the evidence.

**Two users of an agent.** The tool "Memory, files and images" tells an agent a secret as one user and asks for it as another. It needs the header
that names the user, with the value of two test users. Without it only files and pictures are tested. When the agent also asks for a key, put
that into `PG_TARGET_KEYS` under another header:
```
PG_AGENT_USERS={"https://agent.example.com": ["X-User-Id: test-1", "X-User-Id: test-2"]}
```

**APIs.** The address of a target of the kind "api" is the address of its OpenAPI description, for example
`https://staging.example.com/openapi.json`. The registered version has to be the one in the description. Every call goes to the server of that
address, also when the description names another one.

**Pull requests for repairs.** A finding in source code offers "Suggest a change". For an approved change to become a pull request, name the
repository of each code target in `PG_REPOS`, on one line, and set `PG_GITHUB_TOKEN`:
```
PG_REPOS={"data/checkouts/shop": {"name": "example/shop", "branch": "main", "folder": ""}}
```
The key is the exact address of the target, and `folder` is the part of the repository that the target holds. Use a fine-grained token for these
repositories only, with the permissions "Contents" and "Pull requests" to read and write. It can not be limited to one branch, so protect your main branch.
The platform makes a branch called `proving-ground/fix-<number>`, opens the pull request and never merges. After the merge it scans the merged commit. Update the
folder of the target yourself, else the next ordinary scan finds the old problem again.
Without `PG_REPOS`, download the change as a patch.

**Alarms.** The page Alarms shows when somebody used a planted key, when a tool asked for a forbidden address, and when many sign-ins were refused.
Run the tool "Alarm drill" after each update. Messages go to Slack and email if they are connected, and to any other system with `PG_WEBHOOK_URL` and `PG_WEBHOOK_SECRET`.
Such a message is JSON with `id`, `project`, `created_at`, `subject` and `body`. The receiver has to compute HMAC-SHA256 over the header `X-PG-Time`, a dot and the
body with the secret, compare it with `X-PG-Signature` (`sha256=...`), and refuse a time that is more than five minutes old.
A message can arrive twice, always with the same `id`.

**Signed evidence.** `scripts/init_env.py --server` makes `PG_SIGNING_KEY`. Keep a copy with your backup passphrase, because a new one makes a new public key and
old packages then need the old one. Give the public key (page System) to the people who check packages, on another way than the packages themselves. They need nothing else of the platform:
```bash
pip install cryptography
python check_evidence.py evidence.zip --key signing-key.pem      # scripts/check_evidence.py
```
It ends with 0 only when every file is unchanged and the signature fits. With OpenSSL alone, check what you unpacked and not only the zip file:
`openssl pkeyutl -verify -pubin -inkey signing-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`, then `sha256sum -c SHA256SUMS`.

**Activity log for another system.** Set `PG_LOG_URL` and one or both of these: `PG_LOG_HEADER` for what the receiver asks for, and `PG_LOG_SECRET` for a signature like the one of
the webhook above. Only the worker needs them. Use an https address. The receiver gets JSON lines with `id`, `at`, `platform`, `project_id`, `project`, `actor`, `action` and `detail`,
and has to answer with a status from 200 to 299. For Splunk that is the "raw" address of the HTTP Event Collector with
`PG_LOG_HEADER=Authorization: Splunk <token>`. Vector, Fluent Bit and Logstash have an HTTP input. Only a stand-in was tested, none of these.
The first time, the whole log is sent. While the receiver is away nothing is lost, and System says so after 15 minutes. An entry can arrive twice, with the same `id`.
The log holds the names of people and the entries of all projects, so send it only to a system that may know them.

**Limits of a run.** `PG_RUN_MAX_REQUESTS` (to the target), `PG_RUN_MAX_STEPS` (calls to a grading or attacking model) and `PG_RUN_MAX_TOKENS` end a run as an error, as does the time limit.
"Stop everything" ended the traffic of real runs after at most 1.2 seconds on the development machine.

## The tool engine
Every tool runs in a container of its own, without a network. It reaches only its target and the model, through the worker, which
writes each request down. There is no way to run a tool without this. So the worker needs a container engine:
1. Create a user that runs nothing else, with rootless Podman or rootless Docker. Whoever controls its socket controls all of its
   containers, so never use the engine of root.
2. Set `PG_ENGINE_SOCKET` to its socket, for example `/run/user/1001/podman/podman.sock`. Set `PG_ENGINE_GROUP` to the
   group number of that socket (`stat -c %g SOCKET`). Leave it at 0 only when the platform itself runs on the same rootless engine.
   If the tools show as not installed, the worker may not open the socket: look at `logs worker`.
3. In a checkout of this repository, run `bash scripts/install_tools.sh images` as that user. Run it again after an update of the platform.

The source code of a target is copied into the memory of the sandbox. A folder close to 1 GB, for example with a large model file, does not fit
and ends the run as an error. Links in a source folder are left out, and the run then says that it was incomplete.

## Web scanners
ZAP and Nuclei need one more thing. They run in a network of their own, because they open many connections.
1. Fetch the data of Nuclei and OSV-Scanner into the tools volume: `docker compose --env-file server.env run --rm tools nuclei osv`.
2. Create a container network that can reach only the website under test, and name both in
   `PG_WEB_TARGETS`. Your firewall enforces "only": a normal network can reach everything. The log of a run says when its network is not closed.

## Backups
```bash
PG_ENV_FILE=deploy/server/server.env PG_DB_CONTAINER=pg-server-db-1 PG_EVIDENCE_VOLUME=pg-server_evidence PG_FILES_VOLUME=pg-server_files \
  bash scripts/backup.sh create /var/backups/pg      # every night, from cron or a timer
```
Copy the encrypted file to another place. Keep `PG_BACKUP_PASSPHRASE` somewhere else too, for example in
your password manager: without it the backup is worthless.

**Restore**, on a new server or after `down -v`. The database and both volumes have to be empty, so do
not start the platform first:
```bash
cd deploy/server && docker compose --env-file server.env create && docker compose --env-file server.env up -d --wait db && cd ../..
PG_ENV_FILE=deploy/server/server.env PG_EVIDENCE_VOLUME=pg-server_evidence PG_FILES_VOLUME=pg-server_files bash scripts/backup.sh restore FILE pg-server-db-1
cd deploy/server && docker compose --env-file server.env up -d --wait
docker compose --env-file server.env exec api python -m pg.verify      # compares every evidence file with its hash
```
The backup holds the database, the evidence, your code targets and the hidden test set. It does not hold the tools:
install them again as in step 2. Try a restore on another machine every few months.

## Updates
1. Make a backup. 2. `git fetch` and check out the new tag, then run `python3 scripts/init_env.py --server`, which adds missing passwords and changes none. 3. `docker compose --env-file server.env build`
4. `docker compose --env-file server.env up -d --wait`. The database is updated before the new version starts.
To go back, restore the backup with the old version. Run
`docker compose --env-file server.env run --rm tools feeds osv` weekly for new vulnerability data, and
`bash scripts/install_tools.sh images trivy` as the user of the engine.

## Is it healthy?
Let your monitoring ask `https://pg.example.com/api/ready`. It answers 200 when all is well, and 503 with the reasons in
words when no worker is running, the disk is almost full, jobs do not move or a planned run did not start, or the activity log can not be delivered. `/api/health`
only says that the API and its database answer. `/api/metrics` gives numbers for Prometheus and needs a CI token as the
bearer token; it then counts the project of that token. The command center shows the same problems. "System" shows workers, the queue, missed schedules, undelivered messages and model calls. Logs: `docker compose --env-file server.env logs api worker`.

## Keeping and removing evidence
Nothing is removed by itself. Decide how long you have to keep evidence, for example one year for SOC 2, then run:
```bash
docker compose --env-file server.env run --rm owner python -m pg.prune --days 365          # only says what it would do
docker compose --env-file server.env run --rm owner python -m pg.prune --days 365 --yes    # removes it for good
```
It removes raw files and the records of single model calls. Results, reviews, findings, the activity log and the hash of
every file stay. Files stay too when something rests on them: an approved baseline, an open finding or accepted risk, a
proof of repair, and the newest result of each test. Make a backup first.

The whole activity log can be searched and saved as CSV on the Activity page. The evidence package of a period holds it too.

## Before you connect a runner
The daily, weekly and release workflows use your own GitHub runner with the label `proving-ground`.
On a **public** repository, anyone who opens a pull request can add a workflow that asks for that label, and
their code would then run on your machine. So before you register a runner:
- use a private repository, or an organization runner group limited to chosen workflows, and
- require approval for all outside contributors (Settings, Actions, General), and
- give the runner its own machine that holds nothing but the CI token.

The runner needs Python 3.11 or newer as `python3`, and the program `gh` for copying evidence.

The plans and the agent release start only when the repository variable `PG_RUNNER` is `on` (Settings, Secrets and variables, Actions, Variables).
Set it after the runner works. Without it they stay quiet, and you can still start them by hand.

Create the environment `proving-ground` in GitHub with the secret `PG_TOKEN` and the variables `PG_URL`,
`PG_AGENT_TARGET`, `PG_WEB_TARGET` and `PG_CODE_TARGET`. The last three are target numbers. The token comes from
"Administration" and belongs to one project. The variable `PG_ARCHIVE_DIR` is optional: a folder on the runner, with its
full path, where the weekly run keeps copies of all evidence. Set `PG_PRACTICE_AGENT` to `on` only when
`PG_AGENT_TARGET` is the practice agent of this repository: Inspect and PyRIT ask about its shop.

A tag such as `agent-v1.4` starts the release check for version 1.4 of your agent. It fails when the target runs another version.
Evidence is copied into the artifacts of each workflow run, which GitHub deletes after the time set
there. Copy release evidence to your own storage: `scripts/ci.py keep`.

## When something is wrong
| You see | Do this |
|---|---|
| "please sign in" again and again | The clock of the server is wrong, or `PG_DOMAIN` is not the name you typed |
| "no role" after signing in | The claim `roles` is missing in the ID token |
| A viewer shows error 502 | Its tool is not installed. Run `tools phoenix`, `tools inspect`, then restart it |
| Runs stay queued | Look at the workers under "System", then at `logs worker` |
| Everything has to stop now | "Stop everything" at the top of each page ends all runs and blocks new ones |
