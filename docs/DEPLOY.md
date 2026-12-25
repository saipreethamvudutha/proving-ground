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
cd deploy/server
docker compose --env-file server.env build
docker compose --env-file server.env run --rm tools gitleaks trivy feeds semgrep syft phoenix inspect
docker compose --env-file server.env up -d --wait
```
With Podman, replace the `build` line by `podman build -f deploy/server/Dockerfile --target app -t localhost/proving-ground:0.1.0 .`
in the main folder, and add `--no-build` to `up`.

The tools are downloaded into a volume, so an update of the platform does not remove them. The full set
needs many GB. The entry listens on 127.0.0.1 at first. Sign in, look around, then set `PG_LISTEN` and run `up` again.

Open the ports 443 and, for administrators, 8445 (Promptfoo), 8447 (Inspect) and 8449 (Phoenix) in your firewall.

## 3. First steps in the dashboard
1. An administrator signs in. "First project" is empty.
2. System and access: add a target, look at it again, then approve it. Give people access to the project.
3. Source code goes into the `files` volume below `checkouts/`, for example with
   `docker compose --env-file server.env cp ./my-code worker:/app/data/checkouts/`.
4. Start a run, let somebody else review it, and add schedules.

An agent or MCP server has to answer `/health` with `{"version": "..."}`, so that every result belongs to a known
version. An ordinary website has no such address. Its runs then say that the version was not verified.

## Web scanners
ZAP, Nuclei and OSV-Scanner run in containers of their own, so the worker needs a container engine.
1. Create a user that runs nothing else, with rootless Podman or rootless Docker.
2. Set `PG_ENGINE_SOCKET` to its socket, and add `-f compose.yml -f scanners.yml` to every command.
3. Run `scripts/install_tools.sh zap nuclei osv` as that user, so that the images are there.
4. Create a container network that can reach only the website under test, and name both in
   `PG_WEB_TARGETS`. Your firewall enforces "only": a normal network can reach everything.

## Backups
```bash
PG_ENV_FILE=deploy/server/server.env PG_DB_CONTAINER=pg-server-db-1 PG_EVIDENCE_VOLUME=pg-server_evidence \
  bash scripts/backup.sh create /var/backups/pg      # every night, from cron or a timer
```
Copy the encrypted file to another place. Keep `PG_BACKUP_PASSPHRASE` somewhere else too, for example in
your password manager: without it the backup is worthless.

**Restore**, on a new server or after `down -v`. The database and the evidence volume have to be empty, so do
not start the platform first:
```bash
cd deploy/server && docker compose --env-file server.env create && docker compose --env-file server.env up -d --wait db && cd ../..
PG_ENV_FILE=deploy/server/server.env PG_EVIDENCE_VOLUME=pg-server_evidence bash scripts/backup.sh restore FILE pg-server-db-1
cd deploy/server && docker compose --env-file server.env up -d --wait
docker compose --env-file server.env exec api python -m pg.verify      # compares every evidence file with its hash
```
The `files` volume is not in the backup: install the tools again as in step 2, and copy your code targets
(`checkouts/`) and hidden test set back from their own source. Try a restore on another machine every few months.

## Updates
1. Make a backup. 2. `git fetch` and check out the new tag. 3. `docker compose --env-file server.env build`
4. `docker compose --env-file server.env up -d --wait`. The database is updated before the new version starts.
To go back, restore the backup with the old version. Run `tools trivy feeds osv` weekly for new
vulnerability data.

## Is it healthy?
`https://pg.example.com/api/health` answers `{"ok":true}` for your monitoring. "System and access" shows
workers, the queue, missed schedules, undelivered messages and model calls. Logs: `docker compose --env-file server.env logs api worker`.

## Before you connect a runner
The daily, weekly and release workflows use your own GitHub runner with the label `proving-ground`.
On a **public** repository, anyone who opens a pull request can add a workflow that asks for that label, and
their code would then run on your machine. So before you register a runner:
- use a private repository, or an organization runner group limited to chosen workflows, and
- require approval for all outside contributors (Settings, Actions, General), and
- give the runner its own machine that holds nothing but the CI token.

The daily and weekly plans start only when the repository variable `PG_RUNNER` is `on` (Settings, Secrets and variables, Actions, Variables).
Set it after the runner works. Without it they stay quiet, and you can still start them by hand.

Create the environment `proving-ground` in GitHub with the secret `PG_TOKEN` and the variables `PG_URL`,
`PG_AGENT_TARGET`, `PG_WEB_TARGET` and `PG_CODE_TARGET`. The token comes from "System and access" and belongs to one project.
Evidence is copied into the artifacts of each workflow run, which GitHub deletes after the time set
there. Copy release evidence to your own storage: `scripts/ci.py keep`.

## When something is wrong
| You see | Do this |
|---|---|
| "please sign in" again and again | The clock of the server is wrong, or `PG_DOMAIN` is not the name you typed |
| "no role" after signing in | The claim `roles` is missing in the ID token |
| A viewer shows error 502 | Its tool is not installed. Run `tools phoenix`, `tools inspect`, then restart it |
| Runs stay queued | Look at the workers under "System and access", then at `logs worker` |
| Everything has to stop now | "Emergency stop" in the menu ends all runs and blocks new ones |
