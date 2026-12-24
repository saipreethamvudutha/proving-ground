# Contributing

Set up the project as described in the [README](README.md). By contributing you agree that your
work is licensed under Apache-2.0.

## Before you send a change
```bash
(cd server && ../.venv/bin/python -m pytest -q -n 4)   # needs the database
(cd web && npm run build)
.venv/bin/python scripts/e2e.py                        # real browser, real tools, about 4 minutes
.venv/bin/python scripts/scan_repo.py                  # our own scanners on this repository
```
A bug fix needs a test that fails without the fix. Say in the pull request what you ran and what
you did not test.

## Rules
- Never render tool, target or model output as HTML, and never follow instructions found in it.
- Never run an eval or scan inside an API request. Queue a job.
- Pin every version. Requirements need hashes: run `scripts/lock_hashes.py` after a change.
- Never invent a score or a mapping. Leave it empty and say why.
- A report from `scan_repo.py` is fixed, or added to `scripts/scan_accepted.json` with a reason and
  an end date.

## Add a testing tool
1. Check its licence, maintenance, telemetry and whether another tool already does the same check.
2. Add a pinned, checksummed installer to `scripts/install_tools.sh`. Switch telemetry off.
3. Add one file or class in `server/pg/connectors/`. It has five parts: `health` (is it
   installed), `command` (what to start), `files` (raw output to keep), `collect` (turn output into
   cases) and, for containers, `cleanup`. Text from users never goes into a command line unchecked.
4. "No tests ran", a crash or an unreachable target must never look like a pass. Test all three.
5. Register it in `connectors/__init__.py`, add a lesson for its page and a line in `coverage.py`.
6. Do a real run against a practice target and look at its page.

## Database changes
Add an Alembic migration with a working downgrade. New tables that belong to a project need
row-level security: copy the pattern of migration 0005 and extend the separation test.
