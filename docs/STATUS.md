# Status

Updated 2026-12-24.

## Done
- M1 Foundation. The reviewer's 12 problems are fixed and tested.
- M2 Findings and evals: built and tested by the lead, review pending.
- New interface: command center, findings, evals, scorecard, one page per tool, search
  (Ctrl K), pinned tools, saved views, executive view, wall mode, light and dark.

## Measured
- 59 server tests pass. 18 browser tests run real tools on a separate database.
- Vulnerable agent: 4 of 14 security cases and 12 of 13 quality cases within limits.
- Fixed agent: 14 of 14 and 13 of 13. Three tries per case, so small effects can hide.
- Planted flaws found: Semgrep 7 of 7, Gitleaks 3 of 3, Trivy 6 of 6, no safe code
  reported. The sample is small and written by us, so this is not a general ranking.

## Not tested yet
- Platform services and the installer on Linux (planned for M6)
- Docker Desktop, because it does not start
- Wall mode by automated test. Fullscreen needs a real window.
- Installing garak from its requirements file into an empty folder

## Next
- M2 review, then M3

## Blocked or waiting on the owner
- Docker Desktop crashes on start. Work continues on Podman (D2).
- Pushing is not approved. All work after the first commit is local.
- Semgrep rules licence needs a review before offering this to others (D12).

## Resume steps
1. `git switch build/m1-foundation` and read PLAN.md, STATUS.md, DECISIONS.md
2. `git log --oneline -5` and `git status` to compare with this file
3. Start the services listed in CLAUDE.md
4. Continue with the first unfinished check in PLAN.md
