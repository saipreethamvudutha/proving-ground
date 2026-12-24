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

## Tools checked, not yet installed
None of the repositories are archived. Licences needing care: Semgrep rules,
NeMo Guardrails, Langfuse and MCP Inspector report a non-standard licence
through GitHub, and Phoenix is Elastic-2.0. Read each licence before use. The
vulnerable MCP server candidate `damn-vulnerable-MCP-server` has no licence, so
it must not be copied into this repo, and an alternative is preferred.

## D6 Practice agent behaviour is reported as measured
The vulnerable agent reads other customers' data and refunds their orders. It
ignored the poisoned document in the one attempt made so far. We do not rig it
to fail. The fixed agent enforces rules in code, not only in its prompt.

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
127.0.0.1, checks Host and Origin, removes CORS headers and refuses writes.
Check this again on each Promptfoo update.

## D10 Every tool process lives in a container that dies with the run
Killing a process tree misses children whose parent has already exited. On
Windows we use a Job Object with kill-on-close, which also covers a killed
worker. On Linux the worker adopts orphans and kills them. The Linux path has
not been run yet.

## D11 An untested attack is not a pass
garak marks an attempt as finished even when the target gave no answer. Those
attempts now make the run an error. A run also stops with an error when the
target reports a different version from the registered one.

## Measurements
Model: first load 130 s in total, later short answers 0.7 to 1.7 s. garak with
10 prompts: 15 to 23 s. Promptfoo with 6 cases: 7 to 13 s.
