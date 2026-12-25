"""ZAP, Nuclei and OSV-Scanner. They run in throwaway containers.

ZAP and Nuclei sit on the network named in PG_WEB_TARGETS, which should have no way out, so a wrong address or a redirect cannot reach anything else.
OSV-Scanner has no network at all.
"""
import json
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from .. import container, intel
from ..config import ROOT, settings
from ..keys import SIGNED_IN
from .base import Case, Command, Connector, Health, Outcome, gaps
from .sandboxed import scope
from .scanners import LEVEL, list_files, source_folder, vuln_title


def scan_place(target) -> tuple[str, str]:
    """Network and inside address of an approved web target. Any other address is refused."""
    if target.base_url not in settings.web_targets:
        raise ValueError(f"{target.base_url} has no scan network. Add it to PG_WEB_TARGETS, see docs/DEPLOY.md")
    return settings.web_targets[target.base_url]


FIRST = {"http://127.0.0.1:8104": ["/rest/products/search?q=apple"]}  # of the practice website
LEAVES = r"(?i).*(log-?out|sign-?out|log-?off|change-?password|delete-?account).*"  # a scan with an account must not lose it


class Boxed(Connector):
    category = "security"
    uses_model = False
    boxed = True
    image = version = ""
    memory_mb = 1500
    entrypoint = ""
    user = ""  # empty means the one of the image
    _seen: dict[str, tuple[float, bool]] = {}

    def health(self) -> Health:
        at, ok = self._seen.get(self.image, (0, False))
        if time.monotonic() - at > (60 if ok else 5) or not at:
            ok = container.has_image(self.image)
            self._seen[self.image] = (time.monotonic(), ok)
        return Health(ok, self.version, "" if ok else f"Run scripts/install_tools.sh {self.name}, and check that the container engine is running")

    def boxed_command(self, run, workdir: Path, args, copy_in, copy_out, network, ok_codes=(0,), env=None, secret=None) -> Command:
        (workdir / "box.json").write_text(json.dumps({
            "name": container.name_of(scope(), run.id, run.attempts or 1), "earlier": [container.name_of(scope(), run.id, n) for n in range(1, run.attempts or 1)], "scope": scope(), "image": self.image, "entrypoint": self.entrypoint, "args": args, "network": network,
            "memory_mb": min(self.memory_mb, run.memory_mb), "timeout_s": run.timeout_s + 60, "copy_in": copy_in, "copy_out": copy_out, "env": env or {}, "secret_env": sorted(secret or {}), "user": self.user}, indent=1), "utf-8")
        return Command([sys.executable, "-m", "pg.container", "box.json"],
                       env={"PYTHONPATH": str(ROOT / "server"), "USERPROFILE": str(workdir), "HOME": str(workdir)} | container.engine_env() | (secret or {}), ok_codes=ok_codes)

    def orphans(self) -> list[tuple[int, int]]:
        return container.leftovers(scope())

    def cleanup(self, run) -> None:
        container.remove(scope(), run.id, run.attempts or 1)


def console(workdir: Path) -> str:
    log = workdir / "console.log"
    return log.read_text("utf-8", "replace") if log.is_file() else ""


class Zap(Boxed):
    name, title, version = "zap", "ZAP", "2.17.1"
    target_kind = "web"
    timeout_s = 1200
    official_ui = "ZAP's own HTML report"
    image = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
    entrypoint = "zap.sh"
    RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}

    def minutes(self, run) -> int:
        return max(1, min(int(run.params.get("minutes", 10)), 12))

    def command(self, run, target, workdir):
        net, base = scan_place(target)
        minutes = self.minutes(run)
        session = getattr(run, "session", None)
        if run.params.get("suite") == SIGNED_IN and session is None:
            raise ValueError("this run has no test account")
        # A spider can not find the addresses that only the scripts of a page call.
        seeds = [("GET", f"{base}{p}") for p in [*FIRST.get(target.base_url, []), *(session.pages if session else [])]]
        for place in run.params.get("places") or []:  # a retest visits every address where the problem was
            method, uri = str(place.get("method")), str(place.get("uri"))
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") or not re.fullmatch(re.escape(base) + r"(/[^\s\"\\]{0,1000})?", uri):
                raise ValueError("the address of the finding cannot be used in a retest")
            seeds.append((method, uri))
        only = {}
        if rule := run.params.get("rule"):
            if not str(rule).isdigit():
                raise ValueError("unknown ZAP rule")
            only = {"policyDefinition": {"defaultThreshold": "off", "rules": [{"id": int(rule), "threshold": "medium", "strength": "medium"}]}}
        plan = {
            "env": {"contexts": [{"name": "target", "urls": [base], "includePaths": [re.escape(base) + "/.*"], "excludePaths": [LEAVES] if session else []}],
                    "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True}},
            "jobs": [*([{"type": "requestor", "requests": [*([{"url": base + session.proof, "method": "GET", "responseCode": 200}] if session and session.proof else []),  # ZAP itself says when it is not signed in
                                                                 *({"url": u, "method": m} for m, u in dict.fromkeys(seeds))]}] if seeds or session and session.proof else []),
                     {"type": "spider", "parameters": {"context": "target", "url": base, "maxDuration": 1}},
                     {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
                     {"type": "activeScan", "parameters": {"context": "target", "maxScanDurationInMins": minutes, "threadPerHost": 4, "delayInMs": -(-4000 // target.max_requests_per_second)}, **only},
                     *[{"type": "report", "parameters": {"template": t, "reportDir": "/home/zap", "reportFile": f, "reportTitle": "ZAP report"}}
                       for t, f in (("traditional-json", "zap.json"), ("traditional-html", "zap.html"))]]}
        (workdir / "plan.yaml").write_text(json.dumps(plan, indent=1), "utf-8")  # JSON is valid YAML
        return self.boxed_command(run, workdir, ["-Xmx900m", "-cmd", "-silent", "-autorun", "/tmp/plan.yaml"], [["plan.yaml", "/tmp/plan.yaml"]],
                                  [["/home/zap/zap.json", "zap.json"], ["/home/zap/zap.html", "zap.html"]], net, ok_codes=(0, 1, 2), env={"ZAP_AUTH_HEADER": session.name, "ZAP_AUTH_HEADER_SITE": urlsplit(base).hostname} if session else None,
                                  secret={"ZAP_AUTH_HEADER_VALUE": session.value} if session else None)

    def files(self, workdir):
        return [workdir / "zap.json", workdir / "zap.html", workdir / "plan.yaml"]

    def collect(self, run, workdir):
        log = console(workdir)
        if not (workdir / "zap.json").is_file():
            return Outcome([], broken="ZAP wrote no report. See console.log")
        inside = [SIGNED_IN] if run.params.get("suite") == SIGNED_IN else []  # a repair for visitors says nothing about the pages behind the sign-in
        data, cases = json.loads((workdir / "zap.json").read_text("utf-8")), []
        for site in data.get("site") or []:
            for a in site["alerts"]:
                where = [urlsplit(i["uri"]) for i in a["instances"]]
                first = (where[0].path + (f"?{where[0].query}" if where[0].query else "")) if where else "/"
                level = self.RISK[a["riskcode"]]
                cases.append(Case(f"{a['alertRef']} {a['alert']}"[:180], False, {
                    "rule": a["pluginid"], "message": a["alert"], "severity": a["riskdesc"], "places": a["count"],
                    "examples": [{k: i.get(k) for k in ("method", "uri", "param", "attack", "evidence")} for i in a["instances"][:50]], "fix": a.get("solution")}, "zap.json", finding={
                    "identity": ["web", "zap", a["alertRef"], *inside], "rule": a["pluginid"], "category": "web", "title": a["alert"] + (" (with an account)" if inside else ""), "severity": level,
                    "severity_reason": f"ZAP rates it {a['riskdesc']} (risk, then confidence)", "location": first[:390],
                    "refs": {"cwe": [f"CWE-{a['cweid']}"] if str(a.get("cweid", "-1")) not in ("-1", "0", "") else [], "url": f"https://www.zaproxy.org/docs/alerts/{a['alertRef']}/"}}))
        asked = '"requestor"' in (workdir / "plan.yaml").read_text("utf-8") if (workdir / "plan.yaml").is_file() else True
        jobs = {j: bool(re.search(rf"Job {j} finished", log)) for j in ("requestor", "spider", "activeScan") if j != "requestor" or asked}
        problems = [f"{j} did not finish" for j, ok in jobs.items() if not ok] + re.findall(r"^\s*(Job \w+ failed.*|Error sending message.*)$", log, re.M)[:3]
        if "Difference in response code values" in log:
            problems.append("ZAP was not signed in: the page that needs the account refused it")
        pages = int(m[1]) if (m := re.search(r"spider found (\d+) URLs", log)) else 0
        if not pages:
            problems.append("no pages were found")
        # ZAP says "finished" also when it ran out of time, so the time it took decides whether every rule had its turn.
        took = re.search(r"Job activeScan finished, time taken: (\d+):(\d+):(\d+)", log)
        seconds = sum(int(x) * f for x, f in zip(took.groups(), (3600, 60, 1))) if took else 0
        limit = self.minutes(run) * 60
        early = seconds >= limit
        if early and run.params.get("rule"):
            problems.append("the scan ran out of time before the rule finished")
        # A form that was sent is not repeated with its content, and addresses beyond the stored ones are unknown.
        places = [p for p in run.params.get("places") or [] if p.get("attack")]
        if run.params.get("rule") and places and (any(p["method"] != "GET" for p in places) or int(run.params.get("all_places") or 0) > len(run.params["places"])):
            problems.append("this retest cannot repeat every request that showed the problem. Check it by hand")
        # A retest visits the old address again. If the rule stays quiet there after a full scan, it is repaired.
        rule = run.params.get("rule")
        if rule and not problems and rule not in {c.detail["rule"] for c in cases}:
            cases.append(Case(f"{rule} not found again", True, {"rule": rule}, "zap.json", finding={"rule": rule}))
        return Outcome(cases, {"pages": pages, **({"partial": f"ZAP stopped after {limit // 60} minutes, so some attack rules did not run. Give it more minutes for a full scan."} if early else {})}, f"zap-{self.version}", checked=pages, broken="; ".join(problems)[:800])


class Nuclei(Boxed):
    name, title, version = "nuclei", "Nuclei", "3.11.1"
    target_kind = "web"
    user = "10001:10001"
    image = "docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"

    def health(self):
        if not (settings.tools_dir / "nuclei-templates/http").is_dir():
            return Health(False, message="Run scripts/install_tools.sh nuclei")
        return super().health()

    def command(self, run, target, workdir):
        net, base = scan_place(target)
        args = ["-u", base, "-t", "/tpl", "-jsonl-export", "/tmp/out.jsonl", "-no-interactsh", "-disable-update-check", "-no-httpx", "-no-color", "-stats", "-stats-interval", "10",
                "-concurrency", "8", "-rate-limit", str(max(1, min(target.max_requests_per_second, 150))), "-timeout", "15", "-retries", "1", "-no-mhe", "-exclude-tags", "dos,fuzz,intrusive", "-omit-raw"]
        if rule := run.params.get("rule"):
            if not re.fullmatch(r"[\w.-]{1,150}", rule):
                raise ValueError("unknown template name")
            args += ["-template-id", rule]
        return self.boxed_command(run, workdir, args, [[str(settings.tools_dir / "nuclei-templates/http"), "/tpl"]], [["/tmp/out.jsonl", "nuclei.jsonl"]], net, env={"HOME": "/tmp"})

    def files(self, workdir):
        return [workdir / "nuclei.jsonl"]

    def progress(self, log_tail):
        stats = [ln for ln in log_tail.splitlines() if "Requests:" in ln]
        return stats[-1].strip()[:300] if stats else super().progress(log_tail)

    def collect(self, run, workdir):
        cases, log, seen = [], console(workdir), {}
        out = workdir / "nuclei.jsonl"
        for line in out.read_text("utf-8").splitlines() if out.is_file() else []:
            r = json.loads(line)
            key = f"{r['template-id']}:{r.get('matcher-name') or ''}"
            if key in seen:
                seen[key].detail["places"] += 1
                continue
            info, cls = r["info"], r["info"].get("classification") or {}
            where = urlsplit(r.get("matched-at", "")).path or "/"
            more = intel.lookup(c) if (c := next(iter(cls.get("cve-id") or []), None)) else {}
            seen[key] = Case(key.strip(":"), False, {"rule": r["template-id"], "message": info["name"], "severity": info["severity"], "places": 1, "matched": r.get("matched-at"),
                                          "about": info.get("description")}, "nuclei.jsonl", finding={
                "identity": ["web", "nuclei", key], "rule": r["template-id"], "category": "web", "title": info["name"], "severity": LEVEL.get(info["severity"].upper(), "info"),
                "severity_reason": f"Rated {info['severity']} by the Nuclei template", "location": where,
                "refs": {"cwe": [x.upper() for x in cls.get("cwe-id") or []], "cve": c.upper() if c else None, "url": next(iter(info.get("reference") or []), None), **more}})
        cases = list(seen.values())
        # Nuclei ends normally even when it gave up on the target, so its own request count decides.
        done = re.findall(r"Requests: (\d+)/(\d+)", log)
        sent, planned = map(int, done[-1]) if done else (0, 0)
        problems = []
        if "Skipped" in log and "unresponsive" in log:
            problems.append("the target stopped answering and Nuclei skipped it")
        if not planned or sent < planned * .95:
            problems.append(f"only {sent} of {planned} requests were sent")
        if not out.is_file() and f"{container.MISSING} /tmp/out.jsonl" not in log:
            problems.append("the report is missing")
        failed = int(m[-1]) if (m := re.findall(r"Errors: (\d+)", log)) else 0
        if planned and failed > planned * .05:
            problems.append(f"{failed} of {planned} requests failed")
        rule = run.params.get("rule")
        if rule and not problems and not cases:
            cases.append(Case(f"{rule} not found again", True, {"rule": rule}, "console.log", finding={"rule": rule}))
        commit = (ROOT / "tools/nuclei/templates.commit").read_text().strip()[:12]
        return Outcome(cases, {"requests": sent, "request_errors": failed}, f"nuclei-templates@{commit}", checked=sent, broken="; ".join(problems))


def rated(score) -> tuple[str, str]:
    """The advisory has no word for the severity, so the CVSS score that OSV-Scanner read from it decides."""
    try:
        n = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN", "The advisory gives no severity. Read it before you decide"
    return next((w for low, w in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM")) if n >= low), "LOW"), f"CVSS score {n:g} in the advisory"


class Osv(Boxed):
    name, title, version = "osv", "OSV-Scanner", "2.8.1"
    target_kind = "code"
    image = "ghcr.io/google/osv-scanner@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612"
    DB = {"PyPI": ("requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "pylock.toml"), "npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")}

    def health(self):
        if not (settings.tools_dir / "osv/db/osv-scalibr").is_dir():
            return Health(False, message="Run scripts/install_tools.sh osv")
        return super().health()

    def command(self, run, target, workdir):
        folder = source_folder(target)
        files = list_files(folder)
        # Only the needed parts of the database are copied. The scan has no network, so nothing about the code leaves the machine.
        for eco, names in self.DB.items():
            if any(Path(f).name in names for f in files):
                (workdir / "db/osv-scalibr" / eco).mkdir(parents=True)
                shutil.copy(settings.tools_dir / f"osv/db/osv-scalibr/{eco}/all.zip", workdir / "db/osv-scalibr" / eco)
        (workdir / "db").mkdir(exist_ok=True)
        zips = [settings.tools_dir / f"osv/db/osv-scalibr/{p.name}/all.zip" for p in (workdir / "db").glob("osv-scalibr/*")]
        day = time.strftime("%Y-%m-%d", time.gmtime(min((z.stat().st_mtime for z in zips), default=0))) if zips else "none"
        ignores = sorted(f for f in files if Path(f).name == "osv-scanner.toml")
        (workdir / "meta.json").write_text(json.dumps({"files": sorted(files), "db": day, "ignores": ignores}))
        (workdir / "osv.toml").write_text("")  # used instead of the target's own file, which could switch results off
        return self.boxed_command(run, workdir, ["scan", "source", "--offline", "--config", "/tmp/osv.toml", "--format", "json", "--output-file", "/tmp/out.json", "--recursive", "/src"],
                                  [[str(folder), "/src"], ["db", "/db"], ["osv.toml", "/tmp/osv.toml"]], [["/tmp/out.json", "osv.json"]], "none", ok_codes=(0, 1, 128),
                                  env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db"})

    def files(self, workdir):
        return [workdir / "osv.json"]

    def collect(self, run, workdir):
        meta, log, cases, scanned = json.loads((workdir / "meta.json").read_text()), console(workdir), [], set()
        # One line for each file it read, also when nothing was found in it.
        packages = 0
        for file, n in re.findall(r"^Scanned /src/(.+?) file and found (\d+) package", log, re.M):
            scanned.add(file)
            packages += int(n)
        data = json.loads((workdir / "osv.json").read_text("utf-8")) if (workdir / "osv.json").is_file() else {"results": []}
        for res in data.get("results") or []:
            file = res["source"]["path"].removeprefix("/src/")
            for p in res["packages"]:
                pkg, version, by_id = p["package"]["name"], p["package"]["version"], {v["id"]: v for v in p["vulnerabilities"]}
                for g in p["groups"]:
                    names = sorted({*g["ids"], *g.get("aliases", [])})
                    cve = next((n for n in names if n.startswith("CVE-")), names[0])
                    about = [by_id[i] for i in g["ids"] if i in by_id]
                    level = next((s for v in about if (s := (v.get("database_specific") or {}).get("severity"))), "UNKNOWN")
                    title = next((v["summary"] for v in about if v.get("summary")), cve)
                    more = intel.lookup(cve) if cve.startswith("CVE-") else {}
                    level, why = {"MODERATE": "MEDIUM"}.get(level, level), f"Severity {level.lower()} in the advisory"
                    if any(n.startswith("MAL-") for n in names):
                        level, why = "CRITICAL", "The package itself is malicious. Remove it and replace every secret the machine held"
                    elif level == "UNKNOWN" or level not in LEVEL:
                        level, why = rated(g.get("max_severity"))
                    why += (". Listed in CISA KEV as exploited" if more.get("kev") else "")
                    cases.append(Case(f"{cve} {pkg}", False, {"package": pkg, "installed": version, "rule": cve, "message": title, "file": file, "severity": level, "names": names}, "osv.json",
                                      finding={"identity": ["dependency", pkg, cve], "rule": cve, "category": "dependency", "title": vuln_title(pkg, title),
                                               "severity": "critical" if more.get("kev") else LEVEL.get(level, "info"), "severity_reason": why, "location": f"{file}: {pkg} {version}",
                                               "refs": {"cve": cve if cve.startswith("CVE-") else None, "cwe": sorted({c for v in about for c in (v.get("database_specific") or {}).get("cwe_ids", [])}), **more}}))
        missing = "no offline version" in log or "could not load db" in log
        lost = scanned and not (workdir / "osv.json").is_file()
        return Outcome(cases, {"files": len(scanned), "packages": packages, **gaps(ignores=meta["ignores"])}, f"osv-db {meta['db']}", checked=packages, scanned=scanned,
                       present=set(meta["files"]), broken="the local vulnerability database is missing for one package type" if missing else "OSV-Scanner read files but its report is missing" if lost else "")
