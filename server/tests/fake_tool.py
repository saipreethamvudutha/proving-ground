import json
import sys
import time
from pathlib import Path
from pg.connectors.base import Case, Command, Connector, Health, Outcome

SCRIPTS = {
    "ok": "open('out.json','w').write('[true,true]')",
    "bad": "open('out.json','w').write('[true,false]')",
    "churn": "import os,time;end=time.time()+2\nwhile time.time()<end:\n for i in range(50): open(f't{i}','w').close()\n"
             " for i in range(50): os.remove(f't{i}')\nopen('out.json','w').write('[true]')",
    "vuln": "open('out.json','w').write('[false]')",
    "moved": "open('out.json','w').write('[false]')",
    "elsewhere": "open('out.json','w').write('[true]')",
    "clean": "open('out.json','w').write('[]')",
    "broken": "open('out.json','w').write('[true]')",
    "none": "open('out.json','w').write('[]')",
    "crash": "raise SystemExit(3)",
    "hang": "import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(120)']);"
            "print('CHILD',p.pid,flush=True);time.sleep(120)",
    "memory": "x=bytearray(400*1024*1024);import time;time.sleep(120)",
    "orphan": "import subprocess,sys;c=\"import subprocess,sys;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
              "print('ORPHAN',p.pid,flush=True)\";subprocess.run([sys.executable,'-c',c]);open('out.json','w').write('[true]');"
              "import time;time.sleep(float(sys.argv[1]) if len(sys.argv)>1 else 1)",
    "garbage": "open('out.json','w').write('{not json')",
    "hostile": "print('a'+chr(0)+'b',flush=True);import time;time.sleep(.5);open('out.json','w').write('[true]')",
    "partial": "open('out.json','w').write('[true]');raise SystemExit(3)",
    "slow": "open('out.json','w').write('[true]')",
    "env": "import os,json;json.dump([not any('PG_DATABASE' in k or 'PASSWORD' in k for k in os.environ)],open('out.json','w'))",
}


class FakeTool(Connector):
    name = title = "fake"
    category = "eval"
    target_kind = "fake"
    uses_model = False

    def __init__(self, installed=True):
        self.installed = installed

    def health(self):
        return Health(self.installed, "1.0", "" if self.installed else "run the installer")

    def command(self, run, target, workdir):
        return Command([sys.executable, "-c", SCRIPTS[run.params["mode"]]])

    def files(self, workdir: Path):
        return [workdir / "out.json"]

    def collect(self, run, workdir: Path):
        out = workdir / "out.json"
        if run.params["mode"] == "slow":
            time.sleep(4)
        detail = {"text": "a\x00b\ud800", "n": float("nan")} if run.params["mode"] == "hostile" else {}
        info = {"identity": ["code", "a.py", 3, "CWE-89"], "rule": "sqli", "category": "code", "title": "SQL injection",
                "severity": run.params.get("severity", "high"), "location": "a.py:3", "refs": run.params.get("refs", {})} if run.params["mode"] in ("vuln", "ok") else None
        if run.params["mode"] == "moved":
            info = {"identity": ["code", "a.py", "other line", "CWE-89"], "rule": "sqli", "category": "code", "title": "SQL injection", "severity": "high", "location": "a.py:9"}
        return Outcome([Case(f"c{i}", ok, detail, out.name, finding=info) for i, ok in enumerate(json.loads(out.read_text()))],
                       checked=5 if run.params["mode"] in ("clean", "moved") else 0,
                       scanned={"a.py"} if run.params["mode"] in ("clean", "moved") else {"b.py"} if run.params["mode"] == "elsewhere" else set(),
                       present={"a.py", "b.py"} if run.params["mode"] in ("clean", "moved", "elsewhere") else None,
                       broken="check threw" if run.params["mode"] == "broken" else "")
