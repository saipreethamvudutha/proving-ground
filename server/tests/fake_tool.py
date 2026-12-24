import json
import sys
from pathlib import Path
from pg.connectors.base import Case, Command, Connector, Health, Outcome

SCRIPTS = {
    "ok": "open('out.json','w').write('[true,true]')",
    "bad": "open('out.json','w').write('[true,false]')",
    "broken": "open('out.json','w').write('[true]')",
    "none": "open('out.json','w').write('[]')",
    "crash": "raise SystemExit(3)",
    "hang": "import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(120)']);"
            "print('CHILD',p.pid,flush=True);time.sleep(120)",
    "memory": "x=bytearray(400*1024*1024);import time;time.sleep(120)",
    "env": "import os,json;json.dump([not any('PG_DATABASE' in k or 'PASSWORD' in k for k in os.environ)],open('out.json','w'))",
}


class FakeTool(Connector):
    name = title = "fake"
    category = "eval"

    def __init__(self, installed=True):
        self.installed = installed

    def health(self):
        return Health(self.installed, "1.0", "" if self.installed else "run the installer")

    def command(self, run, target, workdir):
        return Command([sys.executable, "-c", SCRIPTS[run.params["mode"]]])

    def collect(self, run, workdir: Path):
        out = workdir / "out.json"
        return Outcome([Case(f"c{i}", ok, {}, out.name) for i, ok in enumerate(json.loads(out.read_text()))], [out],
                       broken="check threw" if run.params["mode"] == "broken" else "")
