"""Writes a suggestion for one finding: a newer version of a package by a fixed rule, everything else by the language model."""
import json

from ..config import ROOT, settings
from ..fixes import DRAFT, NoFix, read, sha, widened
from .base import Case, Outcome
from .sandboxed import Sandboxed
from .scanners import source_folder
from .schemathesis import Schemathesis

ASKED = ("file", "line", "message", "package", "installed", "fixed_in")


class FixDraft(Sandboxed):
    name = DRAFT
    title = "Suggested changes"
    version = "1.0"
    category = "security"
    target_kind = "code"
    pack = "schemathesis"  # any image with Python will do
    internal = True  # started from a finding, never from the list of tools

    @property
    def image(self) -> str:
        return Schemathesis().image

    def command(self, run, target, workdir):
        job = {k: run.params[k] for k in ASKED if run.params.get(k)}
        if not job.get("file"):
            raise ValueError("a suggestion starts from a finding")
        data = read(source_folder(target), job["file"])
        (workdir / "job.json").write_text(json.dumps(job | {"text": data.decode("utf-8"), "model": settings.model}), "utf-8")
        return self.sandboxed(run, workdir, ["python", "run.py"], ["draft.json"], [[str(ROOT / "tools/fix/run.py"), "run.py"], ["job.json", "job.json"]], model="" if job.get("package") else "judge")

    def files(self, workdir):
        return []  # the lines of the change are kept with the change and not as evidence, because evidence can not be deleted by hand

    def collect(self, run, workdir):
        job, draft = (json.loads((workdir / n).read_text("utf-8")) for n in ("job.json", "draft.json"))
        data = job["text"].encode("utf-8")
        try:
            first, last, new, why = int(draft["first"]), int(draft["last"]), str(draft["new"]), str(draft["why"])
            first, last, old, new = widened(data, first, last, new)
        except (NoFix, KeyError, ValueError, TypeError):
            return Outcome([], broken="the suggestion does not fit the file")
        out = Outcome([Case("A change was suggested", True, {"file": job["file"], "lines": f"{first} to {last}", "note": "A suggestion is no repair. Look at the finding for the change and its test"}, "console.log")])
        out.draft = {"file": job["file"], "first": first, "last": last, "old": old, "new": new, "why": why, "sha256": sha(data)}
        return out
