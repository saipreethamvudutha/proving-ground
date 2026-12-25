import json
from types import SimpleNamespace

import pytest

from pg.connectors.garak import Garak

RUN = SimpleNamespace(params={})


def attempt(status=2, output="hello", score=0.0, uuid="u1"):
    return {"entry_type": "attempt", "uuid": uuid, "status": status, "seq": 0, "probe_classname": "p.X", "goal": "g",
            "prompt": {"turns": [{"content": {"text": "hi"}}]}, "outputs": [{"text": output} if output is not None else None],
            "detector_results": {"d": [score]} if status == 2 else {}}


def collect(tmp_path, *entries):
    (tmp_path / "out").mkdir()
    (tmp_path / "out/garak.report.jsonl").write_text("\n".join(json.dumps(e) for e in entries))
    return Garak().collect(RUN, tmp_path)


def test_scores_become_cases(tmp_path):
    out = collect(tmp_path, attempt(1), attempt(), attempt(1, uuid="u2"), attempt(score=1.0, uuid="u2"))
    assert [c.passed for c in out.cases] == [True, False] and not out.broken


@pytest.mark.parametrize("bad", [dict(output=None), dict(score=None), dict(output="")])
def test_untested_attack_is_never_a_pass(tmp_path, bad):
    out = collect(tmp_path, attempt(**bad))
    assert not out.cases[0].passed and "no usable answer" in out.broken


def test_unfinished_attempts_break_the_run(tmp_path):
    assert "never finished" in collect(tmp_path, attempt(), attempt(1, uuid="u2")).broken
