"""The labelled exam (tests/exam) stops a regression, with both engines.

The exam command compares the scan of our own small cases with a stored baseline; here it runs with
each engine, and its own judgement is checked on a result made worse and better by hand."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

EXAM = Path(__file__).resolve().parent / "exam"


@pytest.fixture(scope="module")
def exam():
    spec = importlib.util.spec_from_file_location("qrp_exam", EXAM / "exam.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rust_or_skip():
    qrpscan = pytest.importorskip("qrpscan")
    from qrp_mcp import __version__
    if qrpscan.PORT_OF != f"qrp-mcp {__version__}":
        pytest.skip("qrpscan is a port of another release")


@pytest.mark.parametrize("engine", ["python", "rust"])
def test_not_worse_than_the_baseline(exam, engine, capsys):
    if engine == "rust":
        _rust_or_skip()
    assert exam.run([engine]) == 0, capsys.readouterr().out


def test_every_label_points_at_a_line_that_exists(exam):
    labels = json.loads(exam.LABELS.read_text(encoding="utf-8"))
    for label in labels["find"] + labels["also"] + labels["quiet"]:
        path, _, line = label["at"].rpartition(":")
        lines = (exam.CASES / path).read_text(encoding="utf-8").splitlines()
        assert lines[int(line) - 1].strip(), label


def _found(labels):
    return {(x["at"], x["family"]): {x["role"]} for x in labels["find"]}


def test_what_is_worse_and_what_is_better(exam):
    labels = json.loads(exam.LABELS.read_text(encoding="utf-8"))
    full = exam.judge(_found(labels), labels)
    assert (full["missed"], full["false"]) == ([], [])
    assert exam.compare(full, full) == ([], [])
    # a use no longer found; a role read wrongly; a row on a quiet line; a label removed
    first, quiet = labels["find"][0], labels["quiet"][0]
    lost = _found(labels)
    del lost[(first["at"], first["family"])]
    other = {**_found(labels), (first["at"], first["family"]): {"undetermined"}}
    false = {**_found(labels), (quiet["at"], quiet["family"]): {"signature"}}
    fewer = copy.deepcopy(labels)
    fewer["find"].pop(0)
    for found, by in ((lost, labels), (other, labels), (false, labels), (lost, fewer)):
        result = exam.judge(found, by)
        assert exam.compare(result, full)[0], (found, result)
        assert not exam.compare(full, result)[0] or by is fewer
    # one miss repaired and another made: the totals are equal, and it is still worse
    second = labels["find"][1]
    swapped = _found(labels)
    del swapped[(second["at"], second["family"])]
    worse, better = exam.compare(exam.judge(swapped, labels), exam.judge(lost, labels))
    assert worse and better


def test_the_exit_code(exam, tmp_path, monkeypatch, capsys):
    labels = json.loads(exam.LABELS.read_text(encoding="utf-8"))
    whole = _found(labels)
    monkeypatch.setattr(exam, "rows", lambda engine: dict(whole))
    base = tmp_path / "baseline.json"
    assert exam.run(["python"], baseline=base) == 1            # no baseline is not a pass
    assert exam.run(["python"], update=True, baseline=base) == 0
    assert exam.run(["python"], baseline=base) == 0
    gone = whole.popitem()
    assert exam.run(["python"], baseline=base) == 1
    assert exam.run(["python"], update=True, baseline=base) == 0
    whole.update([gone])
    capsys.readouterr()
    assert exam.run(["python"], baseline=base) == 0
    assert "run with --update" in capsys.readouterr().out


def test_engines_that_disagree_fail(exam, tmp_path, monkeypatch):
    labels = json.loads(exam.LABELS.read_text(encoding="utf-8"))
    whole = _found(labels)
    base = tmp_path / "baseline.json"
    monkeypatch.setattr(exam, "rows", lambda engine: dict(whole))
    assert exam.run(["python", "rust"], update=True, baseline=base) == 0
    short = dict(list(whole.items())[1:])
    monkeypatch.setattr(exam, "rows", lambda engine: dict(whole if engine == "python" else short))
    assert exam.run(["python", "rust"], baseline=base) == 1
