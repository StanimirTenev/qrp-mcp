"""W18 (0.63.0): a minified file is one line of a megabyte. What is asked of a line is asked of all of it, so
nothing may read the line again for each number or name on it, nor try rules whose words it does not hold."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from qrp_mcp import detectors

FIXTURE = Path(__file__).resolve().parents[1] / "crates/qrpscan/tests/fixtures/w18_folds.json"
_PIECES = ["0x400", "0x", "0xZ", "1 << 10", "2*1024", "2 * 1024", "3*", "*", "<<", "1024", "65537", " ", "  ", "\t", "a", ".", "_", "$", "/", "//",
           "/*", "+", "-", "|", "\u00e9", "0X800", "1<<100", "123456 << 3", "99999*99999*99999", "(", ")", "rsa:2048", "bits=", "1 <<1", "1<< 11"]


def folds() -> list[list[str]]:
    pick = random.Random(18)
    lines = sorted({"".join(pick.choice(_PIECES) for _ in range(pick.randint(1, 7))) for _ in range(900)})
    return [[line, detectors.fold_sizes(line), detectors.fold_sizes(line, every=True)] for line in lines]


def test_the_rust_fixture_holds_todays_answers():
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == folds()


@pytest.mark.parametrize("line, folded", [("a = 1 << 11", "a = 2048"), ("a = 1 << 11 + 1", "a = 1 << 11 + 1"), ("a = 2 -   1 << 11", "a = 2 -   1 << 11"),
                                          ("a = 0x400 // b", "a = 1024 // b"), ("1024 * 2", "2048"), ("1024 * 2 ** 3", "1024 * 2 ** 3")])
def test_what_stands_beside_a_number_counts_past_the_blanks(line, folded):
    assert detectors.fold_sizes(line) == folded


def test_a_line_of_many_numbers_is_folded_in_one_reading():
    line = "a=0x400;" * 100_000
    start = time.perf_counter()
    assert detectors.fold_sizes(line) == "a=1024;" * 100_000
    assert time.perf_counter() - start < 8


def _tried(monkeypatch, tmp_path, text: str) -> list[int]:
    asked: list[int] = []
    real = detectors._candidate_patterns
    monkeypatch.setattr(detectors, "_candidate_patterns", lambda *a, **k: asked.append(len(found := list(real(*a, **k)))) or found)
    path = tmp_path / "a.js"
    path.write_text(text, encoding="utf-8")
    detectors.scan_source_file(path, "a.js")
    return asked


def test_a_character_that_is_not_ascii_does_not_bring_every_rule(monkeypatch, tmp_path):
    assert max(_tried(monkeypatch, tmp_path, "var a = '\u00e9 \u65e5\u672c \U0001f511';\n")) < 5


@pytest.mark.parametrize("letter", "\u0130\u0131\u017f\u212a")
def test_a_character_that_is_an_ascii_letter_in_another_case_does(monkeypatch, tmp_path, letter):
    assert max(_tried(monkeypatch, tmp_path, f"var a = '{letter}';\n")) == len(detectors._FILTERED_PATTERNS)


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(folds(), indent=0) + "\n", encoding="utf-8", newline="\n")
