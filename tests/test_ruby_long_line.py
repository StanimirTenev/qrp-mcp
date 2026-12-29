"""A long run of word characters in a Ruby file: `rubypkey._unique_calls` reads a call from its dot
back, and finds what the one pattern it replaces found."""

from __future__ import annotations

import random
import re

from qrp_mcp import rubypkey


def test_the_calls_are_those_of_the_old_pattern():
    old = re.compile(rf"([\w)\]?!@]*)\s*&?\.\s*({'|'.join(rubypkey._UNIQUE)})[ \t]*[(\w@\"']")
    pieces = ["a", "x1", "?", "!", "@", ".", "&", "  ", "\n", "\t", "(", ")", "]", '"', "é", "\x1c", "=", "_", "self.",
              "sign_pss", ".sign_pss(", "dh_compute_key ", ". syssign y", '&.verify_pss"']
    pick = random.Random(5)
    seen = 0
    for _ in range(20_000):
        text = "".join(pick.choice(pieces) for _ in range(pick.randint(1, 14)))
        found = [(m.group(1), m.group(2), m.start(2)) for m in old.finditer(text)]
        assert list(rubypkey._unique_calls(text)) == found, text
        seen += len(found)
    assert seen > 1_000


def test_a_call_after_a_long_run_is_found():
    # 20 000 characters took 17 s; the old pattern would need half an hour for these.
    run = "a" * 200_000
    assert [(b, m) for b, m, _ in rubypkey._unique_calls(f"{run}\n{run}.sign_pss(x)")] == [(run, "sign_pss")]
