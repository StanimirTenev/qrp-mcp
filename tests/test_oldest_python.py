"""The package says Python 3.10. Before 3.12 a string inside an f-string cannot use the quotes of the f-string itself, and
such a line stops the whole program at import; a newer Python runs it without a word (0.63.0, found before the release)."""

from __future__ import annotations

import io
import sys
import tokenize
from pathlib import Path

import pytest

SOURCES = sorted((Path(__file__).resolve().parent.parent / "src").rglob("*.py"))


def reused_quotes(text: str) -> list[int]:
    lines, around = [], []
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        name = tokenize.tok_name[token.type]
        if name in ("FSTRING_START", "STRING"):
            quote = token.string.lstrip("rbfuRBFU")
            quote = quote[:3] if quote[:3] in ('"""', "'''") else quote[:1]
            if quote in around:
                lines.append(token.start[0])
        if name == "FSTRING_START":
            around.append(quote)
        elif name == "FSTRING_END":
            around.pop()
    return lines


@pytest.mark.skipif(sys.version_info < (3, 12), reason="an older Python refuses the file by itself")
def test_the_check_sees_the_fault():
    assert reused_quotes("""x = f"{f'{p['path']}'}"\n""") == [1]
    assert reused_quotes("""x = f"{p['path']}" + f'{p["path"]}'\n""") == []


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.name)
def test_every_file_is_read_by_the_oldest_python(path):
    text = path.read_text(encoding="utf-8")
    compile(text, str(path), "exec")
    if sys.version_info >= (3, 12):
        assert reused_quotes(text) == []
