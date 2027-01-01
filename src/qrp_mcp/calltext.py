"""The calls of a C or JavaScript file read as calls, however they are laid out over lines.

`views` gives the text twice, character for character in the same places: `code` without comments,
and `bare` also without what the strings hold. A call is looked for in `bare`, so a name inside a
message is none, and its arguments are read from `code`."""

from __future__ import annotations

import re

from . import literals

_C = re.compile(r'"(?:\\.|[^"\\\n])*"|' r"'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*[\s\S]*?\*/")
_JS = re.compile(r'"(?:\\.|[^"\\\n])*"|' r"'(?:\\.|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/")
_INK = re.compile(r"[^\n]")
_LONGEST = 4000


def views(text: str, js: bool = False) -> tuple[str, str]:
    code, bare, at = [], [], 0
    ext = ".js" if js else ".cpp"
    text = literals.plain(text, ext) if js else text
    for start, end in literals.tokens(text, ext, _JS if js else _C):
        found, empty = text[start:end], _INK.sub(" ", text[start:end])
        between = text[at:start]
        at = end
        comment = found[0] == "/"
        code += [between, empty if comment else found]
        bare += [between, empty if comment else found[0] + empty[1:-1] + found[-1]]
    return "".join([*code, text[at:]]), "".join([*bare, text[at:]])


def closes(bare: str, opened: int) -> int | None:
    """Where the parenthesis opened at `opened` closes."""
    depth = 0
    for i in range(opened, min(len(bare), opened + _LONGEST)):
        depth += {"(": 1, ")": -1}.get(bare[i], 0)
        if not depth:
            return i
    return None
