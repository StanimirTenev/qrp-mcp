"""Row 736 (08.12.2026): the docstring of `_logical_lines` held `\\``, an invalid escape: Python 3.12+
printed a SyntaxWarning on the first compile, and under `-W error::SyntaxWarning` it was a
SyntaxError. Every module of the package must compile with that warning as an error."""

from __future__ import annotations

import pathlib
import warnings

import qrp_mcp


def test_row_736_every_module_compiles_without_a_syntax_warning():
    for path in sorted(pathlib.Path(qrp_mcp.__file__).parent.glob("*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
