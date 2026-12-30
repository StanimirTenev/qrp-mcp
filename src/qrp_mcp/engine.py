"""Which engine reads the tree: qrpscan, the Rust core (crates/qrpscan-py), where it can; the
Python scan otherwise.

`qrpscan.scan_repo(path)` returns what `scan_directory(path)` returns, computed in Rust, for the
run it implements: the nist profile, no configuration file, no baseline, nothing to leave out
inside the tree. The level and the CBOM are applied to it in Python, as to the Python result.
Anything else -- another profile, a `.qrp.toml`, a baseline, an output file inside the tree, the
extension not installed, or one ported from another release -- runs the Python scan.
`QRP_ENGINE=python` forces the Python scan, for comparison. Where the Rust core raises on a tree
(a panic included), the Python scan reads it instead, and `coverage.instrument.engine_fallback`
says which core failed and the type of what it raised.

The instrument block is qrp-mcp's own, so both engines name the same version and rules;
`coverage.instrument.engine` says which one ran ("python" or "qrpscan <version>").
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


class CoreFailed(Exception):
    """The Rust core raised (a panic included) on this tree. The scan runs again in Python,
    and `coverage.instrument.engine_fallback` carries `record`: which core failed, and the
    type of what it raised."""

    def __init__(self, record: dict[str, str]):
        super().__init__(record["error"])
        self.record = record


def _inside(p: Path, root: Path) -> bool:
    try:
        Path(p).expanduser().resolve().relative_to(root)
        return True
    except ValueError:
        return False


def rust_scan(repo_path: Path, profile: str, settings: Any, baseline_doc: Any,
              left_out: list[Path], symmetric: bool = False) -> dict[str, Any] | None:
    """The Rust core's result for this run, or None where the Python scan must run."""
    if os.environ.get("QRP_ENGINE", "").strip().lower() == "python":
        return None
    if profile != "nist" or settings or baseline_doc is not None:
        return None
    if any(_inside(p, repo_path) for p in left_out):
        return None
    try:
        import qrpscan
    except ImportError:
        return None
    from . import __version__, coverage
    if getattr(qrpscan, "PORT_OF", None) != f"qrp-mcp {__version__}":
        # A port of another release: its rules are not these. Said, or an upgrade of one package
        # alone loses the fast engine in silence.
        print(f"qrp-mcp: the installed qrpscan {getattr(qrpscan, '__version__', '?')} is of another release "
              f"than qrp-mcp {__version__} and is not used; upgrade both: pip install -U 'qrp-mcp[rust]'",
              file=sys.stderr)
        return None
    if symmetric and not getattr(qrpscan, "SYMMETRIC", False):
        return None                  # a core built without the module
    from .scan import _instrument_inputs
    try:
        # Said either way: the core's own default is True since 0.63.0.
        result = (qrpscan.scan_repo(str(repo_path), symmetric=symmetric)
                  if getattr(qrpscan, "SYMMETRIC", False) else qrpscan.scan_repo(str(repo_path)))
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except BaseException as exc:     # pyo3's PanicException is a BaseException, not an Exception
        # The type only: a panic's message can quote a line of the tree, which --level masks.
        print(f"qrp-mcp: qrpscan {qrpscan.__version__} failed on this tree ({type(exc).__name__}); "
              "reading it with the Python engine", file=sys.stderr)
        raise CoreFailed({"engine": f"qrpscan {qrpscan.__version__}",
                          "error": type(exc).__name__}) from exc
    result["coverage"]["instrument"] = coverage.instrument(
        **_instrument_inputs(), engine=f"qrpscan {qrpscan.__version__}")
    return result
