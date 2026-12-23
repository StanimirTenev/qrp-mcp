"""Which engine reads the tree: qrpscan, the Rust core (crates/qrpscan-py), where it can; the
Python scan otherwise.

`qrpscan.scan_repo(path)` returns what `scan_directory(path)` returns, computed in Rust, for the
run it implements: the nist profile, no configuration file, no baseline, nothing to leave out
inside the tree. The level and the CBOM are applied to it in Python, as to the Python result.
Anything else -- another profile, a `.qrp.toml`, a baseline, an output file inside the tree, the
extension not installed, or one ported from another release -- runs the Python scan.
`QRP_ENGINE=python` forces the Python scan, for comparison.

The instrument block is qrp-mcp's own, so both engines name the same version and rules;
`coverage.instrument.engine` says which one ran ("python" or "qrpscan <version>").
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def _inside(p: Path, root: Path) -> bool:
    try:
        Path(p).expanduser().resolve().relative_to(root)
        return True
    except ValueError:
        return False


def rust_scan(repo_path: Path, profile: str, settings: Any, baseline_doc: Any,
              left_out: list[Path]) -> dict[str, Any] | None:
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
        return None                  # a port of another release: its rules are not these
    from .scan import _instrument_inputs
    result = qrpscan.scan_repo(str(repo_path))
    result["coverage"]["instrument"] = coverage.instrument(
        **_instrument_inputs(), engine=f"qrpscan {qrpscan.__version__}")
    return result
