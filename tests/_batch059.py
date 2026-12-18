"""Shared by the batch 0.59.0 tests (P1, 18.12.2026; plan: kritichna-infrastruktura/partida/PARTIDA.md §4).

Every test of the batch carries the marker `batch059`, so P2-P4 run them with `pytest -m batch059`.

* `fails_until(row)`: the test fails on 0.58.0 for the reason in its assertion message. It is a
  strict xfail that only an AssertionError satisfies, so the suite stays green, an error of another
  kind (an import, a KeyError) still fails, and the run that fixes the row turns it into an XPASS
  that fails the suite until the marker is taken off. `pytest -m batch059 --runxfail` shows the
  assertion messages.
* `must_not_flip`: a positive control that passes on 0.58.0 and must still pass after the fix.

The fixture strings are ours (kritichna-infrastruktura/razuznavane-iot-2/proba/fixture and the rows'
own spellings); no code of cryptoauthlib, nRF or any other vendor library is copied. Each fixture
carries the RSA control of the probes.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

batch059 = pytest.mark.batch059
must_not_flip = pytest.mark.batch059

CONTROL = ("kontrola/Kontrola.java",
           "import java.security.KeyPairGenerator;\n"
           "public class Kontrola { static void k() throws Exception { KeyPairGenerator g = "
           "KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); g.generateKeyPair(); } }\n")


def fails_until(row: str):
    return pytest.mark.xfail(strict=True, raises=AssertionError,
                             reason=f"row {row}: fails on qrp-mcp 0.58.0; batch 0.59.0 fixes it")


def scan(tmp_path, files: dict[str, str], control: bool = True) -> dict:
    if control:
        files = {CONTROL[0]: CONTROL[1], **files}
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    result = scan_directory(tmp_path)
    assert any(e["path"] == CONTROL[0] and e["algorithm"] == "RSA" and e.get("key_size") == 2048
               for e in result["evidence"]["source_code"]) or not control, "the RSA control is lost"
    return result


def rows(result: dict) -> list[dict]:
    """Every evidence row of every list, with the list's name under `_list`."""
    out = []
    for name, items in result["evidence"].items():
        if isinstance(items, list):
            out += [{**e, "_list": name} for e in items if isinstance(e, dict)]
    return out


def at(result: dict, path: str, line: int) -> list[dict]:
    return [e for e in rows(result) if e.get("path") == path and e.get("line") == line]


def show(items) -> str:
    return "; ".join(f"{e.get('_list')}:{e.get('path')}:{e.get('line')} {e.get('algorithm')} "
                     f"{e.get('evidence_kind') or e.get('command_type')}" for e in items) or "no row"
