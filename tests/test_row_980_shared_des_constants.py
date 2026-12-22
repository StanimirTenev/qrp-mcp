"""Row 980 (0.60.0): Go 3DES code (`des.NewTripleDESCipher(...)` with `des.BlockSize`, BF-CBOM
micro/go/main.go:117-123) also gave single DES, call/high, on every `des.BlockSize` line. Go's
crypto/des holds both ciphers, and `des.BlockSize` / `des.KeySizeError` are the package's, not
single DES's; so is RustCrypto des's `WeakKeyError` (the crate holds Des and the Tdes* ciphers).

In a file that constructs triple DES (`des.NewTripleDESCipher`, `des::TdesEde3`, ...) and never
single DES (`des.NewCipher`, `des::Des`), the shared names are not DES. Control: beside
`des.NewCipher` they still are.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

_GO_3DES = """package main

import (
\t"crypto/cipher"
\t"crypto/des"
)

func main() {
\tblock, _ := des.NewTripleDESCipher(make([]byte, 24))
\tmode := cipher.NewCBCEncrypter(block, make([]byte, des.BlockSize))
\tct := make([]byte, des.BlockSize)
\tmode.CryptBlocks(ct, make([]byte, des.BlockSize))
\tvar _ des.KeySizeError
}
"""


def _rows(tmp_path: Path, files: dict[str, str], family: str) -> list[dict]:
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return [e for e in scan_directory(tmp_path)["evidence"]["source_code"]
            if e["algorithm"] == family and e.get("evidence_kind") not in ("comment", "identifier")]


def test_row_980_go_triple_des_is_not_single_des(tmp_path):
    assert _rows(tmp_path, {"main.go": _GO_3DES}, "DES") == []


def test_row_980_go_triple_des_still_3des(tmp_path):
    assert _rows(tmp_path, {"main.go": _GO_3DES}, "3DES")


def test_row_980_rust_tdes_weak_key_error_is_not_single_des(tmp_path):
    text = ("use des::{TdesEde3, WeakKeyError};\nfn f() -> Result<(), des::WeakKeyError> {\n"
            "    let c = des::TdesEde3::new_from_slice(&k);\n    Ok(())\n}\n")
    assert _rows(tmp_path, {"lib.rs": text}, "DES") == []


@pytest.mark.parametrize("files", [
    {"main.go": _GO_3DES.replace("des.NewTripleDESCipher(make([]byte, 24))", "des.NewCipher(make([]byte, 8))")},
    {"lib.rs": "fn f() { let c = des::Des::new_from_slice(&k); let e: des::WeakKeyError; }\n"},
])
def test_row_980_control_single_des_stays(tmp_path, files):
    assert _rows(tmp_path, files, "DES")
