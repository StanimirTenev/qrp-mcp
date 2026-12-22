"""Row 978 (0.60.0): `String certPath = "config/certs/ca_ecdsa.pem";` (BF-CBOM micro, the cert-path
decoy: Java:156, Python:120, Go:189; the file is not in the tree) gave ECDSA as a declaration,
medium, and an occurrence in the CBOM. The only thing that names ECDSA is a file's name inside a
string; the code neither builds nor loads an ECDSA key by it.

In source code, a string literal that is only a path to a key or certificate file (`.pem`, `.crt`,
`.cer`, `.der`, `.key`, `.p12`, `.pfx`, `.jks`, `.pub`, `.csr`, `.p8`, `.pk8`) names its family and
does not use it: the row is named-not-used (`not_a_use_rule: file_name_in_a_string`), as a
sentence in a string already is. Controls: rows 491 and 501 -- a TLS or build setting that loads
the file by name (nginx `ssl_certificate .../mldsa65_srv.crt`, `CONFIG_BOOT_SIGNATURE_KEY_FILE=
"root-ec-p256.pem"`) is a configuration, not source code, and keeps its finding; and a literal
that is not only a path (`"openssl ecparam -name prime256v1 -out ec.pem"`) is not touched.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _rows(tmp_path: Path, name: str, text: str) -> list[dict]:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)["evidence"]["source_code"]


def _uses(rows: list[dict]) -> list[dict]:
    return [e for e in rows if e.get("evidence_kind") not in ("comment", "ban", "identifier")]


@pytest.mark.parametrize("name,text", [
    ("Demo.java", 'class Demo {\n    void b() {\n        String certPath = "config/certs/ca_ecdsa.pem";\n    }\n}\n'),
    ("demo.py", 'CERT_PATH = "config/certs/ca_ecdsa.pem"\n'),
    ("main.go", 'package main\n\nfunc b() {\n\tcertPath := "config/certs/ca_ecdsa.pem"\n\t_ = certPath\n}\n'),
    ("demo.js", "const keyFile = 'keys/rsa_private.key';\n"),
    ("demo.cs", 'class D { string p = @"C:\\\\certs\\\\server-ecdsa.pfx"; }\n'),
    ("demo.rb", "store = 'certs/ecdsa_root.crt'\n"),
    ("demo.c", 'static const char *path = "/etc/ssl/ed25519.pub";\n'),
])
def test_row_978_a_file_name_in_a_string_is_named_not_used(tmp_path, name, text):
    rows = _rows(tmp_path, name, text)
    assert _uses(rows) == []
    # Where the name is kept, it is kept as named-not-used (an RSA name with nothing else in the
    # file is not kept at all, as for a sentence).
    assert {e.get("not_a_use_rule") for e in rows} <= {"file_name_in_a_string"}


@pytest.mark.parametrize("ext", ["pem", "crt", "cer", "der", "key", "p12", "pfx", "jks", "pub", "csr",
                                 "p8", "pk8"])
def test_row_978_every_key_and_certificate_extension(tmp_path, ext):
    assert _uses(_rows(tmp_path, "a.py", f'P = "certs/ca_ecdsa.{ext}"\n')) == []


def test_row_978_control_a_command_line_in_a_string_stays(tmp_path):
    rows = _rows(tmp_path, "a.py", 'subprocess.run("openssl ecparam -name prime256v1 -out ec.pem", shell=True)\n')
    assert _uses(rows)


def test_row_978_control_a_call_beside_the_path_stays(tmp_path):
    text = ('from cryptography.hazmat.primitives.asymmetric import ec\n'
            'k = ec.generate_private_key(ec.SECP256R1())\nopen("ec_key.pem", "wb").write(b"")\n')
    assert any(e["line"] == 2 for e in _uses(_rows(tmp_path, "a.py", text)))


@pytest.mark.parametrize("name,text", [
    ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_certificate /etc/nginx/certs/ecdsa_p256.crt;\n}\n"),
    ("prj.conf", 'CONFIG_BOOT_SIGNATURE_KEY_FILE="root-ec-p256.pem"\n'),
])
def test_row_978_control_settings_that_load_the_file_keep_their_finding(tmp_path, name, text):
    assert _uses(_rows(tmp_path, name, text))
