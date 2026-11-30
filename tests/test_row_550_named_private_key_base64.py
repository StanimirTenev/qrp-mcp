"""Row 550 (Dong's ECH bench ech-bench-0.1, 24.11.2026; probe on 0.52.2): `keys/ech-keys.json` holds
three `"private_key_b64": "<44 base64 characters>"` -- X25519 private keys of ECH configs -- and none
was an embedded key; from 0.53.0 the file stood only in `ecosystems.not_attributed`.

A value in JSON or YAML under a name that says private key (`private_key`, `privateKey`, `privkey`,
`private_key_b64`, `private-key-base64`, ...) that decodes from base64 to 16 bytes or more is now an
`embedded_keys` row of type "private key in base64 under a name". Its family is read where the bytes
are a DER private key, or where a field beside it names one (`kem`, `alg`, `algorithm`, `curve`,
`crv`, `kty`, `key_type`, `type`); otherwise no family is named (`key_unread: family_not_named`,
`key_bytes`) -- 32 raw bytes are as much X25519 as Ed25519 or an EC scalar. The value is never quoted: the row has no excerpt.
"""

from __future__ import annotations

import base64
import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qrp_mcp.scan import scan_directory
from qrp_mcp.server import main

RAW = base64.b64encode(os.urandom(32)).decode()


def _keys(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    rows = scan_directory(tmp_path)["evidence"]["embedded_keys"]
    return [r for r in rows if r["path"] == name]


def test_the_ech_bench_file(tmp_path):
    doc = {"A": {"config_id": 1, "private_key_b64": RAW, "public_key_b64": RAW, "note": "x"},
           "B": {"config_id": 2, "private_key_b64": RAW}}
    rows = _keys(tmp_path, "ech-keys.json", json.dumps(doc, indent=2))
    assert [r["line"] for r in rows] == [4, 10], rows
    for r in rows:
        assert r["type"] == "private key in base64 under a name"
        assert "key_algorithm" not in r and r["key_unread"] == "family_not_named"
        assert r["key_bytes"] == 32
        assert RAW not in json.dumps(r) and "excerpt" not in r


@pytest.mark.parametrize("name", ["private_key", "privateKey", "privkey", "private_key_b64",
                                  "private-key-base64", "PrivateKey", "server_private_key"])
def test_each_name(tmp_path, name):
    rows = _keys(tmp_path, "k.json", json.dumps({name: RAW}, indent=1))
    assert len(rows) == 1 and rows[0]["line"] == 2, rows


def test_a_field_beside_it_names_the_family(tmp_path):
    rows = _keys(tmp_path, "k.json", json.dumps({"kem": "X25519", "private_key_b64": RAW}, indent=1))
    assert rows and rows[0]["key_algorithm"] == "X25519", rows
    rows = _keys(tmp_path, "k.yaml", f"server:\n  curve: Ed25519\n  private_key: {RAW}\n")
    assert rows and rows[0]["key_algorithm"] == "Ed25519" and rows[0]["line"] == 3, rows


def test_a_der_key_is_read(tmp_path):
    der = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    rows = _keys(tmp_path, "k.yaml", f"signer:\n  private_key_b64: {base64.b64encode(der).decode()}\n")
    assert rows and rows[0]["key_algorithm"] == "EC" and rows[0]["key_size"] == 256, rows


@pytest.mark.parametrize("text", [
    json.dumps({"public_key_b64": RAW}),
    json.dumps({"private_key_b64": "c2hvcnQ="}),                 # 5 bytes
    json.dumps({"private_key_path": "/etc/keys/k.pem"}),
    json.dumps({"private_key": "${PRIVATE_KEY}"}),
    json.dumps({"secret_key": RAW}),
])
def test_not_a_key(tmp_path, text):
    assert _keys(tmp_path, "k.json", text) == []


def test_through_the_command_line_at_every_level(tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "ech-keys.json").write_text(json.dumps({"private_key_b64": RAW}))
    for level in ("full", "masked"):
        out = tmp_path / f"{level}.json"
        with pytest.raises(SystemExit):
            main(["scan", str(tree), "--no-config", "--level", level, "--out", str(out)])
        text = out.read_text()
        assert RAW not in text
        if level == "full":
            assert json.loads(text)["evidence"]["embedded_keys"][0]["line"] == 1


def test_a_hex_value_is_read_as_hex(tmp_path):
    # bitcoin's BIP 352 / BIP 341 test vectors: `"private_key": "eadc7816..."`, 32 bytes in hex.
    hexkey = os.urandom(32).hex()
    rows = _keys(tmp_path, "vectors.json", json.dumps({"given": {"private_key": hexkey}}, indent=1))
    assert rows and rows[0]["type"] == "private key in hex under a name", rows
    assert rows[0]["key_bytes"] == 32 and hexkey not in json.dumps(rows)


@pytest.mark.parametrize("name, text", [
    ("k.json", '{"private_key": "/run/secrets/app_signing_key"}\n'),
    ("k.yaml", "ssl_private_key: /etc/ssl/private/ssl-cert-snakeoil\n"),
    ("k2.yaml", "private_key: my-service-account-key-name\n"),
])
def test_a_path_or_identifier_is_not_a_key(tmp_path, name, text):
    # Neither DER, nor a raw key's length (32, 48, 56, 57, 64, 66 bytes), nor a family beside it.
    assert _keys(tmp_path, name, text) == []


def test_the_field_name_is_masked_below_full(tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "k.json").write_text(json.dumps({"zzcorp_private_key_b64": RAW}))
    from qrp_mcp.server import export_cbom, scan_repo
    assert "zzcorp" in json.dumps(scan_repo(str(tree), level="full"))
    for text in (json.dumps(scan_repo(str(tree))), json.dumps(export_cbom(str(tree)))):
        assert "zzcorp" not in text and RAW not in text
