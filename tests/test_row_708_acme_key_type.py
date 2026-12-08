"""Row 708 (06.12.2026; probe `linkedin-postove/2026-12-06/bastian/proba`, qrp-mcp 0.54.0): Traefik's
`keyType: EC384` in traefik.yml and `--certificatesresolvers.letsencrypt.acme.keytype=EC256` in
docker-compose gave 0 findings. The operation: the key type of the certificate an ACME client
requests, in Traefik (file, CLI flag, environment), lego, Caddy and certbot. Not done here: the
RSA4096 default of a Traefik resolver without keyType, and a Traefik ecosystem of its own."""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

CASES = [
    ("traefik.yml", "certificatesResolvers:\n  le:\n    acme:\n      keyType: EC384\n", "ECDSA", 384, "P-384"),
    ("traefik.toml", '[certificatesResolvers.le.acme]\n  keyType = "RSA4096"\n', "RSA", 4096, None),
    ("docker-compose.yml", "services:\n  traefik:\n    command:\n"
     "      - --certificatesresolvers.le.acme.keytype=EC256\n", "ECDSA", 256, "P-256"),
    (".env", "TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_KEYTYPE=RSA2048\n", "RSA", 2048, None),
    ("renew.sh", "lego --email a@b.c --domains x.org --key-type ec384 run\n", "ECDSA", 384, "P-384"),
    ("Caddyfile", "{\n\tkey_type p256\n}\n", "ECDSA", 256, "P-256"),
    ("Caddyfile", "{\n\tkey_type ed25519\n}\n", "Ed25519", None, None),
    ("issue.sh", "certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d x.org\n", "ECDSA", 384, "P-384"),
    ("cli.ini", "rsa-key-size = 4096\n", "RSA", 4096, None),
]


@pytest.mark.parametrize("name, body, family, size, curve", CASES,
                         ids=[f"{c[0]}-{c[2]}" for c in CASES])
def test_the_requested_key_type(tmp_path, name, body, family, size, curve):
    (tmp_path / name).write_text(body)
    ev = scan_directory(tmp_path)["evidence"]
    # Caddy's key_type was read before this row, by its own rule.
    rows = [r for r in ev["source_code"] + ev["iac"] if r["algorithm"] == family
            and (name == "Caddyfile" or r["description"].endswith("an ACME client requests"))]
    assert rows, ev["source_code"]
    if size:
        assert rows[0].get("key_size") == size, rows[0]
    assert rows[0].get("curve") == curve, rows[0]


def test_other_key_types_are_not_acme(tmp_path):
    (tmp_path / "a.yml").write_text("keyType: string\nkey_type: primary\n")
    assert not scan_directory(tmp_path)["evidence"]["source_code"]
