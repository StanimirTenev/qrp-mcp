"""Row 513 (the qrp-dora 0.15.0 agent, 16.11.2026; reproduced in the 0.55 triage under `--level
masked`): `signing_key.path` -- a KMS URI, a key path outside the tree -- stood in the clear while
the excerpt of the same row was masked. The line was masked, not the field cut from it. The same
held for `recipient_key.path` and for a place's `read_from` (`os.environ.get("JWT_ALG", "ES256")`)
and `setting` (the variable's name).

Below `full` each is now masked as a line is, on all three exits (scan --out, the scan_repo tool,
the CBOM). Kept: a key path that is a file read in the tree (`in_tree: true`), as every row keeps its
path; and the scanner's own words -- a remote_signing / remote_timestamp `read_from` ("AWS KMS
(boto3 kms.sign)"), a go_setting's, a certificate_reference's `setting` (the attribute name).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp.server import export_cbom, main, scan_repo

TREE = {
    "ci/release.sh": "cosign sign-blob --key awskms:///alias/release-signing artifact.tar.gz\n"
                     "gpg --batch --encrypt --recipient-file /etc/partners/acme-backup.pub dump.sql\n",
    "app/jwtcfg.py": 'import os\nALG = os.environ.get("JWT_SECRET_ALG", "ES256")\n',
    "infra/main.tf": 'resource "aws_lb_listener" "h" {\n  certificate_arn = var.vendor_issued_cert_arn\n}\n',
}
SECRETS = ("release-signing", "acme-backup", "JWT_SECRET_ALG", "vendor_issued_cert_arn")


def _tree(root: Path) -> Path:
    for rel, text in TREE.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


@pytest.mark.parametrize("level", ["masked", "trimmed"])
def test_no_exit_carries_them(tmp_path, level):
    tree = _tree(tmp_path / "t")
    out = tmp_path / "r.json"
    with pytest.raises(SystemExit):
        main(["scan", str(tree), "--no-config", "--level", level, "--out", str(out)])
    texts = {"scan --out": out.read_text(),
             "scan_repo": json.dumps(scan_repo(str(tree), level=level)),
             "export_cbom": json.dumps(export_cbom(str(tree), level=level))}
    for exit_, text in texts.items():
        for secret in SECRETS:
            assert secret not in text, (exit_, secret)


def test_full_keeps_them_and_the_scanners_words_stay(tmp_path):
    tree = _tree(tmp_path / "t")
    full = json.dumps(scan_repo(str(tree), level="full"))
    assert all(secret in full for secret in SECRETS)
    masked = scan_repo(str(tree), level="masked")
    places = masked["chosen_outside_files"]["places"]
    cert = next(p for p in places if p.get("kind") == "certificate_reference")
    assert cert["setting"] == "certificate_arn"


def test_a_key_read_in_the_tree_keeps_its_path(tmp_path):
    tree = tmp_path / "t"
    (tree / "keys").mkdir(parents=True)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    (tree / "keys" / "team_rsa.pem").write_bytes(rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tree / "sign.sh").write_text("openssl pkeyutl -sign -inkey keys/team_rsa.pem -in d -out s\n")
    steps = scan_repo(str(tree), level="masked")["evidence"]["ci_pipeline"]
    keys = [s["signing_key"] for s in steps if s.get("signing_key")]
    assert keys and keys[0]["path"] == "keys/team_rsa.pem" and keys[0]["in_tree"]
