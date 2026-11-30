"""Row 634 (27.11.2026): `/etc/crypto-policies/config` has no extension and was skipped
(`files_skipped_by_type: {"(no extension)": 1}`): the distribution's system-wide policy was not read.

crypto-policies(7) (gitlab.com/redhat-crypto/fedora-crypto-policies, saved 30.11.2026), FILES:
`/etc/crypto-policies/config` "A file containing the name of the active crypto-policy set on the
system"; `/etc/crypto-policies/back-ends` "The individual cryptographical back-end configuration
files"; `local.d` "Additional configuration ... appended to the configuration from the policy back
end"; `policies` and `policies/modules` "Custom policy definition files", "Full policy definition
files have suffix `.pol`, subpolicy files have suffix `.pmod`". Each is read now, under a
`crypto-policies` directory only (a `.pol` elsewhere is a Windows registry policy, binary).

The `config` file gives a protocols row `basis: system_crypto_policy` with the policy and its
subpolicies as written (`DEFAULT:PQ` -> DEFAULT, [PQ]). What a policy allows is in its definition,
which is not expanded here: no family is claimed from a policy's name.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

ETC = "etc/crypto-policies"


def _scan(root: Path, rel: str, text: str) -> dict:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text)
    return scan_directory(root)


@pytest.mark.parametrize("rel, text", [
    (f"{ETC}/config", "DEFAULT:PQ\n"),
    (f"{ETC}/back-ends/opensslcnf.config", "CipherString = @SECLEVEL=2:kEECDH:kRSA\nGroups = X25519:secp256r1\n"),
    (f"{ETC}/local.d/gnutls-extra.config", "[overrides]\nsecure-sig = RSA-SHA256\n"),
    (f"{ETC}/policies/CORP.pol", "group = X25519 SECP256R1\nsign = ECDSA-SHA2-256 RSA-PSS-SHA2-256\n"),
    (f"{ETC}/policies/modules/NO-RSA.pmod", "sign = -RSA-PSS-SHA2-256\nmin_rsa_size = 3072\n"),
    ("usr/share/crypto-policies/policies/FUTURE.pol", "min_rsa_size = 3072\n"),
    (f"{ETC}/state/CURRENT.pol", "min_rsa_size = 2048\n"),
], ids=lambda v: str(v)[:40])
def test_each_file_is_read(tmp_path, rel, text):
    result = _scan(tmp_path, rel, text)
    assert rel in result["files_read"], result.get("files_skipped_by_type")


def test_the_policy_name_is_a_row(tmp_path):
    result = _scan(tmp_path, f"{ETC}/config", "# system policy\nDEFAULT:PQ\n")
    rows = [r for r in result["evidence"]["protocols"] if r.get("basis") == "system_crypto_policy"]
    assert [(r["line"], r["policy"], r["subpolicies"]) for r in rows] == [(2, "DEFAULT", ["PQ"])]
    assert result["detected_algorithms"] == []


def test_a_pol_elsewhere_is_not_claimed(tmp_path):
    result = _scan(tmp_path, "gpo/Registry.pol", "PReg\x01\x00\x00\x00")
    assert "gpo/Registry.pol" not in result["files_read"]


def test_a_config_elsewhere_is_not_claimed(tmp_path):
    result = _scan(tmp_path, "app/config", "DEFAULT\n")
    assert "app/config" not in result["files_read"]


def test_a_policy_name_is_masked_below_full(tmp_path):
    from qrp_mcp.server import export_cbom, scan_repo
    _scan(tmp_path, f"{ETC}/config", "ZZCORPPOLICY:ZZSUB\n")
    assert "ZZCORPPOLICY" in json.dumps(scan_repo(str(tmp_path), level="full"))
    for text in (json.dumps(scan_repo(str(tmp_path))), json.dumps(export_cbom(str(tmp_path)))):
        assert "ZZCORP" not in text and "ZZSUB" not in text
