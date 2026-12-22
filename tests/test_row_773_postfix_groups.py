"""Row 773 (0.60.0; probe linkedin-postove/2026-12-11/brianc/proba): Postfix
`tls_eecdh_auto_curves = X25519 prime256v1` gave EC/X25519 in the evidence but no `tls_groups` row
("offered alone, without a post-quantum half"), and main.cf belonged to no ecosystem
(`ecosystems.not_attributed`).

The Postfix group settings, as postconf(5) names them (postfix.org/postconf.5.html, read
22.12.2026): `tls_eecdh_auto_curves` (curves, and from 3.10 KEMs) and `tls_ffdhe_auto_groups`
(FFDHE groups, TLS 1.3, 3.8+). Their classical groups are offered alone like nginx's; a hybrid
(X25519MLKEM768) is not; a group struck out with `-` is not offered. main.cf and master.cf, and a
`postfix/` directory, are the ecosystem Postfix.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path: Path, text: str, name: str = "postfix/main.cf") -> dict:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _alone(result: dict) -> set[str]:
    return {g["group"] for g in result["evidence"]["tls_groups"] if g.get("offered") == "alone"}


@pytest.mark.parametrize("line,groups", [
    ("tls_eecdh_auto_curves = X25519 prime256v1", {"X25519", "prime256v1"}),
    ("tls_eecdh_auto_curves = x25519, secp384r1", {"x25519", "secp384r1"}),
    ("tls_eecdh_auto_curves = X25519MLKEM768 X25519", {"X25519"}),
    ("tls_ffdhe_auto_groups = ffdhe2048 ffdhe3072", {"ffdhe2048", "ffdhe3072"}),
])
def test_row_773_postfix_groups_offered_alone(tmp_path, line, groups):
    assert _alone(_scan(tmp_path, f"smtpd_tls_security_level = may\n{line}\n")) == groups


def test_row_773_postfix_is_an_ecosystem(tmp_path):
    result = _scan(tmp_path, "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519 prime256v1\n",
                   name="etc/main.cf")
    assert "etc/main.cf" not in result["ecosystems"]["not_attributed"]["paths"]
