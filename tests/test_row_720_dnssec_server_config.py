"""Row 720 (07.12.2026; probe `linkedin-postove/2026-12-07/fernandes/proba`, 0.56.0): `named.conf`
with `dnssec-policy` was in ecosystems.not_attributed -- only a `.zone` with a DNSSEC record put a
file under DNSSEC. The class: a DNS server's signing configuration in BIND, Knot and PowerDNS."""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

CASES = [
    ("named.conf", 'dnssec-policy "ec" {\n    keys { csk lifetime unlimited algorithm ecdsap256sha256; };\n};\n'),
    ("named.conf", 'zone "example.com" {\n    type primary;\n    dnssec-policy default;\n};\n'),
    ("knot.conf", "policy:\n  - id: ecdsa\n    algorithm: ecdsap256sha256\n"),
    ("pdns.conf", "default-ksk-algorithm=ecdsa256\ndefault-zsk-algorithm=ecdsa256\n"),
]


def _ecosystems(tmp_path, name, body):
    (tmp_path / name).write_text(body)
    return scan_directory(tmp_path)["ecosystems"]


@pytest.mark.parametrize("name, body", CASES, ids=["bind-policy", "bind-zone", "knot", "powerdns"])
def test_the_signing_configuration_is_dnssec(tmp_path, name, body):
    eco = _ecosystems(tmp_path, name, body)
    assert name not in eco["not_attributed"]["paths"], eco["not_attributed"]
    assert "DNSSEC" in str(eco), eco


def test_a_conf_with_policy_words_elsewhere_is_not(tmp_path):
    eco = _ecosystems(tmp_path, "app.conf", "password-policy strict;\nalgorithm: none\n")
    assert "DNSSEC" not in str({k: v for k, v in eco.items() if k != "meaning"}), eco
