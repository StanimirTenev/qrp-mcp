"""Row 734 (08.12.2026, probe `linkedin-postove/2026-12-08/abbasi/t2`, 0.56.0): OpenSSH's ML-DSA
composites. `ssh-mldsa87-p384` gave ML-DSA and "ECDSA half of an ML-DSA composite" (row 142);
`ssh-mldsa44-ed25519` on the same kind of line gave "Ed25519 usage", as if it stood alone.

The class is every composite in OpenSSH's own code (openssh-portable 0b7ebf7749, after fc6f265):
ssh-mldsa-eddsa.c `ssh-mldsa44-ed25519` and `-cert`, ssh-mldsa-ecdsa.c `ssh-mldsa87-p384` and `-cert`.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

CASES = [
    ("sshd_config", "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n", "Ed25519"),
    ("sshd_config", "HostKeyAlgorithms ssh-mldsa44-ed25519-cert\n", "Ed25519"),
    ("ssh_config", "HostKeyAlgorithms ssh-mldsa87-p384\n", "ECDSA"),
    ("ssh_config", "HostKeyAlgorithms ssh-mldsa87-p384-cert\n", "ECDSA"),
    ("ssh-mldsa-eddsa.c", '#define SSH_MLDSA44_ED25519_ALG_NAME   "ssh-mldsa44-ed25519"\n', "Ed25519"),
    ("ssh-mldsa-eddsa.c", '\t/* .name = */\t\t"ssh-mldsa44-ed25519-cert",\n', "Ed25519"),
]


@pytest.mark.parametrize("name, body, half", CASES, ids=[c[1].strip()[-30:] for c in CASES])
def test_the_classical_half_is_said_to_be_a_half(tmp_path, name, body, half):
    (tmp_path / name).write_text(body)
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    halves = [r for r in rows if r["algorithm"] == half]
    assert halves and all(r["description"] == f"{half} half of an ML-DSA composite"
                          for r in halves), rows
    assert "ML-DSA" in {r["algorithm"] for r in rows}, rows


def test_plain_ed25519_is_still_ed25519_usage(tmp_path):
    (tmp_path / "sshd_config").write_text("HostKeyAlgorithms ssh-ed25519\n")
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    assert [r["description"] for r in rows if r["algorithm"] == "Ed25519"] == ["Ed25519 usage"]
