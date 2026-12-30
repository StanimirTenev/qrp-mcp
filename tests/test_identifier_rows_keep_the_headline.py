"""Identifier rows are the weakest evidence the scan keeps (release 3b/3e: a family read from a
component of a name, `generate_rsa_keys`, `RSAUtil`). On rel3e's mini hold-out 20 of the 30 rows
it added were such names -- enum tests, imports of a helper -- and none was wrong enough to drop,
none strong enough to decide anything (rel3-rules review, 26.10.2026).

So they stay visible -- in the evidence at confidence `low`, and their family stays a finding.

Batch 0.59.0 K26a (rows 799, 783) changed the second half for classical families: the summary is
counted from the findings the result lists, and a classical family named only by identifiers is a
quantum-vulnerable finding there (row 799: DSA in `src/dsa/dsa_utils.cpp` was a finding with
`quantum_vulnerable: true` while `quantum_vulnerable_count` said 0 and the headline would have read
`no_quantum_vulnerable_detected`). So it now moves the headline towards the vulnerable side; a
post-quantum name never adds readiness. One move goes the other way: a tree whose only finding is a
hash or cipher named by an identifier read `unknown` and now reads `no_quantum_vulnerable_detected`
(tests/test_batch059_k1_p3.py). A post-quantum family named only
by identifiers is still not counted (row 463).

Task F (0.63.0): a name is no use. The counts stay as K26a made them; the headline no longer reads
`classical_only` or `hybrid_partial` for a family only such rows name, and never reads ready beside it:
it is `not_established` and names the family.
"""

import json

import pytest

from qrp_mcp.scan import scan_directory

ML_KEM = "from pqcrypto.kem.ml_kem_768 import generate_keypair\npk, sk = generate_keypair()\n"
ECDSA_SIGN = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
              "sig = key.sign(data, ec.ECDSA(hashes.SHA256()))\n")
# Identifier-level evidence only: one name with a crypto import beside it, one that stands
# alone (a family beside an operation).
IDENTIFIERS = {"ids.py": "import hashlib\nrsa_key_path = load()\n",
               "gen.py": "def generate_rsa_keys():\n    pass\n",
               "enc.py": "def rsa_encrypt_session_key(k):\n    return k\n"}
NEUTRAL = {"ids.py": "import hashlib\nkey_path = load()\n",
           "gen.py": "def generate_keys():\n    pass\n",
           "enc.py": "def encrypt_session_key(k):\n    return k\n"}


def _scan(tmp_path, files):
    tmp_path.mkdir(exist_ok=True)
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return scan_directory(tmp_path)


def _headline(result):
    summary = result["summary"]
    return summary["pqc_readiness"], json.dumps(summary["by_role"], sort_keys=True)


# Without the identifiers -> with them (the RSA they name is no use that was seen).
_MOVES_TO = {"unknown": "not_established", "pqc_ready": "not_established", "hybrid_partial": "hybrid_partial",
             "classical_only": "classical_only"}


@pytest.mark.parametrize("real", [{}, {"kem.py": ML_KEM}, {"sig.py": ECDSA_SIGN},
                                  {"kem.py": ML_KEM, "sig.py": ECDSA_SIGN}])
def test_identifier_rows_count_as_vulnerable_never_as_ready(tmp_path, real):
    with_ids = _scan(tmp_path / "a", {**real, **IDENTIFIERS})
    without = _scan(tmp_path / "b", {**real, **NEUTRAL})
    rows = [e for e in with_ids["evidence"]["source_code"] if e["algorithm"] == "RSA"]
    assert rows and all(e["evidence_kind"] == "identifier" for e in rows)
    a, b = with_ids["summary"], without["summary"]
    assert a["pqc_ready_count"] == b["pqc_ready_count"]
    assert a["quantum_vulnerable_count"] == b["quantum_vulnerable_count"] + 1
    assert a["total_findings"] == len(with_ids["findings"])
    assert a["pqc_readiness"] == _MOVES_TO[b["pqc_readiness"]], (a["pqc_readiness"], b["pqc_readiness"])


def test_identifier_rows_stay_visible_at_low_confidence(tmp_path):
    result = _scan(tmp_path, {"kem.py": ML_KEM, **IDENTIFIERS})
    rows = [e for e in result["evidence"]["source_code"] if e["evidence_kind"] == "identifier"]
    assert {e["path"] for e in rows} == set(IDENTIFIERS)
    assert {e["confidence"] for e in rows} == {"low"}
    # The family is still a finding, and says why the summary does not count it.
    rsa = next(f for f in result["findings"] if f["algorithm_family"] == "RSA")
    assert rsa["identifier_only"] is True
    # The RSA finding is counted, so ML-KEM beside it is not ready; whether it is hybrid no row settles.
    assert result["summary"]["quantum_vulnerable_count"] == 1
    assert result["summary"]["pqc_readiness"] == "not_established"
    assert result["summary"]["readiness_not_established"]["would_read"] == "hybrid_partial"


def test_a_family_with_a_real_use_is_counted_and_its_identifiers_set_no_role(tmp_path):
    # ECDSA signs; RSA is used for real once, and named by identifiers that read as key
    # establishment (rsa_encrypt_session_key). The identifiers neither add RSA to a role
    # nor take its finding out of the count.
    real = {"sig.py": ECDSA_SIGN,
            "r.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                    "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"}
    with_ids = _scan(tmp_path / "a", {**real, **IDENTIFIERS})
    without = _scan(tmp_path / "b", {**real, **NEUTRAL})
    assert _headline(with_ids) == _headline(without)
    rsa = next(f for f in with_ids["findings"] if f["algorithm_family"] == "RSA")
    assert "identifier_only" not in rsa
