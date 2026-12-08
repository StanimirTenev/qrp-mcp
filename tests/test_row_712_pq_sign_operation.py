"""Row 712 (06.12.2026; probe `linkedin-postove/2026-12-06/verheul/proba/src/countersign.py`, 0.56.0),
part 2: `ec.sign(record, mechanism=Mechanism.ECDSA_SHA256)` had `operation: sign`, and
`ml.sign(record + sig1, mechanism=Mechanism.ML_DSA)` on the next line had none. The class: sign and
verify on the line of every post-quantum signature scheme, read as they are for the classical
ones (remediation.operation_of). Part 1 (a hybrid assembled in the protocol) is for a decision."""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

PROBE = """import pkcs11
from pkcs11 import KeyType, Mechanism
def countersign(session, record):
    ec = session.get_key(key_type=KeyType.EC, label="nr-chal-ec")
    sig1 = ec.sign(record, mechanism=Mechanism.ECDSA_SHA256)
    ml = session.get_key(key_type=KeyType.ML_DSA, label="nr-chal-mldsa")
    sig2 = ml.sign(record + sig1, mechanism=Mechanism.ML_DSA)
    ok = ml.verify(record, sig2, mechanism=Mechanism.ML_DSA)
    return sig1, sig2
"""


def _ops(tmp_path, name, body):
    (tmp_path / name).write_text(body)
    return {(r["line"], r["algorithm"]): r.get("operation")
            for r in scan_directory(tmp_path)["evidence"]["source_code"]}


def test_the_probe(tmp_path):
    ops = _ops(tmp_path, "countersign.py", PROBE)
    assert ops[(5, "ECDSA")] == "sign"
    assert ops[(7, "ML-DSA")] == "sign", ops
    assert ops[(8, "ML-DSA")] == "verify", ops


@pytest.mark.parametrize("line, family, op", [
    ('s = oqs.Signature("Falcon-512"); sig = s.sign(msg)', "Falcon", "sign"),
    ('ok = Signature.getInstance("ML-DSA").verify(sig)', "ML-DSA", "verify"),
], ids=["falcon-sign", "mldsa-verify"])
def test_other_schemes(tmp_path, line, family, op):
    ops = _ops(tmp_path, "a.py" if "oqs" in line else "A.java", line + "\n")
    assert ops.get((1, family)) == op, ops


def test_a_kem_line_gets_no_sign(tmp_path):
    ops = _ops(tmp_path, "k.py", 'kem = oqs.KeyEncapsulation("ML-KEM-768"); x = kem.sign(m)\n')
    assert ops.get((1, "ML-KEM")) in (None, "keygen", "encapsulate", "decapsulate"), ops
