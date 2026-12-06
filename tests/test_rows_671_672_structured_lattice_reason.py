"""Rows 671 and 672: the reason of a standardised structured-lattice finding.

672: "ML-KEM is a post-quantum structured lattice scheme (standardised); quantum-resistant."
now reads "quantum-resistant at its standardised parameters" -- what the sources below
actually establish.

671: an informative sentence, not a downgrade (the classification stays pqc_ready). Read in
the primary sources (П, saved under triazh-0.56/izpalnenie/izvori/671-lattices with
SHA256SUMS): the CIRG statement of 30.11.2026 ("At present, the reported attack falls far
short of compromising the current NIST standards"; "even (say) 2^1000 quantum operations
would be far below its cost for the smallest parameter sets (ML-KEM-512 and ML-DSA-44)";
"We recommend that those adopting the current NIST standards choose the highest security
level each application can support. We also encourage hybrids that combine schemes based on
different mathematical foundations") and Anthropic's post ("These results do, however,
lower our long-term confidence in structured lattices, on which both schemes rely"). Only
ML-KEM and ML-DSA carry it: the paper says "The keys of Falcon are not treated", so a
Falcon finding is not told it is concerned.
"""
import pytest

from qrp_mcp.scan import scan_directory

FILES = {
    "ML-KEM": ("k.c", "#include <oqs/oqs.h>\nvoid f(void) { OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); }\n"),
    "ML-DSA": ("s.go", 'package s\nimport "crypto/mldsa"\nfunc f() { k, _ := mldsa.GenerateKey(mldsa.MLDSA65()); _ = k }\n'),
}


@pytest.mark.parametrize("family", sorted(FILES))
def test_the_reason_says_at_its_standardised_parameters_and_carries_the_note(tmp_path, family):
    name, text = FILES[family]
    (tmp_path / name).write_text(text)
    f = next(f for f in scan_directory(tmp_path)["findings"] if f["algorithm_family"] == family)
    assert f["classification"] == "pqc_ready"
    assert "quantum-resistant at its standardised parameters" in f["reason"]
    assert "CIRG" in f["reason"] and "2^1000" in f["reason"]
    assert "highest security level" in f["reason"] and "different mathematical foundations" in f["reason"]


def test_falcon_is_not_told_it_is_concerned(tmp_path):
    (tmp_path / "f.c").write_text("#include <oqs/oqs.h>\nvoid f(void) { OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_falcon_512); }\n")
    f = next(f for f in scan_directory(tmp_path)["findings"] if f["algorithm_family"] == "Falcon")
    assert "CIRG" not in f["reason"]


def test_an_unstructured_scheme_keeps_its_reason(tmp_path):
    (tmp_path / "s.py").write_text("from slhdsa import sign\nsign(b'x')\n# SLH-DSA-SHA2-128s\n"
                                   "import oqs\nsig = oqs.Signature('SLH-DSA-SHA2-128s')\n")
    f = next((f for f in scan_directory(tmp_path)["findings"] if f["algorithm_family"] == "SLH-DSA"), None)
    if f is not None:
        assert "CIRG" not in f["reason"] and "structured lattice" not in f["reason"]
