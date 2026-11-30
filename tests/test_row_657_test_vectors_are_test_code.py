"""Row 657 (0.55.0 review, 30.11.2026): bitcoin's findings went 10 -> 143 on the branch, 119 of them
private keys in hex in src/secp256k1/src/modules/silentpayments/bip352_send_and_receive_test_vectors.json,
which the test-code rule did not mark. A file named as test vectors is test material: each spelling
is pinned one by one, and the names it must not take are pinned too."""
import pytest

from qrp_mcp.detectors import TEST_PATH_RULE, in_test_code


@pytest.mark.parametrize("path", [
    "src/secp256k1/src/modules/silentpayments/bip352_send_and_receive_test_vectors.json",
    "crypto/ecdsa_test_vector.json",
    "crypto/ml-kem-test-vectors.json",
    "crypto/ed25519_testvectors.txt",
    "crypto/AesTestVectors.cs",
    "test_vectors.json",
    "testvectors.txt",
])
def test_a_test_vector_file_is_test_code(path):
    assert in_test_code(path), path


@pytest.mark.parametrize("path", [
    "src/vectors.json", "src/vector_math.c", "src/latest_vectors.json", "src/contest_vectors.json",
])
def test_names_that_are_not_test_vectors(path):
    assert not in_test_code(path), path


def test_the_rule_says_so():
    assert "test vectors" in TEST_PATH_RULE
