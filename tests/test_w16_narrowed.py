"""W16 (0.63.0): a row that says "use" is a use of the algorithm it names. The shapes and the twins, by the points of the
task, are in _cases_w16.py; the Rust twin reads the same files and Python's answers from
crates/qrpscan/tests/fixtures/w16_narrowed.json."""

from __future__ import annotations

import json

import pytest

import _cases_w16 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w16"))


def scan(tmp_path, monkeypatch, files):
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    for path, text in files.items():
        cases.write(tmp_path, path, text)
    return scan_directory(tmp_path, symmetric=True)


def use_of(result, path, line, family):
    return {(r["use"], r["use_reason"]) for r in cases.rows_of(result).get(path, []) if r["line"] == line and r["algorithm"] == family}


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("lowered/")])
def test_what_is_no_use_is_a_mention(got, path):
    """Its row is still there. A name that nobody was seen to read is open."""
    assert got["said"][path] == ("not_established" if "/alone/" in path else "mention"), got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("open/")])
def test_a_certificate_no_call_takes_is_open(got, path):
    assert got["said"][path] == "not_established", got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("twins/")])
def test_the_twin_keeps_its_answer(got, path):
    assert got["said"][path] == path.split("/")[2], got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("numbers/")])
def test_a_number_is_no_name(got, tmp_path, monkeypatch, path):
    text, line, family = cases.files()[path]
    assert [line, family, "comment", "number", "mention", "text"] in got["rows"][path]
    result = scan(tmp_path, monkeypatch, {path.rsplit("/", 1)[1]: text})
    assert family not in {f["algorithm_family"] for f in result["findings"]}


def test_a_family_with_no_other_row_stays_open(tmp_path, monkeypatch):
    """The library is in the tree and nobody was seen to call it: not a mention, so not lost."""
    body = "\nint mbedtls_ecp_mul(unsigned char *out, const unsigned char *a)" + cases._COMPUTES
    helper = cases.c("mbedtls_ecp_mul(&grp, &R, &m, &P, rng, state);")
    result = scan(tmp_path, monkeypatch, {"a.c": helper})
    assert use_of(result, "a.c", 4, "EC") == {("not_established", "library_arithmetic")}
    signed = cases.c("ok = uECC_verify(pub, digest, 32, sig, uECC_secp256r1());", '#include "uECC.h"')
    result = scan(tmp_path, monkeypatch, {"b.c": signed, "sign.c": body.replace("mbedtls_ecp_mul", "uECC_verify")})
    assert use_of(result, "a.c", 4, "EC") == {("mention", "library_arithmetic")}


def test_the_counts_are_those_of_the_rows(tmp_path, monkeypatch):
    result = scan(tmp_path, monkeypatch, cases.tree())
    for counts, rows in ((result["use_counts"], [r for i in result["evidence"].values() for r in i if "path" in r]),
                         (result["symmetric"]["use_counts"], result["symmetric"]["places"])):
        assert counts["occurrences"] == {k: sum(r["use"] == k for r in rows) for k in ("use", "mention", "not_established")}


@pytest.mark.parametrize("name, said", [
    ("secp256k1_sha256_finalize", "another_algorithm"), ("secp256k1_ecdsa_sign", "operation"), ("secp256k1_ecdh", "operation"),
    ("secp256k1_fe_mul", "library_arithmetic"), ("uECC_vli_modInv", "library_arithmetic"), ("uECC_shared_secret", "operation"),
    ("mbedtls_ecdsa_read_signature", "operation"), ("mbedtls_ecp_point_read_binary", "library_bytes"), ("mbedtls_rsa_private", "operation"),
    ("br_rsa_i31_private", "operation"), ("br_ecdsa_asn1_to_raw", "library_bytes"), ("wc_RsaSSL_Sign", "operation"),
    ("wc_RsaPublicKeyDecode", "library_bytes"), ("crypto_scalarmult_curve25519", "operation"), ("crypto_eddsa_check", "operation"),
    ("crypto_eddsa_reduce", "library_arithmetic"), ("OQS_KEM_encaps", "operation"), ("PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec", "operation"),
    ("PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature", "operation"), ("PQCLEAN_MLDSA44_CLEAN_polyveck_reduce", "library_arithmetic"),
    ("EC_KEY_METHOD_get_sign", "method_table"), ("RSA_set_ex_data", "extra_data"), ("RSA_sign", ""), ("EC_POINT_mul", ""), ("load_rsa_key", "")])
def test_what_the_name_of_a_function_says(name, said):
    from qrp_mcp import scan as _first, narrowed  # noqa: F401  (narrowed alone runs into the ring of imports of notuse)
    assert narrowed.of_name(name, ".c") == said


def test_the_rust_fixture_holds_todays_answers(got):
    want = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert want["files"] == cases.tree()
    assert want["rows"] == json.loads(json.dumps(got["rows"]))


def test_both_engines_read_one_table():
    assert (cases.ROOT / "src/qrp_mcp/data/crypto_libraries.json").read_bytes() == (cases.ROOT / "crates/qrpscan/rules/crypto_libraries.json").read_bytes()


@pytest.mark.parametrize("text, ext", [("secp256k1_fe_mul(", ".c"), ("a(b(c", ".c"), ("x = <<~", ".rb"), ("new RsaOptions(", ".cs"), ("{ alg: 'RS256'", ".js"),
                                       ("'x' => \"-----BEGIN CERTIFICATE-----", ".php"), ("", ".c")])
def test_a_broken_file_ends(text, ext):
    from qrp_mcp import scan as _first, narrowed, notuse  # noqa: F401
    p = notuse._Places(text, ext)
    for reason in ("option", "creates", "constant_of_an_operation", "operation"):
        for certificate in (None, {"sha256": "x"}):
            narrowed._of_code(p, {"algorithm": "RSA", "use": "use", "use_reason": reason, "certificate": certificate, "in_test_code": True}, 0)
