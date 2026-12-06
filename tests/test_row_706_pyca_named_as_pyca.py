"""Rows 706, 694, 661(b), 681(b): a pyca/cryptography call was described as named by Java.

`padding.OAEP(...)` and `padding.PSS(...)` in Python came out "RSA named by a JCA/Bouncy
Castle signature or padding name"; the annotation `ec.EllipticCurvePrivateKey` "EC named
by a Java/Bouncy Castle class" (В, 0.55.0, probes amarnath/martinez/morrissey/evidence).
The family and role were right; the sentence that says where the name came from was not.
`dh.DHPrivateKey` was "DH named by a C type" the same way (the C type rule matched after
the dot). A line a generic rule reaches first ("RSA usage") keeps that description.

Class fix: every rule whose pattern mixed pyca (or node-forge) spellings into a Java rule
is split, so each description names the library the spelling belongs to. Spellings from
pyca/cryptography 50.0.2 (`hazmat.primitives.asymmetric.{rsa,ec,dsa,dh,padding}`) and
node-forge 1.3 (`forge.pki`, `forge.des`), as the rules already carried them. The Java
spellings keep their Java descriptions; the role of each line is unchanged.
"""
import pytest

from qrp_mcp.scan import scan_directory

PY = [
    # (line, family, role or None)
    ("ct = pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), "
     "algorithm=hashes.SHA256(), label=None))", "RSA", "key_establishment"),
    ("sig = key.sign(body, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), "
     "salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())", "RSA", "signature"),
    ("sig = key.sign(body, padding.PKCS1v15(), hashes.SHA256())", "RSA", "signature"),
    ("def load(k: ec.EllipticCurvePrivateKey) -> None: pass", "EC", None),
    ("def load(k: rsa.RSAPublicKey) -> None: pass", "RSA", None),
    ("def load(k: dsa.DSAPrivateKey) -> None: pass", "DSA", None),
    ("def load(k: dh.DHPrivateKey) -> None: pass", "DH", None),
    ("curve = ec.BrainpoolP256R1()", "EC", None),
]

JS = [
    ("const pem = forge.pki.encryptRsaPrivateKey(key, pw);", "RSA"),
    ("const k = forge.pki.publicKeyToRSAPublicKeyPem(key);", "RSA"),
    ("const c = forge.des.createEncryptionCipher(key);", "DES"),
]

JAVA = [
    ("Signature s = Signature.getInstance(\"SHA256withRSAEncryption\");", "RSA"),
    ("AsymmetricBlockCipher c = new OAEPEncoding(new RSAEngine());", "RSA"),
    ("java.security.spec.EllipticCurve curve = spec.getCurve();", "EC"),
    ("DHParameterSpec p = new DHParameterSpec(pp, g);", "DH"),
]


def _rows(tmp_path, name, lines, family):
    t = tmp_path / "repo"
    t.mkdir(exist_ok=True)
    (t / name).write_text("\n".join(lines) + "\n")
    r = scan_directory(t)
    return [e for e in r["evidence"]["source_code"] if e["path"] == name and e["algorithm"] == family]


@pytest.mark.parametrize("line, family, role", PY)
def test_a_pyca_spelling_is_described_as_pyca(tmp_path, line, family, role):
    rows = _rows(tmp_path, "m.py", [line], family)
    assert rows, "the line is no longer found"
    for e in rows:
        assert not any(w in e["description"] for w in ("Java", "JCA", "C type", "node-forge")), \
            e["description"]
    if "padding." in line or "ec." in line:   # the lines the Java rules used to describe
        assert any("pyca" in e["description"] for e in rows), [e["description"] for e in rows]
    if role:
        assert all(e.get("role") == role for e in rows), [e.get("role") for e in rows]


@pytest.mark.parametrize("line, family", JS)
def test_a_node_forge_spelling_is_described_as_node_forge(tmp_path, line, family):
    rows = _rows(tmp_path, "m.js", [line], family)
    assert rows, "the line is no longer found"
    assert all("Java" not in e["description"] for e in rows), [e["description"] for e in rows]
    assert any("node-forge" in e["description"] for e in rows), [e["description"] for e in rows]


@pytest.mark.parametrize("line, family", JAVA)
def test_a_java_spelling_is_not_described_as_python_or_javascript(tmp_path, line, family):
    rows = _rows(tmp_path, "M.java", [line], family)
    assert rows, "the line is no longer found"
    assert not any("pyca" in e["description"] or "node-forge" in e["description"] for e in rows)


@pytest.mark.parametrize("line, family", [
    ("var k *C.EC_KEY", "EC"),
    ("var c C.MD5_CTX", "MD5"),
    ("var s *C.DSA_SIG", "DSA"),
])
def test_a_cgo_c_type_is_still_a_c_type(tmp_path, line, family):
    # Narrowed after review: only pyca's module names (dh., dsa., rsa., ec.) keep the C type rule
    # from matching; cgo's `C.` does not.
    rows = _rows(tmp_path, "c.go", ["package c", "// #include <openssl/ec.h>", 'import "C"', line], family)
    assert any("C type" in e["description"] for e in rows), [e["description"] for e in rows]
