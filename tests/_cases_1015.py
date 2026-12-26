"""Rows 1015, 885 and the left-overs of 1018: the inputs, shared by test_batch062_1015.py and the
Rust twin.

`python tests/_cases_1015.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1015.json: the
files with Python's answers. Each case is (files, rows that must be there, families that must not
be used). A row is (line, family, the fields it must carry)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "row1015.json"
FIELDS = ("line", "algorithm", "evidence_kind", "description", "curve", "key_size", "parameter_set", "role", "operation",
          "not_a_use_rule")
B, E = "-----BEGIN ", "-----END "


def _rb(body: str, *rows, absent=(), file="a.rb") -> tuple:
    return {file: "require 'openssl'\nrequire 'rbnacl'\n" + body + "\n"}, rows, absent


def _java(body: str, *rows, absent=()) -> tuple:
    return {"A.java": "import java.security.*;\nclass A {\n" + body + "\n}\n"}, rows, absent


def _cs(body: str, *rows, absent=()) -> tuple:
    return {"A.cs": "using System;\n" + body + "\n"}, rows, absent


def _c(body: str, *rows, absent=()) -> tuple:
    return {"a.c": "#include <openssl/ssl.h>\n" + body + "\n"}, rows, absent


_ALIAS = "using Asymmetric = System.Security.Cryptography.RSA;\n"
CASES: dict[str, tuple] = {
    # Ruby, OpenSSL gem: what the catalogue found missing, and controls.
    "rb_pkcs7": _rb('k = OpenSSL::PKey::RSA.new(2048)\nOpenSSL::PKCS7.sign(cert(1), k, data)', (4, "RSA", {"operation": "sign", "key_size": 2048})),
    "rb_ocsp": _rb('k = OpenSSL::PKey::EC.generate("prime256v1")\nbasic.sign(cert, k, [], 0, "SHA256")', (4, "ECDSA", {"operation": "sign", "curve": "P-256"})),
    "rb_timestamp": _rb('k = OpenSSL::PKey::RSA.new(2048)\nfac.create_timestamp(k, cert, req)', (4, "RSA", {"operation": "sign", "role": "signature"})),
    "rb_dh_copy": _rb("a = OpenSSL::PKey::DH.new(2048)\nb = a.public_key\nb.generate_key!", (5, "DH", {})),
    "rb_lines_secp256k1": _rb('k = OpenSSL::PKey.generate_key(\n  "EC",\n  ec_paramgen_curve: "secp256k1"\n)', (4, "EC", {"curve": "secp256k1"}), (5, "ECDSA", {})),
    "rb_rake": _rb('task(:key) { OpenSSL::PKey.generate_key("DSA") }', (3, "DSA", {}), file="keys.rake"),
    "rb_ec_point": _rb('a = OpenSSL::PKey::EC.generate("prime256v1")\nb = a.public_key\nb.verify(s, d)', absent=("ECDSA",)),
    "rb_other_sign": _rb('k = Contract.load(id)\nbook.sign(author, k)\nbook.create_timestamp(k, 1, 2)', absent=("RSA", "DSA", "ECDSA", "Ed25519")),
    # RbNaCl.
    "nacl_box": _rb("k = RbNaCl::PrivateKey.generate\nbox = RbNaCl::Box.new(peer, k)\nbox.encrypt(n, m)", (3, "X25519", {}), (4, "X25519", {}), (5, "X25519", {})),
    "nacl_sign": _rb("s = RbNaCl::SigningKey.generate\nsig = s.sign(m)\ns.verify_key.verify(sig, m)", (3, "Ed25519", {}), (4, "Ed25519", {"operation": "sign"})),
    "nacl_include": _rb("include RbNaCl\nq = GroupElement.base.mult(n)", (4, "X25519", {})),
    "nacl_alias": _rb("Na = RbNaCl\nv = Na::VerifyKey.new(b)\nv.verify(s, m)", (4, "Ed25519", {}), (5, "Ed25519", {"operation": "verify"})),
    "nacl_symmetric": _rb("b = RbNaCl::SecretBox.new(k)\nb.encrypt(n, m)\nc = RbNaCl::SimpleBox.from_secret_key(k)\nc.box(m)\nRbNaCl::Hash.sha256(m)", absent=("X25519", "Ed25519")),
    "nacl_not_included": _rb('b = Box.new(1, 2)\nputs "RbNaCl::Box.new" # RbNaCl::SigningKey.generate\nb.open(1)', absent=("X25519", "Ed25519")),
    # C#: `using X = <class>`.
    "cs_alias": _cs(_ALIAS + "class A { void F() {\n var k = Asymmetric.Create(1024);\n}}", (4, "RSA", {"key_size": 1024})),
    "cs_alias_new": _cs("using Old = global::System.Security.Cryptography.DSACryptoServiceProvider;\nclass A { void F() {\n var k = new Old(1024);\n}}", (4, "DSA", {})),
    "cs_alias_ecdsa": _cs("global using Curve = System.Security.Cryptography.ECDsa;\nclass A { void F() {\n var k = Curve.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP384);\n}}", (4, "ECDSA", {"curve": "P-384"})),
    "cs_alias_ecdh": _cs("using Agree = System.Security.Cryptography.ECDiffieHellmanCng;\nclass A { void F() {\n var k = new Agree(256);\n}}", (4, "ECDH", {})),
    "cs_alias_hash": _cs("using Hash = System.Security.Cryptography.SHA256;\nclass A { void F() {\n var h = Hash.Create();\n}}", absent=("RSA", "ECDSA", "DSA", "ECDH")),
    "cs_alias_in_words": _cs(_ALIAS + 'class A { void F() {\n Log("Asymmetric.Create(2048)"); // Asymmetric.Create()\n Other.Asymmetric.Create();\n}}', absent=("RSA",)),
    # Java: a list of one name.
    "java_array": _java(' static final String[] NAMES = {"RSA"};\n Object f() throws Exception { return KeyPairGenerator.getInstance(NAMES[0]); }', (4, "RSA", {})),
    "java_list": _java(' List<String> names = List.of("DSA");\n Object f() throws Exception { return Signature.getInstance(names.get(0), "BC"); }', (4, "DSA", {})),
    "java_loop": _java(' String[] names = new String[] {"RSA"};\n void f() throws Exception {\n  for (String n : names)\n   KeyFactory.getInstance(n);\n }', (6, "RSA", {})),
    "java_two": _java(' String[] names = {"RSA", "DSA"};\n Object f() throws Exception { return KeyPairGenerator.getInstance(names[0]); }', absent=("RSA", "DSA")),
    "java_changed": _java(' String[] names = {"RSA"};\n Object f() throws Exception { names[0] = other(); return KeyPairGenerator.getInstance(names[0]); }', absent=("RSA",)),
    # OpenSSL cipher strings.
    "c_keywords": _c('int f(SSL_CTX *c) { return SSL_CTX_set_cipher_list(c, "kECDHE:kEDH:!kRSAPSK:-aGOST"); }', (2, "ECDH", {}), (2, "DH", {}), absent=("RSA", "GOST R 34.10")),
    "c_suite_b": _c('int f(SSL *s) { return SSL_set_cipher_list(s, "SUITEB128"); }', (2, "ECDH", {}), (2, "ECDSA", {})),
    "c_short_suites": _c('int f(SSL_CTX *c) { return SSL_CTX_set_cipher_list(c, "AES128-SHA:RC4-MD5"); }', (2, "RSA", {"role": "key_establishment"}), (2, "RC4", {})),
    "c_sm4": _c('int f(SSL_CTX *c) { return SSL_CTX_set_cipher_list(c, "ECDHE-RSA-SM4-GCM-SM3"); }', (2, "ECDH", {}), (2, "RSA", {"role": "signature"})),
    "c_conf_cmd": _c('int f(SSL_CONF_CTX *c) { return SSL_CONF_cmd(c, "CipherString", "DEFAULT:!kRSA"); }', absent=("RSA",)),
    "c_conf_cmd_file": _c('int f(SSL_CONF_CTX *c) { return SSL_CONF_cmd(c, "Certificate", "kRSA.pem"); }', absent=("RSA",)),
    "c_struck_over_lines": _c('int f(SSL_CTX *c) {\n return SSL_CTX_set_cipher_list(\n  c,\n  "ALL:!kDHE"\n );\n}', absent=("DH",)),
    "c_dsa_scheme": _c('int f(SSL_CTX *c) { return SSL_CTX_set1_sigalgs_list(c, "dsa_sha256"); }', (2, "DSA", {})),
    "c_pkcs1_scheme": _c('int f(SSL_CTX *c) { return SSL_CTX_set1_sigalgs_list(c, "rsa_pkcs1_sha1"); }', (2, "RSA", {"role": "signature"})),
    "c_words": _c('const char *a = "kECDHE and kEDH are keywords";\nint dsa_sha256x, my_dsa_sha256;', absent=("DSA",)),
    # Row 885: the start of a key and dots, between the markers, in files for Terraform and Kubernetes.
    "tf_dots": ({"k.tf": f'key = "{B}RSA PRIVATE KEY-----\\nMIIEow...\\n{E}RSA PRIVATE KEY-----"\n'}, (), ()),
    "k8s_dots": ({"s.yaml": f"apiVersion: v1\nkind: Secret\ndata:\n  tls.key: |\n    {B}PRIVATE KEY-----\n    MIIEvQ...\n    {E}PRIVATE KEY-----\n"}, (), ()),
}


def _catalogue(operation: str, ecosystem: str, only=lambda s: True):
    from qrp_mcp import operations
    for doc in operations.catalogue():
        for eco in doc["ecosystems"] if doc["operation"] == operation else ():
            for s in eco["spellings"] if eco["ecosystem"] == ecosystem else ():
                for n, v in enumerate([s, *s.get("variants", [])]):
                    if only(s) and "snippet" in v:
                        yield f"{operation}/{ecosystem}/{s['id']}~{n}", {v.get("file", s["file"]): v["snippet"]}


def inputs() -> dict[str, dict[str, str]]:
    """The cases, the new catalogue entries, and every cipher suite of the catalogue in one file."""
    out = {name: files for name, (files, _, _) in CASES.items()}
    suite = lambda s: s["id"].startswith("suite-")                                            # noqa: E731
    for pair in (("keysize", "Ruby"), ("sign", "Ruby"), ("encrypt", "Ruby"), ("apiname", "Ruby"), ("external", "Java")):
        out.update(_catalogue(*pair))
    out.update(_catalogue("ciphers", "C", lambda s: not suite(s)))
    out["every_suite"] = {f"s{n:03d}.c": text for n, files in enumerate(dict(_catalogue("ciphers", "C", suite)).values())
                          for text in files.values()}
    return out


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(text, encoding="utf-8")


def said(result: dict) -> dict:
    """What the Rust twin is compared on."""
    evidence = result["evidence"]
    return {"rows": [{"path": e["path"], **{k: e[k] for k in FIELDS if k in e}} for e in evidence["source_code"]],
            "keys": evidence.get("embedded_keys") or [], "static_rsa_kex": evidence["static_rsa_kex"],
            "dependencies": evidence["dependencies"], "chosen_outside_files": result["chosen_outside_files"]["places"]}


def answers() -> dict:
    from qrp_mcp.scan import scan_directory
    before, os.environ["QRP_ENGINE"] = os.environ.get("QRP_ENGINE"), "python"
    try:
        out = []
        for name, files in inputs().items():
            with tempfile.TemporaryDirectory() as d:
                write(Path(d), files)
                out.append({"name": name, "files": files, **said(scan_directory(d))})
        return {"cases": out}
    finally:
        if before is None:
            del os.environ["QRP_ENGINE"]
        else:
            os.environ["QRP_ENGINE"] = before


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), separators=(",", ":")) + "\n", encoding="utf-8")
