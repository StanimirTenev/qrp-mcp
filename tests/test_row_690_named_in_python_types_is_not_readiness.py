"""Row 690: an import and a type annotation counted as post-quantum readiness.

certbot @2054463 (0.55.0, novini/2026-12-03/proba/scan.json): all nine ML-DSA/ML-KEM rows
are in crypto_util.py -- the `from ...asymmetric.mldsa import (...)` block (28-33) and the
`Union[...]` annotation of `verify_signed_payload` (355-357), whose body checks only RSA and
EC and otherwise raises "Unsupported public key type." Still `readiness_by_role` said
`hybrid_partial` for both roles.

Now a post-quantum family whose every row is, in a Python file, an import statement or a
type annotation (parameter, return, variable) and no call, is set aside from the readiness
headline and `by_role` -- like the families of identifier rows -- and its finding says so in
`named_without_a_call`. Python only: the rule needs the syntax tree, and "no call" is no
rule in general (an sshd_config `KexAlgorithms mlkem768x25519-sha256` line is also a row
without a call, and is a configured use).
"""
from qrp_mcp.scan import scan_directory

CERTBOT_LIKE = '''from typing import Union
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, generate_private_key
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PublicKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey


def verify_signed_payload(public_key: Union[RSAPublicKey,
                                            MLDSA44PublicKey, MLDSA65PublicKey,
                                            MLKEM768PublicKey],
                          signature: bytes) -> None:
    if isinstance(public_key, RSAPublicKey):
        public_key.verify(signature, b"x")
    raise ValueError("Unsupported public key type.")


KEY = generate_private_key(public_exponent=65537, key_size=2048)
'''


def _scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _finding(r, family):
    return next(f for f in r["findings"] if f["algorithm_family"] == family)


def test_imports_and_annotations_alone_do_not_make_the_tree_hybrid(tmp_path):
    r = _scan(tmp_path, {"crypto_util.py": CERTBOT_LIKE})
    by_role = r["summary"]["readiness_by_role"]
    assert by_role["signature"] == "classical_only"
    assert by_role["key_establishment"] not in ("hybrid_partial", "pqc_ready", "pqc_pre_standard")
    assert r["summary"]["pqc_readiness"] == "classical_only"
    for family in ("ML-DSA", "ML-KEM"):
        f = _finding(r, family)
        assert "import" in f["named_without_a_call"] and "annotation" in f["named_without_a_call"]


def test_a_call_in_the_tree_still_counts(tmp_path):
    r = _scan(tmp_path, {"crypto_util.py": CERTBOT_LIKE,
                         "sign.py": "from cryptography.hazmat.primitives.asymmetric.mldsa import "
                                    "MLDSA65PrivateKey\nkey = MLDSA65PrivateKey.generate()\n"})
    assert r["summary"]["readiness_by_role"]["signature"] == "hybrid_partial"
    assert "named_without_a_call" not in _finding(r, "ML-DSA")


def test_a_configured_use_beside_a_python_import_still_counts(tmp_path):
    r = _scan(tmp_path, {"crypto_util.py": CERTBOT_LIKE,
                         "nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\n"})
    assert r["summary"]["readiness_by_role"]["key_establishment"] in ("hybrid_partial", "pqc_ready")
    assert "named_without_a_call" not in _finding(r, "ML-KEM")


def test_a_variable_annotation_with_a_call_on_the_line_counts(tmp_path):
    r = _scan(tmp_path, {"k.py": "from cryptography.hazmat.primitives.asymmetric.mldsa import "
                                 "MLDSA65PrivateKey\nfrom cryptography.hazmat.primitives.asymmetric "
                                 "import rsa\nr = rsa.generate_private_key(65537, 2048)\n"
                                 "k: MLDSA65PrivateKey = MLDSA65PrivateKey.generate()\n"})
    assert r["summary"]["readiness_by_role"]["signature"] in ("hybrid_partial", "pqc_ready")
    assert "named_without_a_call" not in _finding(r, "ML-DSA")


def test_an_imported_function_that_is_called_is_a_use(tmp_path):
    # pqcrypto names the scheme only in its module path; the call is to the imported name.
    r = _scan(tmp_path, {"kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\n"
                                   "pk, sk = generate_keypair()\n"})
    assert r["summary"]["pqc_readiness"] == "pqc_ready"
    assert "named_without_a_call" not in _finding(r, "ML-KEM")


def test_a_star_import_is_a_use(tmp_path):
    r = _scan(tmp_path, {"kem.py": "from pqcrypto.kem.ml_kem_768 import *\npk, sk = generate_keypair()\n"})
    assert r["summary"]["pqc_readiness"] == "pqc_ready"


def test_the_cbom_component_says_it_too(tmp_path):
    # Found in review: the JSON summary said classical_only while the CBOM's ML-DSA component
    # read pqc_ready with nothing beside it. The component now carries the note, as
    # identifier_only does (the classification itself is not changed).
    from qrp_mcp import cyclonedx
    doc = cyclonedx.build(_scan(tmp_path, {"crypto_util.py": CERTBOT_LIKE}))
    marked = {c["name"] for c in doc["components"]
              if any(p["name"] == "qrp:named_without_a_call" for p in c.get("properties", []))}
    assert "ML-DSA" in marked and any(n.startswith("ML-KEM") for n in marked), marked


def test_the_parse_prints_nothing_and_survives_a_deep_file(tmp_path):
    # Found in review: `ast.parse` of a scanned file with `"\d"` printed a SyntaxWarning on the
    # scan's stderr. A file nested too deeply to parse answers "no" (the family is counted).
    import os
    import subprocess
    import sys
    from pathlib import Path
    tree = tmp_path / "t"
    tree.mkdir()
    imp = "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey\n"
    (tree / "a.py").write_text(imp + 's = "\\d"\n')
    (tree / "b.py").write_text(imp + "x = " + "(" * 100000 + "1" + ")" * 100000 + "\n")
    src = str(Path(__file__).resolve().parents[1] / "src")
    done = subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", str(tree), "--no-config",
                           "--out", str(tmp_path / "o.json")], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": src, "QRP_MCP_CACHE": "0"}, timeout=300)
    assert done.returncode in (0, 1), done.stderr
    assert "Warning" not in done.stderr, done.stderr
