"""Batch 0.63.0, rows 1043, 1027, 1028 and 1030: what the CBOM says of what the scan knows. The
trees, shared by test_batch063v.py and the Rust twin (crates/qrpscan/src/tests063v.rs).

`python tests/_cases_063v.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/cbom063v.json:
the trees with the components, dependencies and compositions Python writes for them."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from _cases_0816 import _pem
from _cases_1012 import TREES as _1012

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "cbom063v.json"

NODE_768 = "const { MlKem768 } = require('mlkem');\nconst k = new MlKem768();\n"
GO_1024 = 'package p\nimport "crypto/mlkem"\nvar k, _ = mlkem.GenerateKey1024()\n'
PY_RSA = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
          "k = rsa.generate_private_key(public_exponent=65537, key_size={})\n")
GO_RSA = 'package p\nimport ("crypto/rsa"; "crypto/rand")\nvar k, _ = rsa.GenerateKey(rand.Reader, {})\n'

KEY = f"-----BEGIN RSA PRIVATE KEY-----\nMIIBCgKCAQEA{'0' * 52}\n-----END RSA PRIVATE KEY-----\n"

TREES: dict[str, dict[str, str]] = {
    # -- 1043
    "node_and_go": {"pqc2.js": NODE_768, "pqc4.go": GO_1024},
    "go_and_node": {"a.go": GO_1024, "b.js": NODE_768},
    "one_file_two_variants": {"a.go": GO_1024 + "var m, _ = mlkem.GenerateKey768()\n"},
    "one_variant_two_providers": {
        "a.go": GO_1024.replace("1024", "768"),
        "b.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\npk, sk = generate_keypair()\n"},
    "one_line_two_variants": {"a.go": GO_1024.replace("var k,", "var mlkem768_key,")},
    "beside_the_family": {"a.js": "const { ml_kem } = require('mlkem');\n", "b.go": GO_1024,
                          "c.js": NODE_768},
    "rsa_sizes": {"requirements.txt": "cryptography==47.0.0\n", "a.py": PY_RSA.format(2048),
                  "b.go": GO_RSA.format(4096)},
    "named_and_not_used": {"a.go": GO_1024 + "// ML-KEM-1024 replaced ML-KEM-768\n"
                                             "// ML-KEM is new here\n",
                           "b.js": NODE_768 + "// ML-KEM-768 only for a test\n"},
    "fallback_by_curve": {"a.conf": "ssl_ecdh_curve X25519MLKEM768:secp256r1;\n",
                          "b.conf": "ssl_ecdh_curve X25519MLKEM768:secp384r1;\n"},
    "test_code_beside": {"a.py": PY_RSA.format(2048),
                         "tests/test_a.py": "from Crypto.PublicKey import RSA\nk = RSA.import_key(open(p).read())\n"},
    # -- 1027
    "tls_groups": {"nginx.conf": (
        "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n"
        "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n"
        "  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:P-256:brainpoolP384r1:ffdhe2048;\n}\n")},
    "tls_go": {"a.go": (
        'package p\nimport "crypto/tls"\nvar c = &tls.Config{\n  MinVersion: tls.VersionTLS13,\n'
        "  CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},\n}\n")},
    "tls_no_group": {"nginx.conf": (
        "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n"
        "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n")},
    # -- 1028
    "opcua": _1012["opcua"], "opcua_unknown": _1012["opcua_unknown"], "energy": _1012["energy"],
    "aws": _1012["aws"], "ssh": _1012["ssh"], "ike": _1012["ike"],
    "ssh_hybrid": {"sshd_config": "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha256\n"
                                  "HostKeyAlgorithms ssh-rsa,rsa-sha2-512,ecdsa-sha2-nistp256\n"
                                  "KexAlgorithms -diffie-hellman-group1-sha1\n"},
    "ssh_no_algorithm": {"sshd_config": "Protocol 2\nPort 22\n"},
    # -- 1030
    "switched_off": {"crypto_config.h": (
        "#ifdef LIBSSH2_NO_ED25519\n#undef LIBSSH2_ED25519\n#define LIBSSH2_ED25519 0\n#endif\n"),
        "key.c": "int f(void) {\n  return EVP_PKEY_keygen_init(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL));\n}\n"},
    "hybrid_left_out": {"a.c": (
        '#include <openssl/ssl.h>\nvoid f(SSL *s) {\n#if 0\n  SSL_set1_groups_list(s, "X25519MLKEM768");\n'
        '#endif\n}\n')},
    "only_offered": {"kem.h": '#define KEM_ALG_ML_KEM_768 "ML-KEM-768"\n'},
    "test_places": {"tests/nginx.conf": "ssl_protocols TLSv1.2;\n",
                    "tests/requirements.txt": "pycryptodome==3.20.0\n",
                    "tests/key.pem": KEY, "nginx.conf": "ssl_protocols TLSv1.3;\n",
                    "requirements.txt": "rsa==4.9\n", "key.pem": KEY},
    "key_in_a_template": {"server.key.example": _pem()},
    "not_settled": {"A.java": (
        'import java.security.*;\nclass A { void f(boolean b) throws Exception {\n'
        '  String a = b ? "RSA" : "EC";\n  KeyPairGenerator g = KeyPairGenerator.getInstance(a);\n}}\n')},
    # -- identity: a link goes to the component of the same parameter set
    "hybrid_beside_the_family": {"a.js": "const { ml_kem } = require('mlkem');\n",
                                 "nginx.conf": "ssl_ecdh_curve X25519MLKEM768;\n"},
    "certificate_beside_the_family": {
        "ca.crt": (Path(__file__).parent / "fixtures" / "row-200" / "certs" / "ca.crt").read_text(),
        "a.py": "from Crypto.PublicKey import RSA\nk = RSA.import_key(open(p).read())\n"
                "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.derive_private_key(1, c)\n"},
}


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def document(root: Path, name: str) -> dict:
    from qrp_mcp import cyclonedx
    from qrp_mcp.scan import scan_directory
    return cyclonedx.build(scan_directory(write(root / name, TREES[name])))


def answers() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        documents = {name: document(Path(tmp), name) for name in TREES}
    return {"trees": [{"name": name, "files": files,
                       **{k: documents[name].get(k) for k in ("components", "dependencies",
                                                              "compositions")}}
                      for name, files in TREES.items()]}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
