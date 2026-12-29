"""Batch 0.63.0, task Z: the trees whose CBOM both engines must write alike, without the module of
hashes and ciphers and with it. `python tests/_cases_063z.py` writes the fixture the Rust test
(tests063z.rs) reads."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "crates/qrpscan/tests/fixtures/cbom063z.json"
KEPT = ("components", "dependencies", "compositions")

TREES: dict[str, dict[str, str]] = {
    # The module adds places to a component of the core (MD5) and components of its own.
    "module": {"a.py": "import hashlib, hmac\nh = hashlib.md5(b'')\ns = hashlib.sha256(b'')\n"
                       "m = hmac.new(k, b'', 'sha256')\n",
               "b.js": "const c = require('crypto');\nc.createCipheriv('aes-256-gcm', k, i);\n"
                       "c.createCipheriv('des-ede3-cbc', k, i);\n",
               "C.java": "import org.apache.commons.codec.digest.DigestUtils;\n"
                         "class C { String f(byte[] b) { return DigestUtils.md5Hex(b); } }\n",
               "tests/test_a.py": "import hashlib\nhashlib.sha512(b'')\n"},
    # The same words as a use and as a mention.
    "use_and_mention": {
        "a.js": "const crypto = require('crypto');\nif (alg === 'RSA') { ok(); }\n"
                "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
                "crypto.createECDH('secp384r1');\nif (curve === 'X25519') { ok(); }\n",
        "b.py": "from cryptography.hazmat.primitives.asymmetric import ec\n"
                "k = ec.generate_private_key(ec.SECP256R1())\nif name == 'ML-KEM-768':\n    pass\n"},
    "one_family_only_named": {"a.py": "def f(name):\n    if name == 'ML-KEM-768':\n        return 1\n"},
    "switched_off": {"a.c": "#include <openssl/rsa.h>\nvoid f(RSA *r) {\n#if 0\n"
                            "  RSA_generate_key_ex(r, 1024, e, NULL);\n#endif\n"
                            "  RSA_generate_key_ex(r, 2048, e, NULL);\n}\n"},
    "constants": {"pkcs11.h": "#define CKM_EC_EDWARDS_KEY_PAIR_GEN 0x1055UL\n#define CKM_RSA_PKCS 0x1UL\n",
                  "a.c": '#include "pkcs11.h"\nvoid f(void) {\n  CK_MECHANISM m = { CKM_RSA_PKCS, 0, 0 };\n'
                         "  C_SignInit(s, &m, k);\n}\n"},
    "forbidden_protocol": {"httpd.conf": "SSLEngine on\nSSLProtocol all -SSLv3 -TLSv1\n",
                           "nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;\n"},
    "many_names": {"a.js": "".join(f"if (curve === 'X25519' && n === {n}) {{ ok(); }}\n" for n in range(70))
                           + "const crypto = require('crypto');\ncrypto.generateKeyPairSync('x25519');\n"},
    "hybrid_only_named": {"a.py": "def f(g):\n    if g == 'X25519MLKEM768':\n        return 1\n",
                          "nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"},
}

_OPEN = "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n}\n"
_SET = "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768;\n}\n"
_GROUP = "ssl_ecdh_curve X25519MLKEM768;\n"
_VHOST = "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol TLSv1.3\n%s</VirtualHost>\n"
_APACHE_GROUP = "SSLOpenSSLConfCmd Groups X25519MLKEM768\n"

# Row 1058: the servers of a tree, and the ones no group is set for ("file:line", in order).
SERVERS: dict[str, tuple[dict[str, str], list[str]]] = {
    "nginx_one": ({"a.conf": _OPEN}, ["a.conf:1"]),
    "nginx_beside": ({"a.conf": _OPEN, "b.conf": _SET}, ["a.conf:1"]),
    "nginx_same_file": ({"a.conf": _SET + _OPEN}, ["a.conf:6"]),
    "nginx_one_line": ({"a.conf": " ".join((_SET + _OPEN).split())}, ["a.conf:1"]),
    "nginx_http_place": ({"nginx.conf": "http {\nssl_protocols TLSv1.3;\nserver { listen 443 ssl; }\n"
                                        + _SET + "}\n"}, ["nginx.conf:3"]),
    "nginx_auto": ({"a.conf": _SET, "b.conf": _OPEN.replace("}", " ssl_ecdh_curve auto;\n}")}, ["b.conf:1"]),
    "nginx_upstream_group": ({"a.conf": _OPEN.replace("}", " proxy_ssl_conf_command Groups X25519MLKEM768;\n}")},
                             ["a.conf:1"]),
    "nginx_other_context": ({"nginx.conf": "stream {\n" + _OPEN + "}\nhttp {\n" + _GROUP + _OPEN + "}\n"},
                            ["nginx.conf:2"]),
    "nginx_included_from_two": ({"nginx.conf": "http {\n" + _GROUP + "include sites/*.conf;\n}\n",
                                 "old.conf": "http {\ninclude sites/*.conf;\n}\n", "sites/a.conf": _OPEN},
                                ["sites/a.conf:1"]),
    "apache_beside": ({"a.conf": _VHOST % _APACHE_GROUP + _VHOST % ""}, ["a.conf:6"]),
    "haproxy_beside": ({"haproxy.cfg": "frontend a\n bind :443 ssl crt a.pem curves X25519MLKEM768:X25519\n"
                                       "frontend b\n bind :8443 ssl crt b.pem\n"}, ["haproxy.cfg:4"]),
    "library_beside": ({"a.conf": _OPEN, "kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\n"
                                                   "pk, sk = generate_keypair()\n"}, ["a.conf:1"]),
    "files_beside": ({"openssl.cnf": "[s]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768\n",
                      "app.py": "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                                "c.minimum_version = ssl.TLSVersion.TLSv1_3\n"}, ["app.py:3"]),
    # Settled: what a server inherits, or has itself.
    "nginx_two_set": ({"a.conf": _SET, "b.conf": _SET}, []),
    "nginx_inherits": ({"nginx.conf": "http {\n" + _GROUP + _OPEN + "}\n"}, []),
    "nginx_conf_command": ({"nginx.conf": "http {\nssl_conf_command Groups X25519MLKEM768;\n" + _OPEN + "}\n"}, []),
    "nginx_included_into_http": ({"nginx.conf": "http {\n" + _GROUP + "include /etc/nginx/conf.d/*.conf;\n}\n",
                                  "conf.d/a.conf": _OPEN}, []),
    "nginx_group_of_an_include": ({"nginx.conf": "http {\ninclude tls.conf;\ninclude conf.d/*.conf;\n}\n",
                                   "tls.conf": _GROUP, "conf.d/a.conf": _OPEN}, []),
    "nginx_snippet": ({"a.conf": _OPEN.replace("}", " include snippets/tls.conf;\n}"),
                       "snippets/tls.conf": "ssl_protocols TLSv1.3;\n" + _GROUP}, []),
    "nginx_plain_server": ({"a.conf": _SET + "server {\n listen 80;\n return 301 https://$host;\n}\n"}, []),
    "apache_inherits": ({"a.conf": _APACHE_GROUP + _VHOST % ""}, []),
    "haproxy_default": ({"haproxy.cfg": "global\n ssl-default-bind-curves X25519MLKEM768:X25519\n"
                                        "frontend b\n bind :8443 ssl crt b.pem\n"}, []),
    "test_code_beside": ({"a.conf": _SET, "tests/b.conf": _OPEN}, []),
}
TREES.update({f"servers_{name}": files for name, (files, _) in SERVERS.items()})


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def scan(root: Path, name: str, symmetric: bool = False) -> dict:
    from qrp_mcp.scan import scan_directory
    return scan_directory(write(root / name, TREES[name]), symmetric=symmetric)


def answers() -> dict:
    from qrp_mcp import cyclonedx
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, files in TREES.items():
            case: dict = {"name": name, "files": files}
            for symmetric in (False,) if name.startswith("servers_") else (False, True):
                result = scan(Path(tmp), name, symmetric)
                document = cyclonedx.build(result)
                case["symmetric" if symmetric else "core"] = {
                    **{k: document.get(k) for k in KEPT}, "summary": result["summary"],
                    "key_exchange": (result.get("tls_termination") or {}).get("key_exchange")}
            out.append(case)
    return {"trees": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
