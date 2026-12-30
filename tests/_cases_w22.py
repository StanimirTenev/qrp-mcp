"""W22: a row of a public-key algorithm says `use` only where the operation was seen, and says which one. SHOWN, LOWERED and
MOVED: reason that gave the row its use -> name -> (file, text, the line by a piece of it, family, what is said). SHOWN: the row
stays a use and `use_shown_by` holds that text. LOWERED: `not_established` with `no_operation_seen`; the said text is the piece
that differs from the SHOWN twin. MOVED: the row at the constant is a mention and the use stands at another line. OTHERS: rows
of hashes and ciphers, which are not asked. HEADS: what the headline and each role say. The shapes are those of the libraries'
documentation (PyJWT, node:crypto, jose, jsonwebtoken, crypto/tls, x/crypto/ssh, OpenSSL, phpseclib, JCA, Kubernetes, Keycloak, nginx);
no text is copied from a project that was measured. `python tests/_cases_w22.py` prints what this checkout answers; `... fixture`
writes the Rust twin's fixture."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w22_proven.json"
Case = tuple[str, str, str, str, str]

_PEM = (ROOT / "tests/fixtures/row-200/certs/site.crt").read_text(encoding="utf-8").strip()
_PEM = _PEM[_PEM.index("-----BEGIN"):]
_PUB = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7VJTUt9Us8cKjMzEfYyjiWA4R
4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvuNMoSfm76oqFv
Ap8Gy0iz5sxjZmSnXyCdPEovGhLa0VzMaQ8s+CLOyS56YyCFGeJZqgtzJ6GR3eqo
YSW9b9UMvkBpZODSctWSNGj3P7jRFDO5VoTwCQAWbFnOjDfH5Ulgp2PKSQnSJP3A
-----END PUBLIC KEY-----"""
_GO = 'package a\n\nimport "crypto/tls"\n\n'

SHOWN: dict[str, dict[str, Case]] = {
    "option": {
        "js_sign": ("a.js", "const jwt = require('jsonwebtoken');\nconst t = jwt.sign(claims, key, { algorithm: 'RS256' });\n", "jwt.sign", "RSA", "jwt.sign"),
        "js_variable": ("b.js", "const jwt = require('jsonwebtoken');\nconst options = { algorithm: 'RS256', expiresIn: '1h' };\nconst t = jwt.sign(claims, key, options);\n", "const options", "RSA", "jwt.sign"),
        "js_header": ("d.js", "import { SignJWT } from 'jose';\nconst t = await new SignJWT(claims).setProtectedHeader({ alg: 'ES256' }).sign(key);\n", "SignJWT(", "ECDSA", "setProtectedHeader"),
        "js_webauthn": ("e.ts", "export const options = {\n  pubKeyCredParams: [\n    { type: 'public-key', alg: -257 },\n  ],\n};\n", "alg:", "RSA", "pubKeyCredParams"),
        "js_given_back": ("f.ts", "function paramsFor(alg: string) {\n  return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };\n}\nexport async function check(key, sig, data) {\n  return crypto.subtle.verify(paramsFor('x'), key, sig, data);\n}\n", "return {", "RSA", "subtle.verify"),
        "py_verify": ("a.py", "import jwt\n\nclaims = jwt.decode(token, key, algorithms=['RS256'])\n", "jwt.decode", "RSA", "jwt.decode"),
        "py_settings_with_key": ("b.py", "SIMPLE_JWT = {\n    'ALGORITHM': 'RS256',\n    'SIGNING_KEY': key,\n}\n", "ALGORITHM", "RSA", "with its key"),
        "go_config": ("a.go", _GO + "func f() *tls.Config {\n\treturn &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n}\n", "CurvePreferences", "X25519", "tls.Config"),
        "go_first_of_two": ("b.go", _GO + "var prefs = []tls.CurveID{tls.X25519, tls.CurveP256}\n\nfunc f() *tls.Config {\n\treturn &tls.Config{CurvePreferences: prefs}\n}\n", "var prefs", "X25519", "tls.Config"),
        "rs_validation": ("a.rs", "use jsonwebtoken::{decode, Algorithm, Validation};\n\nfn f() {\n    let v = Validation::new(Algorithm::RS256);\n    let t = decode::<Claims>(&token, &key, &v);\n}\n", "Validation::new", "RSA", ""),
    },
    "setting": {
        "kubernetes": ("a.yaml", "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n", "algorithm:", "RSA", "Kubernetes"),
        "nginx": ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n", "ssl_ecdh_curve", "X25519", "directive"),
        "cfssl": ("csr.json", '{\n  "CN": "a",\n  "key": {\n    "algo": "rsa",\n    "size": 2048\n  }\n}\n', '"algo"', "RSA", "cfssl"),
        "envoy": ("envoy.yaml", "tls_params:\n  ecdh_curves:\n    - X25519MLKEM768\n    - X25519\n", "MLKEM768", "ML-KEM", "Envoy"),
    },
    "command": {
        "openssl": ("a.sh", "openssl genrsa -out a.key 2048\n", "genrsa", "RSA", "openssl genrsa"),
        "openssl_two_lines": ("b.sh", "openssl req -x509 -nodes \\\n  -newkey rsa:2048 -keyout a.key -out a.crt\n", "-newkey", "RSA", "openssl req"),
        "cosign_default": ("k.sh", "#!/bin/sh\ncosign generate-key-pair --output-key-prefix release\n", "cosign", "ECDSA", "cosign generate-key-pair"),
        "ssh_keygen": ("c.sh", "ssh-keygen -t ed25519 -N '' -f key\n", "ssh-keygen", "Ed25519", "ssh-keygen -t"),
        "powershell": ("d.ps1", "$r = [System.Security.Cryptography.RSA]::Create(2048)\n", "Create", "RSA", ".NET"),
    },
    "argument_of_an_operation": {
        "node_sign": ("g.js", "const crypto = require('crypto');\nconst s = crypto.createSign('RSA-SHA256');\n", "createSign", "RSA", "createSign"),
    },
    "key_material": {
        "loaded_where_it_stands": ("a.py", f'from cryptography import x509\n\ncert = x509.load_pem_x509_certificate(b"""{_PEM}""")\n', "load_pem", "RSA", "load_pem_x509_certificate"),
        "key_file": ("site.crt", _PEM + "\n", "-----BEGIN", "RSA", "key file"),
    },
}

LOWERED: dict[str, dict[str, Case]] = {
    "option": {
        "cs_policy": ("A.cs", "class A {\n  void F() {\n    var policy = CreatePolicy(keyType: \"RSA\", keySize: 2048);\n  }\n}\n", "CreatePolicy", "RSA", "CreatePolicy"),
        "py_not_verified": ("a.py", "import jwt\n\nclaims = jwt.decode(token, key, algorithms=['RS256'], options={'verify_signature': False})\n", "jwt.decode", "RSA", "verify_signature"),
        "ts_given_back": ("f.ts", "function paramsFor(alg: string) {\n  return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };\n}\nexport function check() {\n  return render(paramsFor('x'));\n}\nexport const v = (k, s, d) => crypto.subtle.verify('x', k, s, d);\n", "return {", "RSA", "render("),
    },
    "setting": {
        "json_data": ("a.json", '{\n  "signing": "ECDSA-P256"\n}\n', "signing", "ECDSA", "signing"),
        "json_alg": ("plan.json", '{\n  "alg": "PS256"\n}\n', "alg", "RSA", "alg"),
    },
    "command": {
        "a_text_that_is_shown": ("g.py", "GUIDE = [\n    {\n        'title': 'x',\n        'command': 'ssh-keygen -t ed25519 -f key',\n    },\n]\n", "ssh-keygen", "Ed25519", "'command'"),
    },
    "key_material": {
        "json_data": ("a.json", '{\n  "answers": {"x5c": "' + _PEM.replace("\n", "\\n") + '"}\n}\n', "x5c", "RSA", "answers"),
    },
}

# name -> (file, text, the constant, the use, family, what is said)
MOVED: dict[str, tuple[str, str, str, str, str, str]] = {
    "cs_key_loaded": ("A.cs", f'class A {{\n  const string Pem = @"{_PEM}";\n  void F(RSA r) {{\n    r.ImportFromPem(Pem);\n  }}\n}}\n', "const string", "r.Import", "RSA", "ImportFromPem"),
    "go_group": ("a.go", f'package a\n\nimport "encoding/pem"\n\nvar (\n\tpub string = `{_PUB}`\n)\n\nfunc f() {{\n\tblock, _ := pem.Decode([]byte(pub))\n\t_ = block\n}}\n', "pub string", "pem.Decode", "RSA", "pem.Decode"),
    "php_member": ("a.php", "<?php\nuse Firebase\\JWT\\JWT;\nclass A {\n  private $alg = 'RS256';\n  function f($p, $k) {\n    return JWT::encode($p, $k, $this->alg);\n  }\n}\n", "private $alg", "JWT::encode", "RSA", "JWT.encode"),
    "c_macro": ("a.c", '#include <libssh/libssh.h>\n#define KEX "mlkem768x25519-sha256,curve25519-sha256"\n\nint f(ssh_session s)\n{\n\treturn ssh_options_set(s, SSH_OPTIONS_KEY_EXCHANGE, KEX);\n}\n', "#define KEX", "ssh_options_set", "ML-KEM", "offered"),
}
# The list stands in one file and the setter in another: (files, the constant's file and piece, the use's file and piece, family)
ABROAD = ({"p/groups.go": 'package p\n\nimport "crypto/tls"\n\nvar DefaultGroups = []tls.CurveID{\n\ttls.X25519MLKEM768,\n}\n',
           "p/server.go": 'package p\n\nimport "crypto/tls"\n\nfunc f() *tls.Config {\n\treturn &tls.Config{CurvePreferences: DefaultGroups}\n}\n'},
          ("p/groups.go", "tls.X25519MLKEM768"), ("p/server.go", "CurvePreferences"), "ML-KEM")

# Hashes and ciphers: the same shapes, and no row is asked.
OTHERS: dict[str, Case] = {
    "json_hash": ("a.json", '{\n  "digest": "sha1"\n}\n', "digest", "SHA1", ""),
    "js_hash": ("a.js", "const row = { hash: 'md5' };\nshow(row);\n", "const row", "MD5", ""),
    "sh_cipher": ("a.sh", "openssl enc -des3 -in a -out b\n", "des3", "3DES", ""),
}

_JSON_RSA = '{\n  "signing": "RS256"\n}\n'
_MLKEM = "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\nk = MLKEM768PrivateKey.generate()\n"
_SIGNS = "import jwt\n\nt = jwt.encode(claims, key, algorithm='RS256')\n"
_NAMES = '{\n  "signing": "ML-DSA-65"\n}\n'
# name -> (files, headline, (role, its readiness, what it could read, places))
HEADS: dict[str, tuple[dict[str, str], str, tuple[str, str, str | None, int]]] = {
    "only_rsa_without_proof": ({"profile.json": _JSON_RSA}, "not_established", ("signature", "none_found", "classical_only", 1)),
    "beside_a_kem": ({"profile.json": _JSON_RSA, "a.py": _MLKEM}, "not_established", ("signature", "none_found", "classical_only", 1)),
    "beside_a_signature": ({"profile.json": _JSON_RSA, "a.py": _SIGNS}, "classical_only", ("signature", "classical_only", None, 0)),
    "ml_dsa_without_proof": ({"profile.json": _NAMES, "a.py": _SIGNS}, "classical_only", ("signature", "classical_only", "hybrid_partial", 1)),
    "all_seen": ({"a.py": _SIGNS}, "classical_only", ("signature", "classical_only", None, 0)),
}


def files() -> dict[str, tuple[dict[str, str], str, str, str]]:
    """kind/reason/name -> (files, the path, the piece of the line, family)."""
    out = {f"{kind}/{reason}/{name}": ({c[0]: c[1]}, c[0], c[2], c[3])
           for kind, group in (("shown", SHOWN), ("lowered", LOWERED)) for reason, cases in group.items() for name, c in cases.items()}
    out |= {f"moved/constant/{name}": ({c[0]: c[1]}, c[0], c[2], c[4]) for name, c in MOVED.items()}
    out |= {f"others/any/{name}": ({c[0]: c[1]}, c[0], c[2], c[3]) for name, c in OTHERS.items()}
    out["moved/abroad/go"] = (ABROAD[0], *ABROAD[1], ABROAD[3])
    return out


def _tree(base: Path, texts: dict[str, str]) -> Path:
    for path, text in texts.items():
        (base / path).parent.mkdir(parents=True, exist_ok=True)
        (base / path).write_text(text, encoding="utf-8", newline="\n")
    return base


def _rows(doc: dict) -> list[list]:
    return [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r.get("use_shown_by"), r.get("description"), r.get("used_at")]
            for rows in doc["evidence"].values() for r in rows if r.get("algorithm") and r.get("path")]


def at(name: str, path: str, piece: str) -> int:
    return next(n for n, line in enumerate(files()[name][0][path].split("\n"), 1) if piece in line)


def answers(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    out: dict = {"trees": {}, "heads": {}}
    for n, (name, (texts, *_)) in enumerate(files().items()):
        out["trees"][name] = {"files": texts, "rows": _rows(scan_directory(_tree(root / str(n), texts), symmetric=True))}
    for name, (texts, *_) in HEADS.items():
        summary = scan_directory(_tree(root / name, texts), symmetric=True)["summary"]
        out["heads"][name] = {"files": texts, "said": [summary["pqc_readiness"], summary.get("readiness_open"), summary["by_role"]]}
    return json.loads(json.dumps(out))


if __name__ == "__main__":
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    else:
        for name, case in got["trees"].items():
            print(name, *[r[:6] for r in case["rows"] if r[2] == files()[name][3]], sep="\n    ")
        for name, case in got["heads"].items():
            print(name, json.dumps(case["said"]))
