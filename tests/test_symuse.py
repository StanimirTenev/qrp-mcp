"""Prototype A (symuse.py): every form once as a use and once as its look-alike."""

import json

import pytest

from qrp_mcp import cyclonedx, symuse
from qrp_mcp.scan import scan_directory


def rows(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    got = symuse.section([name], tmp_path)
    return [(r["line"], r["algorithm"], r.get("digest")) for r in got["places"]]


USES = [
    ("a.py", "import hashlib as h\nx = h.sha256(b'')\n", [(2, "SHA-256", None)]),
    ("a.py", "from hashlib import sha256\nclass K:\n    hash_algo = sha256\n", [(3, "SHA-256", None)]),
    ("a.py", "import hashlib\nhash_algo = hashlib.sha256\n", [(2, "SHA-256", None)]),
    ("a.py", "import hmac, hashlib\nhmac.new(k, m, hashlib.sha256)\n", [(2, "HMAC", "SHA-256")]),
    ("a.py", "import hashlib\nA = 'sha512'\nhashlib.new(A)\n", [(3, "SHA-512", None)]),
    ("a.py", "import hashlib\nhashlib.pbkdf2_hmac('sha1', p, s, 9)\n", [(2, "PBKDF2", "SHA1")]),
    ("a.go", 'package a\nimport (\n\t"crypto/hmac"\n\ts "crypto/sha256"\n)\nfunc f() { hmac.New(s.New, k) }\n',
     [(6, "HMAC", "SHA-256")]),
    ("A.java", 'import java.security.*;\nclass A { Object o = MessageDigest.getInstance("SHA-256"); }\n',
     [(2, "SHA-256", None)]),
    ("a.ts", "import { createHash as h } from 'node:crypto';\nh('sha256');\n", [(2, "SHA-256", None)]),
    ("a.js", "crypto.subtle.importKey('raw', k, {hash: 'SHA-256', name: 'HMAC'});\n",
     [(1, "HMAC", "SHA-256")]),
    ("A.cs", "using System.Security.Cryptography;\nclass A { void F() { var h = SHA256.Create(); } }\n",
     [(2, "SHA-256", None)]),
    ("a.rs", "use sha2::{Digest, Sha256};\nuse hmac::Hmac;\ntype H = Hmac<Sha256>;\n"
             "fn f() { H::new_from_slice(k); Sha256::digest(b); }\n",
     [(4, "HMAC", "SHA-256"), (4, "SHA-256", None)]),
    ("a.c", "void f(void) {\n  HMAC_Init_ex(c, k, n, EVP_sha256(), NULL);\n  md = EVP_sha512();\n}\n",
     [(2, "HMAC", "SHA-256"), (3, "SHA-512", None)]),
    ("a.c", 'static M m = {\n  "hmac-sha2-256",\n};\n', [(2, "HMAC", "SHA-256")]),
    ("a.go", 'package a\nimport "fmt"\nvar q = `UPDATE t SET h = sha256(x)`\n', [(3, "SHA-256", None)]),
    ("sshd_config", "Ciphers aes256-ctr\n", [(1, "AES", None)]),
]


@pytest.mark.parametrize("name,text,expected", USES)
def test_a_use_is_listed(tmp_path, name, text, expected):
    assert rows(tmp_path, name, text) == expected


@pytest.mark.parametrize("name,text", [
    ("a.py", "from hashlib import sha256\n"),
    ("a.py", "import hashlib\nif a == hashlib.sha256: pass\n"),
    ("a.py", "import hashlib\nn = hashlib.sha256().digest_size\n"),
    ("a.py", "from cryptography.hazmat.primitives.hashes import SHA256\ndef f(x: SHA256): isinstance(x, SHA256)\n"),
    ("a.py", "def sha256(x): return x\nsha256(1)\n"),
    ("a.py", "# hashlib.sha256()\ns = 'use hashlib.sha256()'\n"),
    ("a.go", 'package a\nimport "crypto/sha256"\nvar n = sha256.Size\n'),
    ("a.go", 'package a\nimport "x.org/my/sha256"\nvar n = sha256.New()\n'),
    ("A.java", "import java.security.MessageDigest;\nclass A { MessageDigest sha256; }\n"),
    ("A.cs", "using System.Security.Cryptography;\nclass A { SHA256 h; void F(SHA256 x) { var y = (SHA256)x; } }\n"),
    ("a.rs", "use sha2::Sha256;\nstruct A { h: Sha256 }\n"),
    ("a.c", "int SHA256(const char *d);\n#define X EVP_sha256()\n"),
    ("a.c", "void f(void) { if(md == EVP_sha256()) return; EVP_MD_CTX_free(c); }\n"),
    ("a.c", 'void f(void) { if(!strcmp(n, "aes256-ctr")) return; }\n'),
    ("a.js", "crypto.createSign('RSA-SHA256');\n"),
    ("a.go", 'package a\nimport "fmt"\nvar q = "call sha256(x) here"\n'),
    ("package-lock.json", '{"hash": "sha256"}\n'),
])
def test_a_look_alike_is_not(tmp_path, name, text):
    assert rows(tmp_path, name, text) == []


def test_off_by_default_and_moves_nothing_when_on(tmp_path):
    (tmp_path / "a.py").write_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b'')\ns = hashlib.sha256(b'')\n")
    off, on = scan_directory(tmp_path), scan_directory(tmp_path, symmetric=True)
    assert "symmetric" not in off
    for key in ("findings", "evidence", "findings_fingerprint"):
        assert off[key] == on[key]
    a, b = cyclonedx.build(off), cyclonedx.build(on)
    names = [c["name"] for c in b["components"] if c["type"] == "cryptographic-asset"]
    assert names.count("MD5") == 1 and "SHA-256" in names
    rsa = [[c for c in d["components"] if c["name"].startswith("RSA")] for d in (a, b)]
    assert rsa[0] and rsa[0] == rsa[1]
    assert json.dumps(b) == json.dumps(cyclonedx.build(scan_directory(tmp_path, symmetric=True)))


def test_found_on_unseen_trees(tmp_path):
    assert rows(tmp_path, "a.rs", "use ring::digest::{digest, SHA256};\nfn f() { digest(&SHA256, b); }\n") \
        == [(2, "SHA-256", None)]
    assert rows(tmp_path, "a.c", "void f(void) {\n n = EVP_MD_size(EVP_sha1());\n}\n") == []
    assert rows(tmp_path, "b.js", "if (a !== crypto.hash('sha256', t)) {}\n") == [(1, "SHA-256", None)]
    assert rows(tmp_path, "A.cs", "using System.Security.Cryptography;\nclass A { object d = new Sha1Digest (); }\n") == []
