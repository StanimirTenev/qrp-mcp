"""W28: the algorithm comes from the argument that chooses it, literals that stand together are one name, the signature
names of Windows and .NET, and the files that were not read. FAULTS read otherwise on the start commit; TWINS must not
change. `python tests/_cases_w28.py fixture` writes the answers the Rust twin is held to."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w28_chosen.json"

U, M, N = "use", "mention", "not_established"
_PY = "import hashlib\nimport hmac\n\n\ndef f(k, m, name):\n    "
_JS = "const crypto = require('crypto');\n"
_GO = 'package a\n\nimport (\n\t"crypto/hmac"\n\t"crypto/sha256"\n\t"golang.org/x/crypto/pbkdf2"\n)\n\nfunc f(d []byte) {\n\t'
_JAVA = "import java.security.MessageDigest;\nimport javax.crypto.Mac;\nimport javax.crypto.spec.SecretKeySpec;\nclass A { void f(String bits) throws Exception {\n    "
_CS = "using System.Security.Cryptography;\nclass A { void F(byte[] salt, byte[] d) {\n    "
_C = "#include <openssl/evp.h>\n#include <openssl/hmac.h>\nvoid f(void) {\n    "
_RB = "require 'openssl'\n"
_RS = "use hmac::{Hmac, Mac};\nuse sha2::Sha256;\nfn f() {\n    "

# name: (file, text, line, [(algorithm, use, reason)] of source_code, [(algorithm, digest)] of the hash and cipher section)
Case = tuple[str, str, int, list[tuple[str, str, str]], list[tuple[str, "str | None"]]]
_TEXT_MD5, _TEXT_SHA1 = ("MD5", M, "text"), ("SHA1", M, "text")
FAULTS: dict[str, Case] = {
    # 1161: the key, the message and the data choose nothing
    "hmac_digest": ("a.py", _PY + 'return hmac.digest(b"abc", b"md5", "sha384")\n', 6, [_TEXT_MD5], [("HMAC", "SHA-384")]),
    "hmac_message": ("a.py", _PY + 'hmac.new(k, b"sha1", hashlib.sha256)\n', 6, [_TEXT_SHA1], [("HMAC", "SHA-256")]),
    "hmac_key": ("a.py", _PY + 'hmac.new(b"md5", b"x", "sha512")\n', 6, [_TEXT_MD5], [("HMAC", "SHA-512")]),
    "hashlib_data": ("a.py", _PY + 'hashlib.new("sha256", b"md5")\n', 6, [_TEXT_MD5], [("SHA-256", None)]),
    "hashlib_open": ("a.py", _PY + 'hashlib.new(name, b"md5")\n', 6, [_TEXT_MD5], [("hash", None)]),
    "hmac_open": ("a.py", _PY + 'hmac.new(b"md5", m, name)\n', 6, [_TEXT_MD5], [("HMAC", None)]),
    "hmac_by_keyword": ("a.py", _PY + 'hmac.new(key=b"md5", msg=m, digestmod="sha384")\n', 6, [_TEXT_MD5], [("HMAC", "SHA-384")]),
    "pbkdf2_password": ("a.py", _PY + 'hashlib.pbkdf2_hmac("sha256", b"md5", b"sha1", 1000)\n', 6, [_TEXT_SHA1, _TEXT_MD5], [("PBKDF2", "SHA-256")]),
    "node_hmac": ("a.js", _JS + "crypto.createHmac('sha256', 'md5');\n", 2, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    "node_pbkdf2": ("a.js", _JS + "crypto.pbkdf2Sync('md5', salt, 1000, 32, 'sha512');\n", 2, [_TEXT_MD5], [("PBKDF2", "SHA-512")]),
    "go_hmac": ("a.go", _GO + 'hmac.New(sha256.New, []byte("md5"))\n}\n', 10, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    "go_pbkdf2": ("a.go", _GO + 'pbkdf2.Key([]byte("md5"), d, 4096, 32, sha256.New)\n}\n', 10, [_TEXT_MD5], [("PBKDF2", "SHA-256")]),
    "java_key": ("A.java", _JAVA + 'new SecretKeySpec("md5".getBytes(), "HmacSHA256");\n}}\n', 5, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    "dotnet_hmac": ("a.cs", _CS + 'IncrementalHash.CreateHMAC(HashAlgorithmName.SHA384, Encoding.UTF8.GetBytes("md5"));\n}}\n', 3, [_TEXT_MD5], [("HMAC", "SHA-384")]),
    "dotnet_pbkdf2": ("a.cs", _CS + 'new Rfc2898DeriveBytes("md5", salt, 1000, HashAlgorithmName.SHA256);\n}}\n', 3, [_TEXT_MD5], [("PBKDF2", "SHA-256")]),
    "openssl_hmac": ("a.c", _C + 'HMAC(EVP_sha384(), "md5", strlen("md5"), d, n, out, &len);\n}\n', 4, [_TEXT_MD5], [("HMAC", "SHA-384")]),
    "openssl_pbkdf2": ("a.c", _C + 'PKCS5_PBKDF2_HMAC("md5", 3, salt, 8, 1000, EVP_sha256(), 32, out);\n}\n', 4, [_TEXT_MD5], [("PBKDF2", "SHA-256")]),
    "php_hmac": ("a.php", "<?php\nhash_hmac('sha256', 'md5', $k);\n", 2, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    "php_hmac_open": ("a.php", "<?php\nhash_hmac($a, 'md5', $k);\n", 2, [_TEXT_MD5], [("HMAC", None)]),
    "ruby_hmac": ("a.rb", _RB + "OpenSSL::HMAC.hexdigest('SHA256', 'md5', d)\n", 2, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    "ruby_kdf": ("a.rb", _RB + "OpenSSL::KDF.pbkdf2_hmac('md5', salt: s, iterations: 1, length: 32, hash: 'SHA256')\n", 2, [_TEXT_MD5], [("PBKDF2", "SHA-256")]),
    "rust_hmac": ("a.rs", _RS + 'let mac = Hmac::<Sha256>::new_from_slice(b"md5").unwrap();\n}\n', 4, [_TEXT_MD5], [("HMAC", "SHA-256")]),
    # 1162: literals that stand together
    "joined_beside": ("a.py", _PY + 'hashlib.new("sha" "384", m)\n', 6, [], [("SHA-384", None)]),
    "joined_plus": ("a.py", _PY + 'hashlib.new("sha" + "384", m)\n', 6, [], [("SHA-384", None)]),
    "joined_two_lines": ("a.py", _PY + 'hashlib.new("sha"\n                "384", m)\n', 6, [], [("SHA-384", None)]),
    "joined_constant": ("a.py", 'import hashlib\nALG = "sha" + "384"\nh = hashlib.new(ALG)\n', 3, [], [("SHA-384", None)]),
    "joined_js": ("a.js", _JS + "crypto.createHash('sha' + '384');\n", 2, [], [("SHA-384", None)]),
    "joined_java": ("A.java", _JAVA + 'MessageDigest.getInstance("SHA-" + "384");\n}}\n', 5, [], [("SHA-384", None)]),
    "joined_c": ("a.c", _C + 'EVP_get_digestbyname("sha" "384");\n}\n', 4, [], [("SHA-384", None)]),
    "joined_php": ("a.php", "<?php\nhash('sha' . '384', $d);\n", 2, [], [("SHA-384", None)]),
    "joined_ruby": ("a.rb", _RB + "OpenSSL::Digest.new('sha' '384')\n", 2, [], [("SHA-384", None)]),
    "part_of_a_name": ("a.py", _PY + 'hashlib.new("sha" + name, m)\n', 6, [], [("hash", None)]),
    "part_behind": ("a.py", _PY + 'hashlib.new(name + "sha", m)\n', 6, [], [("hash", None)]),
    "part_in_a_constant": ("a.py", 'import hashlib\nPRE = "sha"\nh = hashlib.new(PRE + "384")\n', 3, [], [("hash", None)]),
    "part_grown": ("a.py", 'import hashlib\nalg = "sha"\nalg += "384"\nh = hashlib.new(alg)\n', 4, [], [("hash", None)]),
    "part_macro": ("a.c", _C + 'EVP_get_digestbyname("sha" BITS);\n}\n', 4, [], [("hash", None)]),
    "part_java": ("A.java", _JAVA + 'MessageDigest.getInstance("SHA-" + bits);\n}}\n', 5, [], [("hash", None)]),
    "part_of_des": ("a.php", "<?php\nopenssl_encrypt($d, 'des-' . $mode, $k);\n", 2, [], [("cipher", None)]),
    "part_of_an_hmac": ("A.java", _JAVA + 'Mac.getInstance("HmacSHA" + bits);\n}}\n', 5, [], [("HMAC", None)]),
    # 1166: SignatureAlgorithm.FriendlyName
    **{f"friendly_{n}": ("a.py", f'sign(data, alg="{n}")\n', 1, [("RSA", U, "option")], []) for n in ("sha256RSA", "sha384RSA", "sha512RSA")},
    "friendly_compared": ("a.cs", 'class A { bool F(X509Certificate2 c) {\n    return c.SignatureAlgorithm.FriendlyName == "sha256RSA";\n}}\n', 2, [("RSA", M, "comparison")], []),
}
TWINS: dict[str, Case] = {
    "md5_stays": ("a.py", _PY + "hashlib.md5(m)\n", 6, [("MD5", U, "operation")], [("MD5", None)]),
    "md5_by_name": ("a.py", _PY + 'hashlib.new("md5", m)\n', 6, [("MD5", U, "argument_of_an_operation")], [("MD5", None)]),
    "hmac_md5": ("a.py", _PY + 'hmac.new(k, m, "md5")\n', 6, [("MD5", U, "argument_of_an_operation")], [("HMAC", "MD5")]),
    "hmac_md5_twice": ("a.py", _PY + 'hmac.new(b"md5", m, "md5")\n', 6, [("MD5", U, "argument_of_an_operation")], [("HMAC", "MD5")]),
    "hmac_md5_by_keyword": ("a.py", _PY + 'hmac.new(k, digestmod="md5", msg=m)\n', 6, [("MD5", U, "argument_of_an_operation")], [("HMAC", "MD5")]),
    "hash_inside_the_data": ("a.py", _PY + 'hmac.new(k, hashlib.new("md5", m).digest(), "sha256")\n', 6, [("MD5", U, "argument_of_an_operation")], [("HMAC", "SHA-256"), ("MD5", None)]),
    "own_function": ("a.py", _PY + 'digest(b"abc", b"md5", "sha384")\n', 6, [("MD5", N, "argument")], []),
    "constant": ("a.py", 'import hmac\nALG = "sha256"\nh = hmac.new(b"k", b"m", ALG)\n', 3, [], [("HMAC", "SHA-256")]),
    "constant_md5": ("a.py", 'import hashlib\nALG = "md5"\nh = hashlib.new(ALG)\n', 3, [("MD5", U, "operation")], [("MD5", None)]),
    "held_in_a_name": ("a.py", _PY + "h = hashlib.sha256\n    hmac.new(k, m, h)\n", 7, [], [("HMAC", "SHA-256")]),
    "java_mac": ("A.java", _JAVA + 'Mac.getInstance("HmacSHA256");\n}}\n', 5, [], [("HMAC", "SHA-256")]),
    "java_md5": ("A.java", _JAVA + 'MessageDigest.getInstance("MD5");\n}}\n', 5, [("MD5", U, "argument_of_an_operation")], [("MD5", None)]),
    "openssl_md5": ("a.c", _C + "HMAC(EVP_md5(), k, 16, d, n, out, &len);\n}\n", 4, [("MD5", U, "argument_of_an_operation")], [("HMAC", "MD5")]),
    "php_md5": ("a.php", "<?php\nhash_hmac('md5', $d, 'sha256');\n", 2, [("MD5", U, "argument_of_an_operation")], [("HMAC", "MD5")]),
    "ruby_new": ("a.rb", _RB + "OpenSSL::HMAC.new(key, 'SHA256')\n", 2, [], [("HMAC", "SHA-256")]),
    "perl_sha": ("a.pl", "use Digest::SHA;\nmy $h = Digest::SHA->new(256);\n", 2, [], [("SHA-256", None)]),
    "webcrypto": ("a.js", "crypto.subtle.importKey('raw', key, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);\n", 1, [], [("HMAC", "SHA-256")]),
    "two_strings": ("a.py", _PY + 'for a in ("sha256", "sha512"):\n        pass\n    hashlib.new("sha1", m)\n', 8, [("SHA1", U, "argument_of_an_operation")], [("SHA1", None)]),
    "joined_hmac": ("A.java", _JAVA + 'Mac.getInstance("Hmac" + "SHA256");\n}}\n', 5, [], [("HMAC", "SHA-256")]),
    "family_and_open_size": ("a.php", "<?php\nopenssl_encrypt($d, 'aes-' . $bits . '-gcm', $k);\n", 2, [], [("AES", None)]),
    "x509_name": ("a.py", 'sign(data, alg="sha256WithRSAEncryption")\n', 1, [("RSA", U, "option")], []),
    "friendly_sha1": ("a.py", 'sign(data, alg="sha1RSA")\n', 1, [("SHA1", U, "option"), ("RSA", U, "option")], []),
    "friendly_md5": ("a.py", 'sign(data, alg="md5RSA")\n', 1, [("MD5", U, "option"), ("RSA", U, "option")], []),
    "friendly_dsa": ("a.py", 'sign(data, alg="sha1DSA")\n', 1, [("SHA1", U, "option"), ("DSA", U, "option")], []),
    **{f"friendly_{n}": ("a.py", f'sign(data, alg="{n}")\n', 1, [("ECDSA", U, "option")], []) for n in ("sha256ECDSA", "sha384ECDSA", "sha512ECDSA")},
    "friendly_pss": ("a.py", 'sign(data, alg="RSASSA-PSS")\n', 1, [("RSA", U, "option")], []),
    "logo_is_no_name": ("a.py", 'show("sha256RSAlogo")\n', 1, [], []),
}
# 1011: a tree with files that are not read, each kind a stored tree can hold.
UNREAD = {"app.py": "import hashlib\nhashlib.md5(b'a')\n", "photo.png": "no picture", "lib/tool.wasm": "x", "data.bin2": "x", "keys/store.jks": "not a store", "keys/broken.pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
          "node_modules/x/i.js": "md5()\n", "bom.json": '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}\n'}


def write(root: Path, files: dict[str, str]) -> Path:
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8", newline="\n")
    return root


def scan(root: Path, symmetric: bool = True) -> dict[str, Any]:
    from qrp_mcp.scan import scan_directory
    return json.loads(json.dumps(scan_directory(str(root), symmetric=symmetric)))


def rows(result: dict[str, Any]) -> list[list[Any]]:
    return [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["description"]] for r in result["evidence"]["source_code"]]


def places(result: dict[str, Any]) -> list[list[Any]]:
    return [[r["path"], r["line"], r["algorithm"], r.get("digest"), r.get("bits"), r.get("mode"), r["symbol"], r["use"]] for r in result["symmetric"]["places"]]


def not_read(result: dict[str, Any]) -> list[list[Any]]:
    """Every file the scan names as not read, or not wholly, with the reason: what two engines must agree on."""
    c = result["coverage"]
    out = [[r["reason"], p] for r in c["not_examined"] for p in r.get("paths") or [f"{r['count']} not named"] * bool(r["count"])]
    out += [["directory_not_entered", p] for p in c["directories_not_entered"]["paths"]]
    out += [[c["symlinks_not_followed"]["reason"], p] for p in c["symlinks_not_followed"]["paths"]]
    out += [[c["examined_without_result"]["reason"], p] for p in c["examined_without_result"]["paths"]]
    out += [[f"{i['label']}: {i['reason']}, line {i['line']}", i["path"]] for i in c["examined_partly"]["items"]]
    out += [["excluded directory", p] for d in c["scope"]["files_excluded_before_counting"]["directories"] for p in d.get("paths") or [d["directory"]]]
    return sorted(json.loads(json.dumps(out)), key=json.dumps)


def answers(tmp: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, (path, text, *_) in {**FAULTS, **TWINS}.items():
        result = scan(write(tmp / name, {path: text}))
        out[name] = {"files": {path: text}, "rows": rows(result), "places": places(result), "open": result["symmetric"]["algorithm_not_established"],
                     "counts": [result["use_counts"], result["symmetric"]["use_counts"]]}
    return {"cases": out, "unread": {"files": UNREAD, "not_read": not_read(scan(write(tmp / "unread", UNREAD)))}}


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
