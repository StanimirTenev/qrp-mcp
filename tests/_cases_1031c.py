"""Third set of inputs of row 1031, shared with the Rust twin (crates/qrpscan/tests/fixtures/row1031c.json): what the called function
does is read from its body, and a name alone is no proof. name -> (files, the file and the line looked at, the family, what `use` must be).
Each shape that is no use has a twin where the function of the same name operates.
Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1031c.json"
M, U, N = "mention", "use", "not_established"

# Other code of the family beside it, so that the line is a row at all.
RSA_C = "void other(void) {\n    RSA_generate_key_ex(r, 2048, e, 0);\n}\n"
CALL = "int f(key *k) {\n    return my_rsa_verify(k);\n}\n"
LADDER = """static void rsa_modexp(uint32_t *r, const uint32_t *a, const uint32_t *n, int bits) {
    int i;
    for (i = bits - 1; i >= 0; i--) {
        square(r, n);
        if ((a[i / 32] >> 5) & 1) r[i] = (r[i] * a[i]) % n[0];
    }
}
"""


def _c(body: str, call: str = CALL, more: str = RSA_C) -> tuple:
    return {"a.c": call + more, "b.c": body}, "a.c", 2, "RSA"


def _go(helper: str, call: str = "rsaVerify(k)", imports: str = '"crypto/rsa"') -> tuple:
    return {"a.go": f"package a\n\nfunc f() bool {{\n\treturn {call}\n}}\n", "b.go": f"package a\n\nimport (\n\t{imports}\n)\n\n{helper}\n"}, "a.go", 4, "RSA"


def _rs(helper: str, call: str = "rsa_verify(k)") -> tuple:
    return {"a.rs": f"use rsa::RsaPrivateKey;\nfn f(k: &K) -> bool {{\n    {call}\n}}\n", "b.rs": helper}, "a.rs", 3, "RSA"


def _java(helper: str) -> tuple:
    return {"A.java": "class A {\n  boolean f(byte[] k) throws Exception {\n    return Helper.rsaVerify(k);\n  }\n}\n",
            "Helper.java": "import java.security.Signature;\nclass Helper {\n" + helper + "\n}\n"}, "A.java", 3, "RSA"


def _cs(helper: str) -> tuple:
    return {"A.cs": "class A {\n  bool F(byte[] k) {\n    return Helper.RsaVerify(k);\n  }\n}\n",
            "Helper.cs": "using System.Security.Cryptography;\nclass Helper {\n" + helper + "\n}\n"}, "A.cs", 3, "RSA"


CASES = {
    # -- C: the body settles it
    "c_reads_only": (*_c("int my_rsa_verify(const key *k) {\n    return k != 0 && k->bits >= 2048;\n}\n"), M),
    "c_reads_only_twin": (*_c("int my_rsa_verify(const key *k) {\n    return RSA_verify(NID_sha256, k->m, 32, k->s, 256, k->rsa);\n}\n"), U),
    "c_three_deep": (*_c("static int one(key *k) { return RSA_verify(NID_sha256, k->m, 32, k->s, 256, k->rsa); }\nstatic int two(key *k) { return one(k); }\n"
                         "static int three(key *k) { return two(k); }\nint my_rsa_verify(key *k) { return three(k); }\n"), U),
    "c_four_deep": (*_c("static int one(key *k) { return RSA_verify(NID_sha256, k->m, 32, k->s, 256, k->rsa); }\nstatic int two(key *k) { return one(k); }\n"
                        "static int three(key *k) { return two(k); }\nstatic int four(key *k) { return three(k); }\nint my_rsa_verify(key *k) { return four(k); }\n"), N),
    "c_nowhere_defined": (*_c("int g(void) { return 0; }\n"), N),
    "c_prototype_only": (*_c("int my_rsa_verify(key *k);\n"), N),
    "c_unknown_inside": (*_c("int my_rsa_verify(key *k) {\n    return k != 0 && vendor_rsa_verify(k);\n}\n"), N),
    "c_pointer_inside": (*_c("int my_rsa_verify(key *k) {\n    return k != 0 && k->method->run(k) == 1;\n}\n"), N),
    "c_in_a_comment": (*_c("int my_rsa_verify(const key *k) {\n    /* RSA_verify(k) is done by the caller */\n    return k != 0 && k->bits >= 2048;\n}\n"), M),
    "c_in_a_string": (*_c("int my_rsa_verify(const key *k) {\n    if (k == 0) puts(\"RSA_verify(k)\");\n    return k != 0;\n}\n"), M),
    "c_fills_its_argument": (*_c("int my_rsa_verify(key *k) {\n    k->state = 0;\n    return k->bits == 2048;\n}\n"), N),
    "c_a_stub": (*_c("int my_rsa_verify(key *k) {\n    return -1;\n}\n"), N),
    # definitions of one name that do not agree, and that do
    "c_two_differ": (*_c("#ifdef A\nint my_rsa_verify(key *k) { return RSA_verify(1, k->m, 32, k->s, 256, k->r); }\n#else\nint my_rsa_verify(key *k) { return k != 0; }\n#endif\n"), N),
    "c_two_agree": (*_c("#ifdef A\nint my_rsa_verify(key *k) { return RSA_verify(1, k->m, 32, k->s, 256, k->r); }\n#else\n"
                        "int my_rsa_verify(key *k) { return mbedtls_rsa_pkcs1_verify(k->c, 0, 0, 32, k->m, k->s); }\n#endif\n"), U),
    # a macro is what it expands to
    "c_macro_check": (*_c("#define MY_RSA_VERIFY(k) rsa_check(k)\nint rsa_check(const key *k) {\n    return k->n <= 5 && k->n >= 1;\n}\n", CALL.replace("my_rsa_verify", "MY_RSA_VERIFY")), M),
    "c_macro_call": (*_c("#define my_rsa_verify(k) RSA_verify(NID_sha256, (k)->m, 32, (k)->s, 256, (k)->rsa)\n"), U),
    "c_macro_renames": (*_c("#define my_rsa_verify other_rsa_verify\nint other_rsa_verify(key *k) { return RSA_verify(1, k->m, 32, k->s, 256, k->rsa); }\n"), U),
    # -- the implementation of an algorithm inside the tree
    "c_own_rsa": (*_c(LADDER + "int my_rsa_verify(key *k) {\n    rsa_modexp(k->out, k->e, k->n, 2048);\n    return k->out[0] == k->m[0];\n}\n"), U),
    "c_own_curve": ({"a.c": "int f(k *k) {\n    return ed25519_sign(k->sig, k->m, k->sk);\n}\n", "ed25519.c":
                     "static void fe_mul(int64_t *h, const int64_t *f, const int64_t *g) {\n    int64_t c = f[0] * g[0];\n    h[1] += c >> 26;\n    h[0] = c - ((c >> 26) << 26);\n}\n"
                     "static void ge_scalarmult(ge *r, const uint8_t *a) {\n    fe_mul(r->X, r->Y, r->Z);\n}\nint ed25519_sign(uint8_t *sig, const uint8_t *m, const uint8_t *sk) {\n    ge R;\n    ge_scalarmult(&R, sk);\n    return 0;\n}\n"},
                    "a.c", 2, "Ed25519", U),
    "c_own_curve_check": ({"a.c": "int f(k *k) {\n    return ed25519_fe_verify(k->sig);\n}\nint g(k *k) {\n    return crypto_sign_ed25519_keypair(k->pk, k->sk);\n}\n", "ed25519.c":
                           "int ed25519_fe_verify(const fe *a) {\n    CHECK(a->n[0] <= 0xFFFFFF);\n    return a->magnitude <= 32;\n}\n"}, "a.c", 2, "Ed25519", M),
    "c_own_md5": ({"a.c": "void f(ctx *c) {\n    md5_update(c, buf, 64);\n}\n", "md5.c":
                   "#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))\nstatic void step(uint32_t *s, const uint8_t *p) {\n    s[0] = (s[1] ^ s[2]) + ROTL(s[3], 7);\n    s[1] ^= p[0] << 8;\n}\n"
                   "void md5_update(ctx *c, const uint8_t *p, size_t n) {\n    step(c->s, p);\n}\n"}, "a.c", 2, "MD5", U),
    # a name that says nothing, whose body operates
    "c_plain_name": (*_c("int my_rsa_job(key *k) {\n    return RSA_sign(NID_sha256, k->m, 32, k->s, &k->n, k->rsa);\n}\n", CALL.replace("my_rsa_verify", "my_rsa_job")), U),
    "c_plain_name_twin": (*_c("int my_rsa_job(key *k) {\n    return k->n;\n}\n", CALL.replace("my_rsa_verify", "my_rsa_job")), N),
    # -- the other languages
    "go_reaches": (*_go("func rsaVerify(k *rsa.PublicKey) bool {\n\treturn rsa.VerifyPKCS1v15(k, 0, nil, nil) == nil\n}"), U),
    "go_reads_only": (*_go("func rsaVerify(k *rsa.PublicKey) bool {\n\treturn k != nil && k.E == 65537\n}"), M),
    "go_nowhere": (*_go("func other() {}"), N),
    "go_own_package": (*_go("func rsaVerify(k *K) bool {\n\treturn rsa.VerifyPKCS1v15(k, 0, nil, nil) == nil\n}", imports='"example.com/tree/internal/keys"'), U),
    "rs_reaches": (*_rs("use rsa::Pkcs1v15Sign;\npub fn rsa_verify(k: &K) -> bool {\n    let s = rsa::Pkcs1v15Sign::verify(k);\n    s.is_ok()\n}\n"), U),
    "rs_reads_only": (*_rs("pub fn rsa_verify(k: &K) -> bool {\n    k.e == 65537 && k.n != 0\n}\n"), M),
    "java_reaches": (*_java("  static boolean rsaVerify(byte[] k) throws Exception {\n    Signature s = Signature.getInstance(\"SHA256withRSA\");\n    return s.verify(k);\n  }"), U),
    "java_reads_only": (*_java("  static boolean rsaVerify(byte[] k) throws Exception {\n    return k != null;\n  }"), M),
    "java_own_rsa": (*_java("  static boolean rsaVerify(byte[] k) {\n    return new BigInteger(k).modPow(E, N).equals(M);\n  }"), U),
    "cs_reaches": (*_cs("  public static bool RsaVerify(byte[] k) {\n    using (var r = RSA.Create()) { return r.VerifyData(k, k, H, P); }\n  }"), U),
    # a call goes to its own package or type, not to any function of that name
    "go_errors_new": (*_go("func rsaVerify(k *K) error {\n\tif k.E != 65537 {\n\t\treturn errors.New(\"e\")\n\t}\n\treturn nil\n}\n\nfunc New(k *rsa.PublicKey) error {\n\treturn rsa.VerifyPKCS1v15(k, 0, nil, nil)\n}",
                           "rsaVerify(k) == nil", '"crypto/rsa"\n\t"errors"'), M),
    "go_package_new": (*_go("func rsaVerify(k *K) error {\n\tif k.E != 65537 {\n\t\treturn New(k.pub)\n\t}\n\treturn nil\n}\n\nfunc New(k *rsa.PublicKey) error {\n\treturn rsa.VerifyPKCS1v15(k, 0, nil, nil)\n}",
                            "rsaVerify(k) == nil"), U),
    "go_builds_an_object": (*_go("func rsaSign(k *K) *S {\n\treturn &S{k.n != nil}\n}", "rsaSign(k) != nil"), N),
    "java_other_class": ({"A.java": "class A {\n  boolean f(byte[] k) throws Exception {\n    return Helper.rsaVerify(k);\n  }\n}\n", "Other.java":
                          "class Other {\n  static boolean rsaVerify(byte[] k) {\n    return k != null;\n  }\n}\n"}, "A.java", 3, "RSA", N),
    # #if AT_LEAST(1, 1) is no call of the body and no definition
    "c_if_line": (*_c("int my_rsa_verify(const key *k) {\n#if RSA_verify(1, 1)\n    k = k;\n#endif\n    return k != 0 && k->bits >= 2048;\n}\n"), M),
    "c_if_line_twin": (*_c("int my_rsa_verify(const key *k) {\n#if AT_LEAST(1, 1)\n    return RSA_verify(1, k->m, 32, k->s, 256, k->rsa);\n#endif\n    return 0;\n}\n"), U),
    # definitions that differ are no proof for a name that says nothing
    "c_plain_name_mixed": (*_c("#ifdef A\nint my_rsa_job(key *k) { return RSA_sign(1, k->m, 32, k->s, &k->n, k->rsa); }\n#else\nint my_rsa_job(key *k) { return vendor_rsa_sign(k); }\n#endif\n",
                               CALL.replace("my_rsa_verify", "my_rsa_job")), N),
    # -- the key a cast names, a key written as text, and constants of another function or type
    "c_cast_key": ({"a.c": "int f(void *key) {\n    return wc_ecc_verify_hash(s, 64, h, 32, &r, (ecc_key *)key);\n}\n"}, "a.c", 2, "EC", U),
    "c_cast_key_twin": ({"a.c": "int f(void *key) {\n    return keep_it(s, (ecc_key *)key);\n}\nint g(ecc_key *k) {\n    return wc_ecc_make_key(r, 32, k);\n}\n"}, "a.c", 2, "EC", M),
    "py_public_key_text": ({"a.py": "KEYS = {\"host\": \"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAb\"}\n"}, "a.py", 1, "ECDSA", N),
    "py_public_key_twin": ({"a.py": "KEYS = {\"host\": \"ecdsa-sha2-nistp256 is the type of the key of the host\"}\n"}, "a.py", 1, "ECDSA", M),
    "py_constant_same_function": ({"a.py": "import hashlib\n\n\ndef f(d):\n    alg = \"sha1\"\n    return hashlib.new(alg, d)\n"}, "a.py", 5, "SHA1", U),
    "py_constant_other_function": ({"a.py": "import hashlib\n\n\ndef f():\n    alg = \"sha1\"\n    show(1)\n\n\ndef g(alg, d):\n    return hashlib.new(alg, d)\n"}, "a.py", 5, "SHA1", N),
    "cs_reads_only": (*_cs("  public static bool RsaVerify(byte[] k) {\n    return k != null;\n  }"), M),
}


def write(root: Path) -> None:
    for name, (files, *_) in CASES.items():
        for file, text in files.items():
            path = root / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    from qrp_mcp.scan import scan_directory
    out: dict[str, list[dict]] = {}
    for name, (_, file, line, family, _) in CASES.items():
        evidence = scan_directory(root / name)["evidence"]
        out[name] = [r for v in evidence.values() for r in v if isinstance(r, dict) and r.get("path") == file
                     and r.get("line") == line and r.get("algorithm") == family]
    return out


if __name__ == "__main__":
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    with tempfile.TemporaryDirectory() as d:
        write(Path(d))
        got = rows(Path(d))
    FIXTURE.write_text(json.dumps({n: {"files": c[0], "file": c[1], "line": c[2], "family": c[3], "use": c[4], "rows": [[r["use"], r["use_reason"]] for r in got[n]]}
                                   for n, c in CASES.items()}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    for n, c in CASES.items():
        if {r["use"] for r in got[n]} != {c[4]}:
            print(n, "wants", c[4], "got", [(r["use"], r["use_reason"]) for r in got[n]])
