"""The net of `unseen.py`: a family only imported, defined or passed on in a file.

name -> (files, path, line, family, use, use_reason or None). `python tests/_cases_w5_net.py` writes the
fixture of the Rust twin with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w5_net.json"
U, M, N = "use", "mention", "not_established"
R = "consumer_not_seen"


def _one(file, text, line, family, use, reason=None):
    return ({file: text}, file, line, family, use, reason)


CASES = {
    # -- imports: the name is called somewhere, on a line that spells no family ---------------------
    "import_js": _one("a.js", "import { generateKeyPair as make, ed25519 as curve } from './keys.js';\nconst k = helper(curve);\n", 1, "Ed25519", N, R),
    "import_js_unused": _one("a.js", "import { generateKeyPair as make, ed25519 as curve } from './keys.js';\nconst k = make(3);\n", 1, "Ed25519", M),
    "import_py_alias": _one("a.py", "from Crypto.PublicKey import RSA as t\n\nt.run(3)\n", 1, "RSA", N, R),
    "import_py_alias_unused": _one("a.py", "from Crypto.PublicKey import RSA as t\n\nrun(3)\n", 1, "RSA", M),
    "import_py_star": _one("a.py", "from Crypto.PublicKey.RSA import *\n", 1, "RSA", N, R),
    "import_rs": _one("a.rs", "use mycrate::ed25519::{Maker, Other as Thing};\n\nfn f() {\n    Thing::go();\n}\n", 1, "Ed25519", N, R),
    "import_rs_unused": _one("a.rs", "use mycrate::ed25519::{Maker, Other as Thing};\n\nfn f() {\n    Other::go();\n}\n", 1, "Ed25519", M),
    "import_go_blank": _one("a.go", "package a\n\nimport (\n\t_ \"example.org/x/ed25519\"\n)\n", 4, "Ed25519", N, R),
    "import_go_alias_unused": _one("a.go", "package a\n\nimport (\n\tkeys \"example.org/x/ed25519\"\n)\n\nfunc f() { other.Run() }\n", 4, "Ed25519", M),
    "import_java_unused": _one("A.java", "import java.security.interfaces.RSAPublicKey;\n\nclass A {\n  void f(Object k) {\n    g(k);\n  }\n}\n", 1, "RSA", M),
    "import_java_compared": _one("A.java", "import java.security.interfaces.RSAPublicKey;\n\nclass A {\n  boolean f(Object k) {\n    return k instanceof RSAPublicKey;\n  }\n}\n", 1, "RSA", M),
    "a_use_beside_it": _one("a.c", "#define MY_DIGEST EVP_sha1()\nint f(void) {\n    SHA1_Init(&c);\n    return run(MY_DIGEST);\n}\n", 1, "SHA1", M),
    "import_rs_pub": _one("a.rs", "pub use mycrate::keys::Ed25519Thing;\n", 1, "Ed25519", N, R),
    # Whether EC is covered by ECDSA is read from the labels as they came, not as this pass leaves them.
    "import_rs_two_families": _one("a.rs", "use mycrate::ecdsa::Maker as Thing;\nuse mycrate::elliptic_curve::Other;\n\nfn f() {\n    Thing::go();\n    Other::go();\n}\n", 2, "EC", N, R),
    # -- a table, a variant -------------------------------------------------------------------------
    "table_py_unread": _one("a.py", 'NAMES = {\n    "ssh-rsa": 1,\n}\n', 2, "RSA", M),
    "table_py_read": _one("a.py", 'NAMES = {\n    "ssh-rsa": 1,\n}\n\ndef f(k):\n    return run(NAMES)\n', 2, "RSA", N, R),
    "table_c_unread": _one("a.c", 'static const char *names[] = {\n    "ssh-rsa",\n};\n', 2, "RSA", M),
    "table_c_read": _one("a.c", 'static const char *names[] = {\n    "ssh-rsa",\n};\nint f(int i) {\n    return run(names[i]);\n}\n', 2, "RSA", N),
    "table_go_unread": _one("a.go", 'package a\n\nvar names = []string{\n\t"ssh-rsa",\n}\n', 4, "RSA", M),
    "variant_rs_unread": _one("a.rs", "pub enum PublicKey {\n    X25519(X25519PublicKey),\n}\n", 2, "X25519", M),
    "variant_rs_read": _one("a.rs", "pub enum PublicKey {\n    X25519(X25519PublicKey),\n}\nfn f(k: PublicKey) {\n    run(k);\n}\n", 2, "X25519", N, R),
    # -- a constant, a macro ------------------------------------------------------------------------
    "constant_never_read": _one("a.c", "#define MY_ALG \"ML-KEM-768\"\nint f(void) {\n    return 3;\n}\n", 1, "ML-KEM", M),
    "constant_after_include": _one("a.c", "#include <x.h>\n\nstatic const char *MY_ALG = \"ML-KEM-768\";\n\nint f(void) {\n    return pick(MY_ALG);\n}\n", 3, "ML-KEM", N, R),
    "constant_after_include_unread": _one("a.c", "#include <x.h>\n\nstatic const char *MY_ALG = \"ML-KEM-768\";\n\nint f(void) {\n    return pick(OTHER);\n}\n", 3, "ML-KEM", M),
    "macro_of_a_call": _one("a.c", "#define MY_DIGEST EVP_sha1()\nint f(void) {\n    return run(MY_DIGEST);\n}\n", 1, "SHA1", N, R),
    "macro_of_a_call_unread": _one("a.c", "#define MY_DIGEST EVP_sha1()\nint f(void) {\n    return run(3);\n}\n", 1, "SHA1", M),
    "macro_read_in_another_file": ({"a.h": "#define MY_DIGEST EVP_sha1()\n", "b.c": "#include \"a.h\"\nint f(void) {\n    return run(MY_DIGEST);\n}\n"}, "a.h", 1, "SHA1", N, R),
    "macro_read_in_another_language": ({"a.h": "#define MY_DIGEST EVP_sha1()\n", "b.py": "run(MY_DIGEST)\n"}, "a.h", 1, "SHA1", M, None),
    # -- an entry of an enum ------------------------------------------------------------------------
    "enum_value_to_constructor": _one("A.java", "enum Choice {\n    WEAK(\"MD5\");\n    final String name;\n    Choice(String n) { name = n; }\n}\n", 2, "MD5", N, R),
    "enum_entry_read": _one("a.rs", "pub enum Kind {\n    Ed25519,\n}\nfn f() {\n    run(Kind::first());\n}\n", 2, "Ed25519", N, R),
    "enum_entry_unread": _one("a.rs", "pub enum Kind {\n    Ed25519,\n}\n", 2, "Ed25519", M),
    # -- what stays what it is ----------------------------------------------------------------------
    "comment": _one("a.py", "# k = RSA.generate(2048)\nrun(3)\n", 1, "RSA", M),
    "comparison": _one("a.py", "def f(k):\n    if k == 'ssh-rsa':\n        return 1\n", 2, "RSA", M),
    "left_out_of_the_build": _one("a.c", "#if 0\n#define MY_DIGEST EVP_sha1()\nint x = run(MY_DIGEST);\n#endif\n", 2, "SHA1", M),
}


def write(root: Path) -> None:
    for name, (files, *_) in CASES.items():
        for file, text in files.items():
            path = root / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (_, file, line, family, *_) in CASES.items():
        evidence = scan_directory(root / name)["evidence"]
        out[name] = [r for rs in evidence.values() for r in rs
                     if r.get("path") == file and r.get("line") == line and r.get("algorithm") == family]
    return out


if __name__ == "__main__":
    import sys
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        write(Path(folder))
        got = rows(Path(folder))
    FIXTURE.write_text(json.dumps({n: {"files": c[0], "path": c[1], "line": c[2], "family": c[3], "use": c[4],
                                       "rows": [[r["use"], r["use_reason"]] for r in got[n]]} for n, c in CASES.items()},
                                  indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
