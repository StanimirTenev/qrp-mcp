"""Inputs of row 885, shared with the Rust twin (crates/qrpscan/tests/fixtures/row885.json).

Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "crates/qrpscan/tests/fixtures/row885.json"
B, E = "-----BEGIN ", "-----END "


def _keys():
    """Real keys, one per type reported, fixed so that both engines read the same bytes."""
    return json.loads((Path(__file__).parent / "fixtures" / "row885_keys.json").read_text("utf-8"))


def block(label, body, nl="\n"):
    lines = textwrap.wrap(body, 64)
    return nl.join([f"{B}{label}-----", *lines, f"{E}{label}-----"])


LABELS = ("RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
          "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY")
NOT_A_KEY = {
    "tsx_placeholder": {"P.tsx": f'export const F = () => <input placeholder="{B}RSA PRIVATE KEY-----..." />;\n'},
    **{f"dots_{l.split()[0].lower()}": {"a.py": f'hint = "{B}{l}-----..."\n'} for l in LABELS},
    "js_escaped_dots": {"a.js": f"const hint = '{B}PRIVATE KEY-----\\n...\\n{E}PRIVATE KEY-----';\n"},
    "words": {"a.py": f'hint = """{B}PRIVATE KEY-----\n<paste your key here>\n{E}PRIVATE KEY-----"""\n'},
    "one_word": {"a.py": f'hint = """{B}PRIVATE KEY-----\nYOURPRIVATEKEYGOESHERE\n{E}PRIVATE KEY-----"""\n'},
    "empty": {"a.go": f"package a\nvar h = `{B}EC PRIVATE KEY-----\n{E}EC PRIVATE KEY-----`\n"},
    "yaml_template": {"v.yaml": f"tls:\n  key: |\n    {B}PRIVATE KEY-----\n    {{{{ .Values.key }}}}\n    {E}PRIVATE KEY-----\n"},
    "json_dots": {"c.json": f'{{"private_key": "{B}PRIVATE KEY-----\\n...\\n{E}PRIVATE KEY-----\\n"}}\n'},
    "tf_description": {"v.tf": f'variable "k" {{\n  description = "PEM, starts with {B}RSA PRIVATE KEY-----"\n}}\n'},
    "regex": {"a.py": f'import re\nP = re.compile(r"{B}RSA PRIVATE KEY-----(.*?){E}RSA PRIVATE KEY-----")\n'},
    "constants": {"a.rs": f'const A: &str = "{B}RSA PRIVATE KEY-----";\nconst H: &str = "MIIBSomethingElseThatIsLongEnoughToBeABody0123456789";\n'},
    "compared": {"a.java": f'class A {{ boolean k(String s) {{ return s.startsWith("{B}PRIVATE KEY-----"); }} }}\n'},
    "c_marker": {"k.c": f'#define A "{B}OPENSSH PRIVATE KEY-----\\n"\n#define C "{E}OPENSSH PRIVATE KEY-----\\n"\n'},
    "c_argument": {"k.c": f'k = derToPem(der, "{B}PRIVATE KEY-----\\n",\n    "{E}PRIVATE KEY-----\\n");\n'},
    "pem_file": {"k.pem": f"{B}RSA PRIVATE KEY-----\n...\n{E}RSA PRIVATE KEY-----\n"},
    "pgp_dots": {"k.asc": f"{B}PGP PRIVATE KEY BLOCK-----\n\n...\n{E}PGP PRIVATE KEY BLOCK-----\n",
                 "a.py": f'hint = "{B}PGP PRIVATE KEY BLOCK-----..."\n'},
}


def a_key():
    k = _keys()
    rsa, p8, ec, enc, ssh = (k[n] for n in ("RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY",
                                            "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"))
    parts = textwrap.wrap(p8, 64)
    many = {f"lines_{l.split()[0].lower()}": {"a.py": f'KEY = """{block(l, b)}\n"""\n'} for l, b in k.items()}
    one = {f"line_{l.split()[0].lower()}": {"a.js": f'const k = "{block(l, b, chr(92) + "n")}";\n'} for l, b in k.items()}
    return {
        **many, **one,
        "java_joined": {"A.java": f'class A {{ static final String K = "{B}PRIVATE KEY-----\\n" +\n'
                        + "".join(f'    "{p}\\n" +\n' for p in parts) + f'    "{E}PRIVATE KEY-----"; }}\n'},
        "py_implicit": {"a.py": f'K = ("{B}PRIVATE KEY-----\\n"\n'
                        + "".join(f'     "{p}\\n"\n' for p in parts) + f'     "{E}PRIVATE KEY-----")\n'},
        "js_array": {"a.js": f'const k = ["{B}PRIVATE KEY-----", ' + ", ".join(f'"{p}"' for p in parts)
                     + f', "{E}PRIVATE KEY-----"].join("\\n");\n'},
        "java_append": {"A.java": f'class A {{ void f() {{\n    sb.append("{B}PRIVATE KEY-----\\n");\n'
                        + "".join(f'    sb.append("{p}\\n");\n' for p in parts)
                        + f'    sb.append("{E}PRIVATE KEY-----");\n}} }}\n'},
        "c_continued": {"k.h": f'static const char K[] =\n"{B}OPENSSH PRIVATE KEY-----\\n"\\\n'
                        + "".join(f'"{p}\\n"\\\n' for p in textwrap.wrap(ssh, 70))
                        + f'"{E}OPENSSH PRIVATE KEY-----\\n";\n'},
        "yaml_block": {"s.yaml": "tls:\n  key: |\n" + textwrap.indent(block("EC PRIVATE KEY", ec), "    ") + "\n"},
        "json": {"s.json": '{"k": "' + block("PRIVATE KEY", p8, "\\n") + '\\n"}\n'},
        "tf_heredoc": {"m.tf": f"locals {{\n  k = <<EOT\n{block('RSA PRIVATE KEY', rsa)}\nEOT\n}}\n"},
        "legacy_encrypted": {"a.py": f'K = """{B}RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n'
                             + "\n".join(textwrap.wrap(rsa, 64)) + f'\n{E}RSA PRIVATE KEY-----"""\n'},
        "cut_start": {"a.yaml": f"key: |\n  {B}RSA PRIVATE KEY-----\n  MIIE...\n  {E}RSA PRIVATE KEY-----\n"},
        # Cut short: a key's first line and no end; said for what it is.
        "cut_py": {"a.py": f'K = """{B}RSA PRIVATE KEY-----\n{rsa[:64]}\n"""\n'},
        "cut_line": {"a.ts": f'const k = "{B}RSA PRIVATE KEY-----\\n{rsa[:44]}...";\n'},
        "cut_piece": {"a.ts": f'const k = "{B}RSA PRIVATE KEY-----\\n{rsa[:20]}...";\n'},
        "cut_ssh": {"a.go": f"package a\nvar k = `{B}OPENSSH PRIVATE KEY-----\n{ssh[:70]}\n`\n"},
        "cut_yaml": {"a.yaml": f"key: |\n  {B}PRIVATE KEY-----\n  {p8[:64]}\n"},
        "cut_whole_markers": {"a.py": f'K = """{B}RSA PRIVATE KEY-----\n{rsa[:64]}\n{E}RSA PRIVATE KEY-----"""\n'},
    }


CUT = ("cut_start", "cut_py", "cut_line", "cut_piece", "cut_ssh", "cut_yaml", "cut_whole_markers")


def write(root, files):
    for name, text in files.items():
        (root / name).write_bytes(text.encode())


def answers():
    import os
    import tempfile

    os.environ["QRP_ENGINE"] = "python"
    from qrp_mcp.scan import scan_directory
    out = []
    for name, files in {**NOT_A_KEY, **a_key()}.items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            r = scan_directory(d)
        out.append({"name": name, "files": files, "summary": r["summary"],
                    "embedded_keys": r["evidence"].get("embedded_keys"),
                    "source_code": r["evidence"].get("source_code"),
                    "iac": r["evidence"].get("iac")})
    return out


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", "utf-8")
