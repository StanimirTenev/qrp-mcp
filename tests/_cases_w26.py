"""W26, five small faults. Every case is one file with the rows that are asked; the first group reads otherwise on the
start commit, TWINS must not change. `python tests/_cases_w26.py fixture` writes the answers the Rust twin is held to."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w26_small.json"

U, M, N = "use", "mention", "not_established"
KEY = "public-key algorithm not settled by the file"
_C = "#include <openssl/des.h>\nvoid f(unsigned char *in, unsigned char *out, unsigned char *iv, long n) {\n"
_SWIFT = "import secp256k1\nfunc sign(_ h: [UInt8], _ key: [UInt8]) {\n"
_JS = "import md5 from 'md5';\nfunction draw(node, text) {\n"
_SIGNS = "openssl_sign($d, $s, $key, OPENSSL_ALGO_SHA256);\n"

# name: (file, text, [(line, algorithm, use, reason or None)])
FAULTS: dict[str, tuple[str, str, list[tuple[int, str, str, str | None]]]] = {
    "3des_ecb": ("a.c", _C + "    DES_ecb3_encrypt(in, out, &k1, &k2, &k3, DES_ENCRYPT);\n}\n", [(3, "3DES", U, "operation"), (3, "DES", M, "wrong_family")]),
    "3des_cbc_cast": ("a.c", _C + "    DES_ede3_cbc_encrypt(in, out, n, &k1, &k2, &k3, (DES_cblock *)iv, DES_ENCRYPT);\n}\n",
                      [(3, "3DES", U, "operation"), (3, "DES", M, "wrong_family")]),
    "3des_two_keys": ("a.c", _C + "    DES_ede2_cbc_encrypt(in, out, n, &k1, &k2, (DES_cblock *)iv, DES_ENCRYPT);\n}\n",
                      [(3, "3DES", U, "operation"), (3, "DES", M, "wrong_family")]),
    "3des_two_lines": ("a.c", _C + "    DES_ede3_cbc_encrypt(in, out, n, &k1, &k2, &k3,\n        (DES_cblock *)iv, DES_ENCRYPT);\n}\n",
                       [(3, "3DES", U, "operation"), (4, "DES", M, "wrong_family")]),
    "secp_structure": ("a.swift", _SWIFT + "    var signature = secp256k1_ecdsa_signature()\n    secp256k1_ecdsa_sign(ctx, &signature, h, key, nil, nil)\n}\n",
                       [(3, "ECDSA", M, "type"), (4, "ECDSA", U, "operation")]),
    "secp_recoverable": ("a.swift", _SWIFT + "    var sig = secp256k1_ecdsa_recoverable_signature()\n}\n", [(3, "ECDSA", M, "type")]),
    "secp_keypair": ("a.swift", _SWIFT + "    var pair = secp256k1_keypair()\n}\n", [(3, "ECDSA", M, "type")]),
    "secp_context": ("a.swift", _SWIFT + "    let ctx = secp256k1_context_create(UInt32(SECP256K1_CONTEXT_SIGN))!\n    secp256k1_ecdsa_sign(ctx, &sig, h, key, nil, nil)\n}\n",
                     [(3, "ECDSA", M, "type"), (4, "ECDSA", U, "operation")]),
    "secp_new": ("a.rs", "fn f() {\n    let mut sig = secp256k1_ecdsa_signature::new();\n}\n", [(2, "ECDSA", M, "type")]),
    "message_go": ("a.go", 'package a\nfunc f() {\n\tmsg := "no key found, run: ssh-keygen -t ed25519 -C you"\n\tfmt.Println(msg)\n}\n', [(3, "Ed25519", M, "text")]),
    "message_go_unread": ("a.go", 'package a\nvar hint = "no key found, run: ssh-keygen -t ed25519 -C you"\n', [(2, "Ed25519", N, "no_operation_seen")]),
    "message_returned": ("a.go", 'package a\nfunc f() string {\n\treturn "no key found, run: ssh-keygen -t ed25519 -C you"\n}\n', [(3, "Ed25519", N, "no_operation_seen")]),
    "returned_and_unread": ("a.py", 'def key_cmd():\n    return "openssl genrsa -out key.pem 2048"\n', [(2, "RSA", N, "no_operation_seen")]),
    "constant_of_another_file": ("a.java", 'public class C {\n    public static final String KEY_CMD = "openssl genrsa -out key.pem 2048";\n}\n', [(2, "RSA", N, "no_operation_seen")]),
    "constant_exported": ("a.ts", 'export const KEY_CMD: string = "openssl genrsa -out key.pem 2048";\n', [(1, "RSA", N, "no_operation_seen")]),
    "last_value_of_a_function": ("a.rs", 'fn key_cmd() -> &\'static str {\n    "openssl genrsa -out key.pem 2048"\n}\n', [(2, "RSA", N, "no_operation_seen")]),
    "message_js": ("a.js", 'const msg = "no key found, run: ssh-keygen -t ed25519 -C you";\nconsole.log(msg);\n', [(1, "Ed25519", M, "text")]),
    "message_thrown": ("a.js", 'const msg = "no key: openssl genrsa -out key.pem 2048";\nif (!key) throw new Error(msg);\n', [(1, "RSA", M, "text")]),
    "command_handed_on": ("a.js", 'const cmd = "ssh-keygen -t ed25519 -f key";\nqueue.offer(cmd);\n', [(1, "Ed25519", N, "no_operation_seen")]),
    "commands_in_a_table": ("a.rs", 'fn f() {\n    for (openssl, own) in [("req -x509 -newkey rsa:2048 -subj /CN=a", "own generate")] {\n        assert_eq!(translate(openssl), own);\n    }\n}\n',
                            [(2, "RSA", N, "no_operation_seen")]),
    "finished_hash": ("a.js", _JS + "  const md5ForLink = md5(text);\n  node.setAttribute(md5Attr, md5ForLink);\n}\n", [(3, "MD5", U, "operation"), (4, "MD5", M, "passed_on")]),
    "finished_hash_style": ("a.js", _JS + "  const md5ForStyle = md5(text);\n  runDiag(node, md5ForStyle);\n}\n", [(4, "MD5", M, "passed_on")]),
    "finished_hash_minified": ("a.js", "import md5 from 'md5';\n!function(){function go(node){var md5ForLink=md5(text);\nnode.setAttribute(md5Attr,md5ForLink);runDiag(node,md5ForLink)}}();\n",
                               [(2, "MD5", U, "operation"), (3, "MD5", M, "passed_on")]),
    "finished_hash_c": ("a.c", "#include <openssl/md5.h>\nvoid f(void) {\n    unsigned char *md5_out = MD5(d, n, NULL);\n    save(md5_out);\n}\n", [(4, "MD5", M, "passed_on")]),
    "php_same_line": ("a.php", "<?php " + _SIGNS, [(1, KEY, U, "operation")]),
    "php_next_line": ("a.php", "<?php\n" + _SIGNS, [(2, KEY, U, "operation")]),
    "php_after_html": ("a.php", "<p>a</p><?php " + _SIGNS, [(1, KEY, U, "operation")]),
}
TWINS: dict[str, tuple[str, str, list[tuple[int, str, str, str | None]]]] = {
    "des_ecb": ("a.c", _C + "    DES_ecb_encrypt(in, out, &k1, DES_ENCRYPT);\n}\n", [(3, "DES", U, "operation")]),
    "des_cbc_cast": ("a.c", _C + "    DES_ncbc_encrypt(in, out, n, &k1, (DES_cblock *)iv, DES_ENCRYPT);\n}\n", [(3, "DES", U, "operation")]),
    "des_and_3des": ("a.c", _C + "    DES_ecb3_encrypt(in, out, &k1, &k2, &k3, DES_ENCRYPT); DES_ecb_encrypt(in, out, &k1, DES_ENCRYPT);\n}\n",
                     [(3, "3DES", U, "operation"), (3, "DES", U, "operation")]),
    "des_two_keys_no_3des_row": ("a.c", _C + "    DES_ecb2_encrypt(in, out, &k1, &k2, DES_ENCRYPT);\n}\n", [(3, "DES", U, "operation")]),
    "evp_3des": ("a.c", "#include <openssl/evp.h>\nvoid f(void) {\n    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);\n}\n", [(3, "3DES", U, "argument_of_an_operation")]),
    "evp_des": ("a.c", "#include <openssl/evp.h>\nvoid f(void) {\n    EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, iv);\n}\n", [(3, "DES", U, "argument_of_an_operation")]),
    "secp_c": ("a.c", "#include <secp256k1.h>\nvoid f(void) {\n    secp256k1_ecdsa_signature sig;\n    secp256k1_pubkey pub;\n}\n", [(3, "ECDSA", M, "type"), (4, "ECDSA", M, "type")]),
    "secp_makes_a_key": ("a.swift", _SWIFT + "    _ = secp256k1_keypair_create(ctx, &pair, key)\n}\n", [(3, "ECDSA", U, "operation")]),
    "secp_both_on_a_line": ("a.swift", _SWIFT + "    var sig = secp256k1_ecdsa_signature(); secp256k1_ecdsa_sign(ctx, &sig, h, key, nil, nil)\n}\n", [(3, "ECDSA", U, "operation")]),
    "run_go": ("a.go", 'package a\nfunc f() {\n\tcmd := "ssh-keygen -t ed25519 -f key"\n\texec.Command("sh", "-c", cmd).Run()\n}\n', [(3, "Ed25519", U, "command")]),
    "run_go_direct": ("a.go", 'package a\nfunc f() {\n\texec.Command("sh", "-c", "ssh-keygen -t ed25519 -f key").Run()\n}\n', [(3, "Ed25519", U, "command")]),
    "run_python": ("a.py", 'import subprocess\ncmd = "ssh-keygen -t ed25519 -f key"\nsubprocess.run(cmd, shell=True)\n', [(2, "Ed25519", U, "command")]),
    "run_python_split": ("a.py", 'import shlex, subprocess\ncmd = "ssh-keygen -t ed25519 -f key"\nargv = shlex.split(cmd)\nsubprocess.check_call(argv)\n', [(2, "Ed25519", U, "command")]),
    "run_system": ("a.py", 'import os\nos.system("ssh-keygen -t ed25519 -f key")\n', [(2, "Ed25519", U, "command")]),
    "run_loop": ("a.py", 'import os\ncmds = ["ssh-keygen -t ed25519 -f key", "openssl genrsa -out k 2048"]\nfor c in cmds:\n    os.system(c)\n', [(2, "Ed25519", U, "command"), (2, "RSA", U, "command")]),
    "run_js": ("a.js", 'const cmd = "ssh-keygen -t ed25519 -f key";\nexecSync(cmd);\n', [(1, "Ed25519", U, "command")]),
    "run_js_in_a_template": ("a.js", 'const cmd = "ssh-keygen -t ed25519";\nexecSync(`${cmd} -f key`);\n', [(1, "Ed25519", U, "command")]),
    "run_php_sprintf": ("a.php", "<?php\nfunction f($d) {\n    $command = 'openssl req -x509 -days %s -newkey rsa:2048 -keyout %s';\n    exec(sprintf($command, $d, $k));\n}\n", [(3, "RSA", U, "command")]),
    "run_rust_args": ("a.rs", 'fn f() {\n    let make = "req -x509 -newkey rsa:2048 -nodes -keyout /dev/null";\n    let run = Command::new("openssl").args(make.split_whitespace()).output();\n}\n', [(2, "RSA", U, "command")]),
    "run_rust_args_of_a_variable": ("a.rs", 'fn f() {\n    let mut make = Command::new("openssl");\n    make.args(\n        "req -x509 -newkey rsa:2048 -nodes -days 90".split(\' \'),\n    );\n}\n', [(4, "RSA", U, "command")]),
    "run_rust_shell": ("a.rs", 'fn f() {\n    let make = r#"cd "$1"\n    openssl genrsa -out a.key 2048 && openssl rsa -in a.key -out b.key"#;\n    said(Command::new("bash").args(["-c", make, "bash"]).arg(&folder));\n}\n', [(3, "RSA", U, "command")]),
    "run_own_helper": ("a.go", 'package a\nfunc f(key string) {\n\tout, err := exeCmd("openssl rsa -noout -modulus -in " + key)\n}\n', [(3, "RSA", U, "command")]),
    "run_csharp": ("a.cs", 'class E {\n  void F() {\n    var c = "ssh-keygen -t ed25519 -f key";\n    Process.Start("sh", "-c " + c);\n  }\n}\n', [(3, "Ed25519", U, "command")]),
    "run_csharp_arguments": ("a.cs", 'class E {\n  void F() {\n    var line = "req -x509 -newkey rsa:2048";\n    info.Arguments = line;\n  }\n}\n', [(3, "RSA", U, "command")]),
    "run_go_session": ("a.go", 'package a\nfunc f() {\n\ts.CombinedOutput("ssh-keygen -t ed25519 -f key")\n}\n', [(3, "Ed25519", U, "command")]),
    "run_appended": ("a.py", 'import subprocess\ncmds = []\ncmds.append("ssh-keygen -t ed25519 -f key")\nfor c in cmds:\n    subprocess.run(c, shell=True)\n', [(3, "Ed25519", U, "command")]),
    "run_each": ("a.ts", 'const steps = ["ssh-keygen -t ed25519 -f key"];\nsteps.forEach(s => execSync(s));\n', [(1, "Ed25519", U, "command")]),
    "run_returned": ("a.go", 'package a\nfunc keyCmd() string {\n\treturn "openssl genrsa -out key.pem 2048"\n}\nfunc f() {\n\texec.Command("sh", "-c", keyCmd()).Run()\n}\n', [(3, "RSA", U, "command")]),
    "run_returned_python": ("a.py", 'import subprocess\ndef key_cmd():\n    cmd = "openssl genrsa -out key.pem 2048"\n    return cmd\nsubprocess.run(key_cmd(), shell=True)\n', [(3, "RSA", U, "command")]),
    "run_returned_rust": ("a.rs", 'fn key_cmd() -> &\'static str {\n    "openssl genrsa -out key.pem 2048"\n}\nfn f() {\n    Command::new("sh").arg("-c").arg(key_cmd()).status();\n}\n', [(2, "RSA", U, "command")]),
    "run_field": ("a.py", 'import subprocess\nclass M:\n    def __init__(self):\n        self.cmd = "openssl genrsa -out key.pem 2048"\n    def go(self):\n        subprocess.check_call(self.cmd, shell=True)\n', [(4, "RSA", U, "command")]),
    "run_shell_script": ("a.sh", "#!/bin/sh\nssh-keygen -t ed25519 -f key\n", [(2, "Ed25519", U, "command")]),
    "message_formatted": ("a.go", 'package a\nfunc f() {\n\ts := fmt.Sprintf("no key found, run: ssh-keygen -t ed25519 -C %s", you)\n}\n', [(3, "Ed25519", M, "text")]),
    "hash_call": ("a.js", _JS + "  md5(text);\n}\n", [(3, "MD5", U, "operation")]),
    "hash_object": ("a.py", "import hashlib\ndef f(d):\n    md5_out = Writer(hashlib.md5())\n    save(md5_out)\n", [(4, "MD5", U, "object_of_an_operation")]),
    "hash_object_of_data": ("a.py", "import hashlib\ndef f(d):\n    md5_out = hashlib.md5(d)\n    save(md5_out)\n", [(4, "MD5", U, "object_of_an_operation")]),
    "hash_object_go": ("a.go", 'package a\nimport "crypto/md5"\nfunc f() {\n\tmd5Out := md5.New()\n\tio.Copy(md5Out, r)\n}\n', [(5, "MD5", U, "object_of_an_operation")]),
    "hash_object_js": ("a.js", "function f(d) {\n  const md5Out = CryptoJS.algo.MD5.create();\n  feed(md5Out);\n}\n", [(3, "MD5", U, "object_of_an_operation")]),
    "php_echo_tag": ("a.php", "<?= openssl_sign($d, $s, $key, OPENSSL_ALGO_SHA256) ?>\n", [(1, KEY, U, "operation")]),
    "php_defined": ("a.php", "<?php function openssl_sign($d, &$s, $key, $alg) { return false; }\n", []),
    "php_comment": ("a.php", "<?php // " + _SIGNS, []),
    "c_prototype": ("a.c", "int\nEVP_DigestSignFinal(EVP_MD_CTX *ctx, unsigned char *sig, size_t *n);\n", []),
}


def write(root: Path, files: dict[str, str]) -> Path:
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8", newline="\n")
    return root


def scan(root: Path) -> dict[str, Any]:
    from qrp_mcp.scan import scan_directory
    return json.loads(json.dumps(scan_directory(str(root), symmetric=True)))


def rows(result: dict[str, Any]) -> list[list[Any]]:
    return [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r.get("use_shown_by"), r["description"]] for r in result["evidence"]["source_code"]]


def places(result: dict[str, Any]) -> list[list[Any]]:
    return [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"]] for r in result["symmetric"]["places"]]


def answers(tmp: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, (path, text, _) in {**FAULTS, **TWINS}.items():
        result = scan(write(tmp / name, {path: text}))
        out[name] = {"files": {path: text}, "rows": rows(result), "places": places(result), "counts": [result["use_counts"], result["symmetric"]["use_counts"]]}
    return out


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
