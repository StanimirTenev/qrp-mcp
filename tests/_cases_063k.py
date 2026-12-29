"""Row 1015, the pairs protover/C, protover/services and keysize/JS: what must not be read, and what
must, beside it. The spellings themselves are in the catalogue (test_operation_closure.py).

`python tests/_cases_063k.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1015k.json:
these files and every catalogue file of the three pairs, with Python's answers."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "row1015k.json"
PAIRS = (("protover", "C"), ("protover", "services"), ("keysize", "JS"))
ROW_FIELDS = ("path", "line", "algorithm", "evidence_kind", "description", "excerpt", "curve", "key_size", "role", "operation")
PROTOCOL_FIELDS = ("path", "line", "protocol", "version", "setting", "deprecated", "banned", "description", "excerpt")


def _c(body: str, *rows) -> tuple:
    return {"a.c": "#include <openssl/ssl.h>\nint f(SSL_CTX *ctx, SSL *ssl) {\n" + body + "\n}\n"}, rows


_FORGE = "const forge = require('node-forge');\n"
_NODE = "const crypto = require('crypto');\n"
# name: (files, every protocol row (line, version, banned)) or (files, {(line, family): size}); a
# size of None is a row with no size, and a family that is not named must not be used at all.
PROTOCOLS: dict[str, tuple] = {
    "c_comment": _c(" // SSL_CTX_set_min_proto_version(ctx, DTLS1_VERSION);\n /* SSL_set_options(ssl,\n  SSL_OP_NO_TLSv1); */\n return SSL_set_max_proto_version(ssl,\n  TLS1_1_VERSION);", (7, "TLSv1.1", False)),
    "c_message": _c(' log("SSL_set_options(ssl, SSL_OP_NO_TLSv1) failed");\n log("gnutls_priority_init(+VERS-TLS1.0)");\n return SSL_set_options(ssl, SSL_OP_NO_TLSv1);', (5, "TLSv1.0", True)),
    "c_asked": _c(" if (SSL_get_min_proto_version(ssl) == DTLS1_VERSION) return 1;\n return SSL_set_min_proto_version(ssl, DTLS1_VERSION);", (4, "DTLSv1.0", False)),
    "c_taken_out": _c(" SSL_set_options(ssl, SSL_get_options(ssl) & ~SSL_OP_NO_DTLSv1);\n return SSL_set_options(ssl, SSL_OP_NO_DTLSv1);", (4, "DTLSv1.0", True)),
    "c_declared": _c(" const SSL_METHOD *DTLSv1_method(void);\n return SSL_CTX_new(DTLSv1_method());", (4, "DTLSv1.0", False)),
    "c_no_version": _c(" SSL_CTX_set_min_proto_version(ctx, 0);\n SSL_CTX_set_min_proto_version(ctx, lowest);\n SSL_CONF_cmd(ctx, \"MinProtocol\", \"None\");\n return SSL_CONF_cmd(ctx, \"Options\", \"-SSLv3\");"),
    "c_other_calls": _c(" my_SSL_set_options(ssl, SSL_OP_NO_DTLSv1);\n curl_easy_setopt(h, CURLOPT_URL, name(CURL_SSLVERSION_DEFAULT));\n return gnutls_priority_set_direct(ssl, \"NORMAL:-VERS-ALL\", 0);"),
    "c_wrong_way_round": _c(" return SSL_CTX_clear_options(ctx, SSL_OP_NO_SSLv3 |\n  SSL_OP_NO_TLSv1_1);", (3, "SSLv3", False), (4, "TLSv1.1", False)),
    "s_redis": ({"redis.conf": '# tls-protocols "TLSv1"\ntls-protocols ""\ntls-prefer-server-ciphers yes\ntls-protocols "TLSv1.2"\n'}, ((4, "TLSv1.2", False),)),
    "s_mongo": ({"mongod.conf": "net:\n  tls:\n    disabledProtocols: none\n    # disabledProtocols: TLS1_0\n    disabledProtocols: TLS1_0,TLS1_1\n"}, ((5, "TLSv1.0", True), (5, "TLSv1.1", True))),
    "s_other_min_version": ({"app.conf": 'api { min_version: "1.0" }\ntls { min_version: "1.1" }\n', "app.yml": "min_version: 1.0\nclient:\n  min_version: TLS11\n", "n.yaml": "min_version: TLS100\n"},
                            (("app.conf", 2, "TLSv1.1", False), ("app.yml", 3, "TLSv1.1", False))),
    "s_haproxy": ({"haproxy.cfg": "global\n # ssl-default-bind-options no-sslv3\n ssl-default-bind-options no-tls-tickets\nfrontend a\n bind :443 ssl crt a.pem no-tlsv10 # force-tlsv11\n"}, ((5, "TLSv1.0", True),)),
    "s_flag": ({"notes.yaml": "description: use --tls-min-version to set VersionTLS10\nargs: [\"--tls-min-version=VersionTLS11\"]\n"}, ((2, "TLSv1.1", False),)),
    "s_stunnel": ({"stunnel.conf": "options = NO_TICKET\n; options = NO_SSLv3\noptions = NO_TLSv1.1\n"}, ((3, "TLSv1.1", True),)),
    "s_ejabberd": ({"ejabberd.yml": "c2s_protocol_options:\n  - no_compression\nmodules:\n  - no_sslv3\nprotocol_options:\n  - no_tlsv1\n"}, ((6, "TLSv1.0", True),)),
}
KEYS: dict[str, tuple] = {
    "js_comment": ({"a.js": _FORGE + "// forge.pki.rsa.generateKeyPair(1024)\n/* new NodeRSA({b: 1024}) */\nforge.pki.rsa.generateKeyPair(3072);\n"}, {(4, "RSA"): 3072}),
    "js_message": ({"a.js": _NODE + "log(\"generateKeyPairSync('dh', { primeLength: 1024 })\");\ncrypto.generateKeyPairSync('dh', { primeLength: 3072 });\n"},
                   {(2, "DH"): None, (3, "DH"): 3072}),   # the line rule's older row for the message: no size is read from it
    "js_not_forge": ({"a.js": "const rsa = require('./mine');\nrsa.generateKeyPair(2048);\n"}, {}),
    "js_not_jose": ({"a.js": "const maker = require('./mine');\nmaker.generate(\"thing\", 2048);\nmaker.createKey(name, 2048);\n"}, {}),
    "js_parameter": ({"a.js": _FORGE + "function make(bits) {\n  return forge.pki.rsa.generateKeyPair(bits);\n}\n"}, {(3, "RSA"): None}),
    "js_two_values": ({"a.js": _FORGE + "let bits = 1024;\nif (strong) bits = 4096;\nforge.pki.rsa.generateKeyPair(bits);\n"}, {(4, "RSA"): None}),
    "js_callback": ({"a.js": _NODE + "crypto.generateKeyPair('dh', { primeLength: 2048 }, (err, pub, key) => {\n  crypto.createDiffieHellman(prime, 'hex');\n});\n"}, {(2, "DH"): 2048, (3, "DH"): None}),
    "js_loaded": ({"a.js": "const NodeRSA = require('node-rsa');\nconst key = new NodeRSA(pem);\nkey.generateKeyPair(2048);\nother.generateKeyPair(1024);\n"}, {(3, "RSA"): 2048}),
    "js_group_unknown": ({"a.js": _NODE + "crypto.getDiffieHellman('modp99');\ncrypto.getDiffieHellman(name);\ncrypto.getDiffieHellman('modp5');\n"}, {(2, "DH"): None, (3, "DH"): None, (4, "DH"): 1536}),
    "js_after_a_comment": ({"a.js": _FORGE + "/* the pair */ forge.pki.rsa.generateKeyPair(3072);\n/* RSA key */ make();\n"}, {(2, "RSA"): 3072}),
    "js_nested": ({"a.ts": 'import { generateKeyPairSync } from "crypto";\nconst opts = { privateKeyEncoding: { type: "pkcs8", cipher: "aes" }, primeLength: 1024 };\nconst { publicKey } = generateKeyPairSync(\n  "dh",\n  opts,\n);\n'}, {(4, "DH"): 1024}),
}


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(text, encoding="utf-8")


def inputs() -> dict[str, dict[str, str]]:
    from qrp_mcp import operations
    out = {name: files for name, (files, _) in {**PROTOCOLS, **KEYS}.items()}
    for doc in operations.catalogue():
        for eco in doc["ecosystems"]:
            if (doc["operation"], eco["ecosystem"]) in PAIRS:
                texts = [(v.get("file", s["file"]), v["snippet"]) for s in eco["spellings"] for v in [s, *s.get("variants", [])]]
                out[f"{doc['operation']}_{eco['ecosystem']}"] = {f"s{n:03d}/{file}": text for n, (file, text) in enumerate(texts)}
    return out


def said(result: dict) -> dict:
    evidence = result["evidence"]
    return {"rows": [{k: r[k] for k in ROW_FIELDS if k in r} for r in evidence["source_code"]],
            "protocols": [{k: p.get(k) for k in PROTOCOL_FIELDS} for p in evidence["protocols"]],
            "not_decoded": result["coverage"]["examined_partly"]["items"]}


def answers() -> dict:
    from qrp_mcp.scan import scan_directory
    before, os.environ["QRP_ENGINE"] = os.environ.get("QRP_ENGINE"), "python"
    try:
        out = []
        for name, files in inputs().items():
            with tempfile.TemporaryDirectory() as d:
                write(Path(d), files)
                out.append({"name": name, "files": files, **said(scan_directory(d))})
        return {"cases": out}
    finally:
        if before is None:
            del os.environ["QRP_ENGINE"]
        else:
            os.environ["QRP_ENGINE"] = before


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), separators=(",", ":")) + "\n", encoding="utf-8")
