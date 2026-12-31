"""W17: a list of defaults is a setting, a call that agrees on a key decides the role, test code decides no headline.

OFFERS and TWINS: name -> (files, the file, a piece of its line, family). The first are uses with the reason
`offered`; a twin keeps the answer it had. ROLES and HEADLINES: name -> files, with the part of the summary asked.
`python tests/_cases_w17.py` prints what this checkout answers; `... fixture` writes the Rust twin's fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w17_offers.json"

KEX = "'mlkem768x25519-sha256', 'curve25519-sha256', 'ecdh-sha2-nistp256'"
DKEX = KEX.replace("'", '"')
GROUPS = "X25519MLKEM768:X25519:P-256"
SET1 = "#include <openssl/ssl.h>\n"

Case = tuple[dict[str, str], str, str, str]
OFFERS: dict[str, Case] = {
    # -- SSH: the library's own option, in the call or one name away ------------------------------------------
    "js_ssh2_inline": ({"a.js": f"const {{ Client }} = require('ssh2');\nconst c = new Client();\nc.connect({{ host, algorithms: {{ kex: [{KEX}] }} }});\n"}, "a.js", "kex:", "ML-KEM"),
    "js_ssh2_lines": ({"a.js": "const { Client } = require('ssh2');\nconst c = new Client();\nc.connect({\n  host,\n  algorithms: {\n    kex: [\n      'mlkem768x25519-sha256',\n      'curve25519-sha256'\n    ]\n  }\n});\n"}, "a.js", "'mlkem", "ML-KEM"),
    "js_ssh2_const": ({"a.js": f"const {{ Client }} = require('ssh2');\nconst KEX = [{KEX}];\nconst c = new Client();\nc.connect({{ host, algorithms: {{ kex: KEX }} }});\n"}, "a.js", "KEX =", "ML-KEM"),
    "js_ssh2_other_file": ({"kex.js": f"exports.preferredKex = [{KEX}];\n", "a.js": "const { Client } = require('ssh2');\nconst { preferredKex } = require('./kex');\nnew Client().connect({ host, algorithms: { kex: preferredKex } });\n"}, "kex.js", "preferredKex", "ML-KEM"),
    "js_ssh2_through_a_filter": ({"a.js": "const { SUPPORTED_KEX } = require('ssh2/lib/protocol/constants');\nconst onlyKnown = (l, a) => l.filter(x => a.includes(x));\nconst sshDefaults = () => ({\n  kex: onlyKnown([\n    'mlkem768x25519-sha256',\n    'curve25519-sha256'\n  ], SUPPORTED_KEX),\n  compress: ['none']\n});\nmodule.exports = { sshDefaults };\n", "choose.js": "const { sshDefaults } = require('./a');\nexports.hostAlgorithms = (host) => {\n  const algorithms = sshDefaults();\n  if (host.kex) algorithms.kex = host.kex;\n  return algorithms;\n};\n", "open.js": "const { Client } = require('ssh2');\nconst { hostAlgorithms } = require('./choose');\nexports.open = host => new Client().connect({ host: host.name, algorithms: hostAlgorithms(host) });\n"}, "a.js", "'mlkem", "ML-KEM"),
    "js_ssh2_sntrup": ({"a.ts": "import { Client } from 'ssh2';\nconst c = new Client();\nc.connect({ host, algorithms: { kex: ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256'] } });\n"}, "a.ts", "kex:", "NTRU"),
    "go_ssh_var": ({"a.go": f'package a\n\nimport "golang.org/x/crypto/ssh"\n\nvar defaultKex = []string{{{DKEX}}}\n\nfunc f() *ssh.ClientConfig {{\n\treturn &ssh.ClientConfig{{Config: ssh.Config{{KeyExchanges: defaultKex}}}}\n}}\n'}, "a.go", "defaultKex =", "ML-KEM"),
    "go_ssh_inline": ({"a.go": f'package a\n\nimport "golang.org/x/crypto/ssh"\n\nfunc f(c *ssh.ServerConfig) {{\n\tc.KeyExchanges = []string{{{DKEX}}}\n}}\n'}, "a.go", "KeyExchanges", "ML-KEM"),
    "py_paramiko": ({"a.py": f"import paramiko\n\n\nclass T(paramiko.Transport):\n    _preferred_kex = ({KEX})\n"}, "a.py", "_preferred_kex", "ML-KEM"),
    "py_asyncssh": ({"a.py": f"import asyncssh\n\nDEFAULT_KEX = [{KEX}]\n\n\nasync def f(host):\n    return await asyncssh.connect(host, kex_algs=DEFAULT_KEX)\n"}, "a.py", "DEFAULT_KEX =", "ML-KEM"),
    "rb_net_ssh": ({"a.rb": f"require 'net/ssh'\n\nKEX = %w[mlkem768x25519-sha256 curve25519-sha256].freeze\n\nNet::SSH.start(host, user, kex: KEX) {{ |s| s.exec!('ls') }}\n"}, "a.rb", "KEX =", "ML-KEM"),
    "c_libssh": ({"a.c": '#include <libssh/libssh.h>\n#define DEFAULT_KEX "mlkem768x25519-sha256,curve25519-sha256"\n\nint f(ssh_session s)\n{\n\treturn ssh_options_set(s, SSH_OPTIONS_KEY_EXCHANGE, DEFAULT_KEX);\n}\n'}, "a.c", "#define DEFAULT_KEX", "ML-KEM"),
    "php_phpseclib": ({"a.php": f"<?php\nuse phpseclib3\\Net\\SSH2;\n$ssh = new SSH2($host);\n$ssh->setPreferredAlgorithms(['kex' => [{KEX}]]);\n"}, "a.php", "setPreferred", "ML-KEM"),
    "java_jsch": ({"A.java": 'import com.jcraft.jsch.JSch;\nclass A {\n  static final String KEX = "mlkem768x25519-sha256,curve25519-sha256";\n  void f() {\n    JSch.setConfig("kex", KEX);\n  }\n}\n'}, "A.java", "KEX =", "ML-KEM"),
    # an implementation of its own: the list says it is the default, and the code that negotiates reads it
    "own_defaults": ({"lib/alg.rb": "module T\n  DEFAULT_ALGORITHMS = {\n    kex: %w[mlkem768x25519-sha256 curve25519-sha256],\n    host_key: %w[ssh-ed25519 rsa-sha2-512]\n  }.freeze\nend\n", "lib/session.rb": "require 'socket'\nmodule T\n  class Session\n    def initialize(host)\n      @socket = TCPSocket.new(host, 22)\n      @socket.write(%(SSH-2.0-T_1.0))\n      @kex = DEFAULT_ALGORITHMS[:kex]\n    end\n  end\nend\n"}, "lib/alg.rb", "kex: %w", "ML-KEM"),
    # -- TLS ----------------------------------------------------------------------------------------------------
    "c_macro": ({"a.h": f'#define TLS_GROUPS "{GROUPS}"\n', "a.c": SET1 + '#include "a.h"\n\nint f(SSL_CTX *c)\n{\n\treturn SSL_CTX_set1_groups_list(c, TLS_GROUPS);\n}\n'}, "a.h", "TLS_GROUPS", "ML-KEM"),
    "c_static": ({"a.c": SET1 + f'static const char *groups = "{GROUPS}";\n\nint f(SSL_CTX *c)\n{{\n\treturn SSL_CTX_set1_groups_list(c, groups);\n}}\n'}, "a.c", "*groups =", "ML-KEM"),
    "c_libtls_commas": ({"a.c": '#include <tls.h>\n#define CURVES "X25519MLKEM768,P-384,X25519,P-256"\n\nint f(struct tls_config *c)\n{\n\treturn tls_config_set_ecdhecurves(c, CURVES);\n}\n'}, "a.c", "#define CURVES", "ML-KEM"),
    "c_the_setter_itself": ({"i.h": '#define CURVES_DEFAULT "X25519MLKEM768,P-384,X25519,P-256"\n', "c.c": '#include "i.h"\n#include <string.h>\n\nint\ntls_config_set_ecdhecurves(struct tls_config *config, const char *curves)\n{\n\tif (curves == NULL || strcasecmp(curves, "default") == 0)\n\t\tcurves = CURVES_DEFAULT;\n\treturn parse(config, curves);\n}\n'}, "i.h", "CURVES_DEFAULT", "ML-KEM"),
    "c_one_variable_between": ({"a.c": SET1 + f'#define GROUPS_DEFAULT "{GROUPS}"\n\nint f(SSL_CTX *c, const char *want)\n{{\n\tconst char *g = want;\n\tif (g == NULL)\n\t\tg = GROUPS_DEFAULT;\n\treturn SSL_CTX_set1_groups_list(c, g);\n}}\n'}, "a.c", "#define GROUPS_DEFAULT", "ML-KEM"),
    "c_curl": ({"a.c": f'#include <curl/curl.h>\n#define EC "{GROUPS}"\n\nvoid f(CURL *h)\n{{\n\tcurl_easy_setopt(h, CURLOPT_SSL_EC_CURVES, EC);\n}}\n'}, "a.c", "#define EC", "ML-KEM"),
    "go_var": ({"a.go": 'package a\n\nimport "crypto/tls"\n\nvar prefs = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}\n\nfunc f() *tls.Config {\n\treturn &tls.Config{CurvePreferences: prefs}\n}\n'}, "a.go", "prefs =", "ML-KEM"),
    "go_other_file": ({"p/groups.go": 'package p\n\nimport "crypto/tls"\n\nvar DefaultCurvePreferences = []tls.CurveID{\n\ttls.X25519MLKEM768,\n\ttls.X25519,\n}\n', "p/s.go": 'package p\n\nimport "crypto/tls"\n\nfunc f() *tls.Config {\n\treturn &tls.Config{CurvePreferences: DefaultCurvePreferences}\n}\n'}, "p/groups.go", "tls.X25519MLKEM768", "ML-KEM"),
    "js_const": ({"a.js": f"const https = require('https');\nconst CURVES = '{GROUPS}';\nhttps.createServer({{ key, cert, ecdhCurve: CURVES }}, app).listen(443);\n"}, "a.js", "CURVES =", "ML-KEM"),
    "js_joined": ({"a.js": "const tls = require('tls');\nconst GROUPS = ['X25519MLKEM768', 'X25519'];\ntls.DEFAULT_ECDH_CURVE = GROUPS.join(':');\n"}, "a.js", "GROUPS =", "ML-KEM"),
    "py_const": ({"a.py": f"import ssl\n\nGROUPS = \"{GROUPS}\"\n\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.set_groups(GROUPS)\n"}, "a.py", "GROUPS =", "ML-KEM"),
    "rb_const": ({"a.rb": f"require 'openssl'\nGROUPS = '{GROUPS}'\nctx = OpenSSL::SSL::SSLContext.new\nctx.ecdh_curves = GROUPS\n"}, "a.rb", "GROUPS =", "ML-KEM"),
    "rs_const": ({"a.rs": f'use openssl::ssl::{{SslAcceptor, SslMethod}};\n\nconst GROUPS: &str = "{GROUPS}";\n\nfn f() {{\n    let mut b = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();\n    b.set_groups_list(GROUPS).unwrap();\n}}\n'}, "a.rs", "GROUPS:", "ML-KEM"),
    "c_local_array": ({"a.c": SET1 + "void f(SSL_CTX *c)\n{\n\tconst uint16_t groups[] = { SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519 };\n\tSSL_CTX_set1_group_ids(c, groups, 2);\n}\n"}, "a.c", "groups[] =", "ML-KEM"),
    "c_global_set_in_one_function": ({"a.c": SET1 + f'static const char *groups;\n\nvoid init(void)\n{{\n\tgroups = "{GROUPS}";\n}}\n\nint f(SSL_CTX *c)\n{{\n\treturn SSL_CTX_set1_groups_list(c, groups);\n}}\n'}, "a.c", "groups = ", "ML-KEM"),
    "java_named_groups": ({"A.java": 'import javax.net.ssl.SSLParameters;\nclass A {\n  static final String[] GROUPS = {"X25519MLKEM768", "x25519"};\n  void f(SSLParameters p) {\n    p.setNamedGroups(GROUPS);\n  }\n}\n'}, "A.java", "GROUPS =", "ML-KEM"),
}

TWINS: dict[str, Case] = {
    "names_for_a_parser": ({"a.js": f"const KEX_NAMES = [{KEX}];\nexports.isKex = s => KEX_NAMES.includes(s);\n"}, "a.js", "KEX_NAMES =", "ML-KEM"),
    "names_for_a_parser_beside_ssh2": ({"a.js": f"const {{ Client }} = require('ssh2');\nconst KEX_NAMES = [{KEX}];\nexports.isKex = s => KEX_NAMES.includes(s);\nexports.connect = o => new Client().connect(o);\n"}, "a.js", "KEX_NAMES =", "ML-KEM"),
    "refused": ({"a.py": f"import paramiko\n\nREFUSED = [{KEX}]\n\nc = paramiko.SSHClient()\nc.connect(host, disabled_algorithms={{'kex': REFUSED}})\n"}, "a.py", "REFUSED =", "ML-KEM"),
    "refused_inline": ({"a.py": f"import paramiko\n\nc = paramiko.SSHClient()\nc.connect(host, disabled_algorithms={{'kex': [{KEX}]}})\n"}, "a.py", "disabled", "ML-KEM"),
    "removed_js": ({"a.js": f"const {{ Client }} = require('ssh2');\nnew Client().connect({{ host, algorithms: {{ kex: {{ remove: [{KEX}] }} }} }});\n"}, "a.js", "remove:", "ML-KEM"),
    "expected_by_a_test": ({"test/kex.test.js": f"const {{ Client }} = require('ssh2');\nconst expected = [{KEX}];\nassert.deepEqual(defaults().kex, expected);\n"}, "test/kex.test.js", "expected =", "ML-KEM"),
    "policy_of_a_scanner": ({"policy.py": f"BUILTIN_POLICIES = {{\n    'Hardened': {{'version': 1,\n                 'kex': [{KEX}],\n                 'server_policy': True}}}}\nBANNER = 'SSH-2.0-Check_1.0'\n\n\ndef check(found, name):\n    return found == BUILTIN_POLICIES[name]['kex']\n"}, "policy.py", "'kex':", "ML-KEM"),
    "a_doc_string": ({"a.py": f"import asyncssh\n\n\ndef f(host):\n    \"\"\"Connects. kex_algs=[{KEX}] is the default.\"\"\"\n    return asyncssh.connect(host)\n"}, "a.py", "kex_algs", "ML-KEM"),
    "own_defaults_nobody_reads": ({"lib/alg.rb": "module T\n  DEFAULT_ALGORITHMS = {\n    kex: %w[mlkem768x25519-sha256 curve25519-sha256]\n  }.freeze\nend\n"}, "lib/alg.rb", "kex: %w", "ML-KEM"),
    "tls_names_for_a_parser": ({"a.c": '#include <string.h>\nstatic const char *names[] = { "X25519MLKEM768", "X25519" };\n\nint known(const char *s)\n{\n\tfor (int i = 0; i < 2; i++)\n\t\tif (!strcmp(names[i], s))\n\t\t\treturn 1;\n\treturn 0;\n}\n'}, "a.c", "*names[]", "ML-KEM"),
    "tls_macro_printed": ({"a.c": SET1 + f'#define TLS_GROUPS "{GROUPS}"\n\nvoid usage(void)\n{{\n\tprintf("groups: %s\\n", TLS_GROUPS);\n}}\n'}, "a.c", "#define TLS_GROUPS", "ML-KEM"),
    "tls_macro_compared": ({"a.c": SET1 + f'#define TLS_GROUPS "{GROUPS}"\n\nint f(SSL_CTX *c, const char *s)\n{{\n\tif (strcmp(s, TLS_GROUPS) == 0)\n\t\treturn 1;\n\treturn SSL_CTX_set1_groups_list(c, s);\n}}\n'}, "a.c", "#define TLS_GROUPS", "ML-KEM"),
    "tls_go_table": ({"a.go": 'package a\n\nimport "crypto/tls"\n\nvar names = map[tls.CurveID]string{\n\ttls.X25519MLKEM768: "X25519MLKEM768",\n\ttls.X25519: "X25519",\n}\n\nfunc Name(c tls.CurveID) string { return names[c] }\n'}, "a.go", "tls.X25519MLKEM768:", "ML-KEM"),
    "tls_test_expects": ({"tests/test_groups.py": f"import ssl\n\nEXPECTED = \"{GROUPS}\"\n\n\ndef test_groups():\n    assert server.groups == EXPECTED\n"}, "tests/test_groups.py", "EXPECTED =", "ML-KEM"),
    "tls_switched_off": ({"a.c": SET1 + f'#if 0\n#define TLS_GROUPS "{GROUPS}"\n#endif\n\nint f(SSL_CTX *c)\n{{\n\treturn SSL_CTX_set1_groups_list(c, TLS_GROUPS);\n}}\n'}, "a.c", "#define TLS_GROUPS", "ML-KEM"),
    "tls_local_of_another_function": ({"a.c": SET1 + "void g(void)\n{\n\tconst uint16_t groups[] = { SSL_GROUP_X25519_MLKEM768 };\n\tshow(groups);\n}\n\nvoid f(SSL_CTX *c, uint16_t *groups)\n{\n\tSSL_CTX_set1_group_ids(c, groups, 2);\n}\n"}, "a.c", "const uint16_t", "ML-KEM"),
    "py_local_of_another_function": ({"a.py": f"import ssl\n\n\ndef g():\n    groups = \"{GROUPS}\"\n    show(groups)\n\n\ndef f(ctx, groups):\n    ctx.set_groups(groups)\n"}, "a.py", "groups = ", "ML-KEM"),
    "tls_array_of_records": ({"a.c": SET1 + "static const struct row rows[] = { { SSL_GROUP_X25519_MLKEM768, 1 } };\n\nvoid f(SSL_CTX *c)\n{\n\tSSL_CTX_set1_group_ids(c, rows, 2);\n}\n"}, "a.c", "rows[] =", "ML-KEM"),
    "tls_macro_nobody_reads": ({"a.h": f'#define TLS_GROUPS "{GROUPS}"\n'}, "a.h", "#define TLS_GROUPS", "ML-KEM"),
}

SIGNS = "import jwt\n\n\ndef f(key):\n    return jwt.encode({'sub': '1'}, key, algorithm='RS256')\n"
KEM = "from cryptography.hazmat.primitives.asymmetric import mlkem\n\n\ndef f():\n    return mlkem.MLKEM768PrivateKey.generate()\n"
AGREES = "from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef f(k, p):\n    return k.exchange(ec.ECDH(), p)\n"
SSHD = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
NGINX = "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_certificate a.pem;\n}\n"
SSL_CONF = "[ssl_sect]\nsystem_default = s\n[s]\nMinProtocol = TLSv1.2\n"
PLAIN = "print('hello')\n"

# name -> (case, the headline, the key establishment) as they must read; a name that begins with `same_` reads so before too.
MORE_WANT: dict[str, tuple[Case, str, str]] = {
    # -- point 2: the call decides the role ----------------------------------------------------------------------
    "role_php_derive": (({"a.py": SIGNS, "b.php": "<?php\nfunction f($pub, $key) {\n    return openssl_pkey_derive($pub, $key);\n}\n"}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "role_php_unwrap": (({"a.py": SIGNS, "b.php": "<?php\nfunction f($d, $key) {\n    openssl_private_decrypt($d, $out, $key, OPENSSL_PKCS1_OAEP_PADDING);\n    return $out;\n}\n"}, "a.py", "RS256", "RSA"), "classical_only", "classical_only"),
    "role_c_derive": (({"a.py": SIGNS, "b.c": "#include <openssl/evp.h>\nint f(EVP_PKEY_CTX *c, unsigned char *s, size_t *n)\n{\n\treturn EVP_PKEY_derive(c, s, n);\n}\n"}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "role_nothing_else": (({"b.php": "<?php\n$s = openssl_pkey_derive($pub, $key);\n"}, "b.php", "derive", "ECDH"), "not_established", "not_established"),
    "role_ecdh_method": (({"a.py": "import curves\n\n\ndef f(his):\n    mine = curves.new_pair()\n    return mine.ecdh_agree(his)\n"}, "a.py", "ecdh_agree", "ECDH"), "classical_only", "classical_only"),
    "role_ecdh_function": (({"a.c": "#include \"ec.h\"\nvoid f(const uint8_t *pub, const uint8_t *priv, uint8_t *out)\n{\n\tp384_ecdh(pub, priv, out);\n}\n"}, "a.c", "p384_ecdh", "ECDH"), "classical_only", "classical_only"),
    "same_role_ecdh_asked": (({"a.c": "#include \"ec.h\"\nint f(int suite)\n{\n\treturn suite_is_ecdh(suite);\n}\n"}, "a.c", "suite_is_ecdh", "ECDH"), "not_established", "not_established"),
    "same_role_ecdh_bytes": (({"a.go": "package a\n\nimport \"crypto/ecdh\"\n\nfunc f(curve ecdh.Curve, b *big) ([]byte, error) {\n\tbytes, err := bigBytesECDH(curve, b)\n\treturn bytes, err\n}\n"}, "a.go", "bigBytesECDH", "ECDH"), "not_established", "none_found"),
    "same_role_named_only": (({"a.py": SIGNS, "b.php": "<?php\n// openssl_pkey_derive($pub, $key) would agree on a key\necho 'openssl_pkey_derive(';\n"}, "a.py", "RS256", "RSA"), "classical_only", "none_found"),
    "same_role_own_function": (({"a.py": SIGNS, "b.php": "<?php\nif (!function_exists('openssl_pkey_derive')) {\n    function openssl_pkey_derive($a, $b) { return false; }\n}\n"}, "a.py", "RS256", "RSA"), "classical_only", "none_found"),
    "same_role_only_a_test": (({"a.py": SIGNS, "tests/b.php": "<?php\n$s = openssl_pkey_derive($pub, $key);\n"}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "same_role_pq_behind_a_switch": (({"a.c": "#include <oqs/oqs.h>\n#ifdef WITH_MLKEM_SECRET\nOQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n#endif\nRSA *r = RSA_new();\n"}, "a.c", "RSA_new", "RSA"), "classical_only", "no_quantum_vulnerable_detected"),
    "same_role_known": (({"a.py": AGREES, "b.php": "<?php\n$s = openssl_pkey_derive($pub, $key);\n"}, "a.py", "ECDH", "ECDH"), "classical_only", "classical_only"),
    # -- point 3: test code, and a TLS question beside SSH ----------------------------------------------------------
    "head_tls_in_a_test": (({"sshd_config": SSHD, "test/openssl.cnf": SSL_CONF}, "sshd_config", "Kex", "ML-KEM"), "hybrid_partial", "hybrid_partial"),
    "head_tls_beside_ssh": (({"sshd_config": SSHD, "nginx.conf": NGINX}, "sshd_config", "Kex", "ML-KEM"), "hybrid_partial", "hybrid_partial"),
    "head_kem_used_by_a_test_named_in_code": (({"a.py": SIGNS, "b.py": "ALGORITHM = 'ML-KEM-768'\nprint(load(ALGORITHM))\n", "tests/test_k.py": KEM}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "head_kem_only_in_a_test": (({"a.py": SIGNS, "tests/test_k.py": KEM}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "head_ecdh_named_in_code_used_in_a_test": (({"a.py": SIGNS, "b.py": "ALGORITHM = 'ECDH'\nprint(load(ALGORITHM))\n", "tests/test_k.py": AGREES}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "head_ecdh_only_in_a_test": (({"a.py": SIGNS, "tests/test_k.py": AGREES}, "a.py", "RS256", "RSA"), "classical_only", "not_established"),
    "head_rsa_only_in_a_test": (({"a.py": KEM, "b.py": AGREES, "tests/test_s.py": SIGNS}, "a.py", "MLKEM768", "ML-KEM"), "hybrid_partial", "hybrid_partial"),
    "same_head_only_tests": (({"tests/test_s.py": SIGNS}, "tests/test_s.py", "RS256", "RSA"), "classical_only", "none_found"),
    "same_head_rsa_in_a_test_and_nothing_else": (({"a.py": PLAIN, "tests/test_s.py": SIGNS}, "tests/test_s.py", "RS256", "RSA"), "classical_only", "none_found"),
    "same_head_two_servers": (({"a.conf": NGINX, "b.conf": NGINX.replace("ssl_certificate", "ssl_ecdh_curve X25519MLKEM768:X25519;\n    ssl_certificate")}, "b.conf", "ssl_ecdh_curve", "ML-KEM"), "not_established", "not_established"),
    "head_server_beside_code": (({"a.c": OFFERS["c_macro"][0]["a.c"].replace('#include "a.h"', f'#define TLS_GROUPS "{GROUPS}"'), "nginx.conf": NGINX}, "a.c", "#define", "ML-KEM"), "not_established", "not_established"),
    "same_head_ssh_named_in_a_comment": (({"a.py": KEM + "# as mlkem768x25519-sha256 in SSH\n", "b.py": AGREES, "nginx.conf": NGINX}, "a.py", "MLKEM768", "ML-KEM"), "not_established", "not_established"),
    "head_a_file_of_the_program": (({"a.c": OFFERS["c_macro"][0]["a.c"].replace('#include "a.h"', f'#define TLS_GROUPS "{GROUPS}"'), "b.c": SET1 + "\nvoid g(SSL_CTX *c)\n{\n\tSSL_CTX_set_options(c, SSL_OP_NO_TLSv1_1);\n\tSSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);\n}\n"}, "a.c", "#define", "ML-KEM"), "hybrid_partial", "hybrid_partial"),
}
MORE: dict[str, Case] = {name: case for name, (case, _, _) in MORE_WANT.items()}


# What the start commit answered for the twins; `refused` reads as open since W22, and `tls_switched_off` was so before.
TWINS_WANT: dict[str, list] = {
    "names_for_a_parser": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "names_for_a_parser_beside_ssh2": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "refused": [[["not_established", "no_operation_seen"]], "not_established", "not_established"],
    "refused_inline": [[["not_established", "ban"]], "unknown", "none_found"],
    "removed_js": [[["not_established", "option"]], "not_established", "not_established"],
    "expected_by_a_test": [[["not_established", "table"]], "not_established", "not_established"],
    "policy_of_a_scanner": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "a_doc_string": [[["mention", "text"]], "unknown", "none_found"],
    "own_defaults_nobody_reads": [[["not_established", "lookup"]], "not_established", "not_established"],
    "tls_names_for_a_parser": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "tls_macro_printed": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "tls_macro_compared": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "tls_go_table": [[["not_established", "consumer_not_seen"]], "not_established", "not_established"],
    "tls_test_expects": [[["not_established", "field"]], "not_established", "not_established"],
    "tls_switched_off": [[["mention", "declaration"]], "hybrid_partial", "hybrid_partial"],
}


def documents(scan, base: Path, cases: dict[str, Case]):
    for name, (files, path, piece, family) in cases.items():
        tree = base / name
        for rel, text in files.items():
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).write_text(text, encoding="utf-8", newline="\n")
        line = next(n for n, t in enumerate(files[path].split("\n"), 1) if piece in t)
        doc = scan(tree, symmetric=True)
        yield name, line, doc, [[r["use"], r["use_reason"]] for items in doc["evidence"].values() for r in items
                                if isinstance(r, dict) and (r.get("path"), r.get("line"), r.get("algorithm")) == (path, line, family)]


def answers(scan, base: Path, cases: dict[str, Case]) -> dict[str, list]:
    """The use of the row, the headline and the key establishment."""
    return {name: [rows, doc["summary"]["pqc_readiness"], doc["summary"]["readiness_by_role"]["key_establishment"]]
            for name, _, doc, rows in documents(scan, base, cases)}


SAID = ("pqc_readiness", "readiness_by_role", "readiness_not_established", "readiness_open", "by_role", "test_code_set_aside", "tls_question_open")


def fixture(scan, base: Path) -> dict[str, dict]:
    """What the Rust twin's test reads: each case with the whole of what the summary says of readiness."""
    cases = {**OFFERS, **TWINS, **MORE}
    return {name: {"files": cases[name][0], "path": cases[name][1], "line": line, "family": cases[name][3], "rows": rows,
                   "summary": {key: doc["summary"].get(key) for key in SAID}}
            for name, line, doc, rows in documents(scan, base, cases)}


if __name__ == "__main__":
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    from qrp_mcp.scan import scan_directory
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps(fixture(scan_directory, Path(tempfile.mkdtemp())), ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8", newline="\n")
        raise SystemExit
    for title, cases in (("OFFERS", OFFERS), ("TWINS", TWINS), ("MORE", MORE)):
        print("==", title)
        for name, said in answers(scan_directory, Path(tempfile.mkdtemp()), cases).items():
            print(f"{name:34} {json.dumps(said)}")
