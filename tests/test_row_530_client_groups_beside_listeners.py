"""Row 530 (Rohan Ramesh, 17.11.2026; probe linkedin-postove/2026-11-17/rohan-proba, 0.49.0): an nginx
server offering only X25519MLKEM768 and a HAProxy backend asking `curves X25519:P-256` were both
found, and nothing said that the two ends share no group: `layer_disagreements: []`.

Which client connects to which listener is not in the files, so no edge is guessed. The groups the
client side asks for are now listed beside `tls_listeners`, as `tls_client_groups`, with the
sentence that whether they meet a listener is not established. The client-side settings, from
their documentation (saved 30.11.2026 in zadachi/qrp-mcp/triazh-0.55/izpalnenie/izvori/530):

- HAProxy (configuration.html, 3.0): `curves` on a `server` / `default-server` line, and the global
  `ssl-default-server-curves` -- "the list of elliptic curves algorithms ... negotiated during the
  SSL/TLS handshake";
- nginx `proxy_ssl_conf_command Groups ...` -- "Sets arbitrary OpenSSL configuration commands when
  establishing a connection with the proxied HTTPS server";
- curl `--curves <list>` -- "Set specific curves to use during SSL session establishment";
- Python `SSLContext.set_ecdh_curve` and Go `tls.Config.CurvePreferences`, where the same file makes
  a client connection and no server (`side` says how it was read).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory

NGINX = "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
HAPROXY = ("global\n  ssl-default-bind-curves X25519MLKEM768\n"
           "backend be\n  server s1 10.0.0.2:443 ssl verify required curves X25519:P-256\n")


def _places(root: Path, files: dict[str, str]) -> dict:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return scan_directory(root)


def test_the_rohan_probe(tmp_path):
    result = _places(tmp_path, {"nginx/nginx.conf": NGINX, "haproxy/haproxy.cfg": HAPROXY})
    block = result["tls_client_groups"]
    assert "not established" in block["meaning"]
    assert [(p["path"], p["line"], p["setting"], [g["name"] for g in p["groups"]])
            for p in block["places"]] == [("haproxy/haproxy.cfg", 4, "server ... curves",
                                           ["X25519", "P-256"])]
    assert result["tls_listeners"]["count"] == 1


@pytest.mark.parametrize("rel, text, line, setting, names", [
    ("haproxy.cfg", "defaults\n  default-server ssl curves X25519MLKEM768:X25519\n", 2,
     "default-server ... curves", ["X25519MLKEM768", "X25519"]),
    ("haproxy.cfg", "global\n  ssl-default-server-curves P-256\n", 2, "ssl-default-server-curves",
     ["P-256"]),
    ("nginx.conf", "location / {\n  proxy_pass https://origin;\n  proxy_ssl_conf_command Groups X25519:secp256r1;\n}\n",
     3, "proxy_ssl_conf_command Groups", ["X25519", "secp256r1"]),
    ("fetch.sh", "curl --curves X25519MLKEM768 https://api.example\n", 1, "curl --curves",
     ["X25519MLKEM768"]),
    ("client.py", "import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('prime256v1')\n"
                  "s = ctx.wrap_socket(sock, server_hostname='api.example')\n", 3, "set_ecdh_curve",
     ["prime256v1"]),
    ("dial.go", "package main\nimport \"crypto/tls\"\nvar cfg = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}\n"
                "func f() { tls.Dial(\"tcp\", \"api:443\", cfg) }\n", 3, "CurvePreferences",
     ["X25519", "CurveP256"]),
], ids=["default-server", "ssl-default-server-curves", "nginx-proxy", "curl", "python", "go"])
def test_each_client_setting(tmp_path, rel, text, line, setting, names):
    places = _places(tmp_path, {rel: text})["tls_client_groups"]["places"]
    assert [(p["line"], p["setting"], [g["name"] for g in p["groups"]]) for p in places] == [
        (line, setting, names)], places


@pytest.mark.parametrize("rel, text", [
    ("haproxy.cfg", "frontend fe\n  bind :443 ssl crt /x.pem curves X25519MLKEM768\n"),
    ("server.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.set_ecdh_curve('prime256v1')\n"),
    ("srv.go", "package main\nimport \"crypto/tls\"\nvar cfg = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
               "func f() { tls.Listen(\"tcp\", \":443\", cfg) }\n"),
])
def test_a_server_side_setting_is_not_listed(tmp_path, rel, text):
    assert _places(tmp_path, {rel: text}).get("tls_client_groups") is None


def test_it_reaches_the_cbom(tmp_path):
    result = _places(tmp_path, {"haproxy/haproxy.cfg": HAPROXY})
    props = {p["name"]: p["value"] for p in cyclonedx.build(result)["properties"]}
    assert json.loads(props["qrp:tls_client_groups"])[0]["groups"] == ["X25519", "P-256"]
