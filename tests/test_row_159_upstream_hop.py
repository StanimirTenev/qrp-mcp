"""Row 159 (Neil Patrick D., 27.10.2026; probe linkedin-postove/2026-10-28/stai-dora-2/proba/t1-edge,
0.37.0): an nginx edge with `ssl_ecdh_curve X25519MLKEM768:X25519` and `proxy_pass` to an origin;
`proxy_ssl_protocols TLSv1.2` was recorded as a protocol like any other, with nothing tying it to
the hop to the origin.

A TLS setting of the connection a proxy makes onward is now marked so (`hop: to_proxied_server`,
with `hop_basis`): nginx `proxy_ssl_*` / `grpc_ssl_*` / `uwsgi_ssl_*` ("Enables the specified
protocols for requests to a proxied HTTPS server", ngx_http_proxy_module), Apache `SSLProxy*`
("Configure usable SSL protocol flavors for proxy usage", "Equivalent to SSLCipherSuite, but for the
proxy connection", mod_ssl 2.4), HAProxy options on a `server` / `default-server` line and the
global `ssl-default-server-*` ("when SSL is used to communicate with the server", configuration
3.0). It is said on protocols rows, static_rsa_kex rows and cipher_suites places, and the nginx
groups are in tls_client_groups (row 530).

Not done here: a readiness per hop (`summary.pqc_readiness` stays one label for the tree) -- that
waits on the decision about the label of a mixed estate.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

EDGE = ("http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n"
        "    ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        "    location / { proxy_pass https://origin; proxy_ssl_protocols TLSv1.2; }\n  }\n}\n")


def _protocols(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def test_the_edge_probe(tmp_path):
    result = _protocols(tmp_path, "nginx.conf", EDGE)
    rows = {(r["line"], r["version"]): r for r in result["evidence"]["protocols"]}
    assert rows[(6, "TLSv1.2")]["hop"] == "to_proxied_server"
    assert "proxied" in rows[(6, "TLSv1.2")]["hop_basis"]
    assert "hop" not in rows[(4, "TLSv1.3")]


@pytest.mark.parametrize("name, text, line", [
    ("a.conf", "location /api { grpc_pass grpcs://b; grpc_ssl_protocols TLSv1.2; }\n", 1),
    ("b.conf", "location / {\n  uwsgi_pass u;\n  uwsgi_ssl_protocols TLSv1.1;\n}\n", 3),
    ("ssl.conf", "SSLProxyEngine on\nSSLProxyProtocol -all +TLSv1.2\n", 2),
    ("haproxy.cfg", "backend be\n  server s1 10.0.0.2:443 ssl ssl-max-ver TLSv1.2 verify required\n", 2),
    ("haproxy.cfg", "global\n  ssl-default-server-options ssl-min-ver TLSv1.2\n", 2),
], ids=["grpc", "uwsgi", "apache", "haproxy-server", "haproxy-global"])
def test_each_upstream_protocol_setting(tmp_path, name, text, line):
    rows = [r for r in _protocols(tmp_path, name, text)["evidence"]["protocols"]
            if r["line"] == line and r.get("version")]
    assert rows and all(r.get("hop") == "to_proxied_server" for r in rows), rows


def test_upstream_ciphers(tmp_path):
    result = _protocols(tmp_path, "ssl.conf", "SSLProxyCipherSuite RSA:!aNULL\n")
    (row,) = result["evidence"]["static_rsa_kex"]
    assert row["hop"] == "to_proxied_server"
    result = _protocols(tmp_path, "nginx.conf",
                        "location / { proxy_pass https://o; proxy_ssl_ciphers AES128-SHA; }\n")
    assert all(p.get("hop") == "to_proxied_server" for p in result["cipher_suites"]
               if p["path"] == "nginx.conf")


def test_a_listener_setting_has_no_hop(tmp_path):
    result = _protocols(tmp_path, "haproxy.cfg",
                        "frontend fe\n  bind :443 ssl crt /x.pem ssl-max-ver TLSv1.2\n")
    assert all("hop" not in r for r in result["evidence"]["protocols"])


@pytest.mark.parametrize("name, text", [
    ("nginx.conf", "server { listen 443 ssl; ssl_protocols TLSv1.2; }\n"),
    ("srv.py", "import ssl\nserver = ssl.wrap_socket(s, ssl_version=ssl.PROTOCOL_TLSv1_2)\n"),
], ids=["nginx-server-block", "python-variable-named-server"])
def test_a_line_starting_with_server_is_not_the_hop(tmp_path, name, text):
    rows = [r for r in _protocols(tmp_path, name, text)["evidence"]["protocols"] if r.get("version")]
    assert rows and all("hop" not in r for r in rows), rows
