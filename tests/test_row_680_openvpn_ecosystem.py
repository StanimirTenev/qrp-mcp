"""Row 680: an OpenVPN server.conf was in no ecosystem, and its classical fallback in
`tls-groups X25519MLKEM768:X25519` was no tls_groups row (0.55.0, hoth-vpn probe).

OpenVPN's man page (doc/man-sections/tls-options.rst, master @ fb07522, saved under
izvori/680-openvpn): "--tls-groups list  A list of allowable groups/curves in order of
preference" and "--ecdh-curve name  Specify the curve to use for elliptic curve Diffie
Hellman"; a configuration file writes them without dashes. Each spelling is in the closure
catalogue (tlsgroups.toml, ecosystem OpenVPN) and tested there one by one; here, the
ecosystem: a .conf with OpenVPN directives is OpenVPN, not unattributed, and its tlsgroups
operation is closed against the catalogue. An .ovpn is read only for its PEM blocks (row 350),
so its directives are not read and it is not put in this ecosystem (left open).
"""
from qrp_mcp.scan import scan_directory

SERVER = ("port 1194\nproto udp\ndev tun\nca ca.crt\ncert server.crt\nkey server.key\n"
          "dh dh2048.pem\ntls-groups X25519MLKEM768:X25519\n"
          "tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\n")


def _ecosystem(r, name):
    return next((e for e in r["ecosystems"]["present"] if e["ecosystem"] == name), None)


def test_an_openvpn_conf_is_the_openvpn_ecosystem(tmp_path):
    (tmp_path / "server.conf").write_text(SERVER)
    r = scan_directory(tmp_path)
    eco = _ecosystem(r, "OpenVPN")
    assert eco, r["ecosystems"]
    assert "tlsgroups" in eco["closed_operations"]
    assert "server.conf" not in str(r["ecosystems"].get("not_attributed"))


def test_the_fallback_is_a_tls_groups_row(tmp_path):
    (tmp_path / "server.conf").write_text(SERVER)
    r = scan_directory(tmp_path)
    assert [(g["line"], g["group"], g["family"]) for g in r["evidence"]["tls_groups"]] == [
        (8, "X25519", "X25519")]


import pytest


@pytest.mark.parametrize("text", [
    "[server]\nport = 8080\ngroups = admins\n",
    "server {\n  client_max_body_size 10m;\n}\n",            # nginx
    "client_encoding = 'UTF8'\nlisten_addresses = '*'\n",    # PostgreSQL
    "[core]\nremote = origin\n",
])
def test_a_conf_without_openvpn_directives_is_not_openvpn(tmp_path, text):
    (tmp_path / "app.conf").write_text(text)
    r = scan_directory(tmp_path)
    assert not _ecosystem(r, "OpenVPN")
