"""Row 772 (0.60.0; Brian C, probe linkedin-postove/2026-12-11/brianc/proba): nginx `ssl_protocols
TLSv1.2` said only "TLSv1.2 is configured here", and Postfix `!TLSv1.3` "TLSv1.3 is forbidden here".
Neither the row nor the summary said that on such a listener no post-quantum hybrid key exchange
can be negotiated.

Checked against the source first (П, 22.12.2026): draft-ietf-tls-ecdhe-mlkem-05 "defines three hybrid
key agreement mechanisms for TLS 1.3" (abstract); draft-ietf-tls-hybrid-design-16 §1.4 "focuses on
hybrid ephemeral key exchange in TLS 1.3". Neither forbids TLS 1.2 in words; the groups are defined
for TLS 1.3 only, and that is what is said.

Now a protocol row whose line forbids TLS 1.3, or lists the enabled versions without it (nginx
`ssl_protocols`, Apache `SSLProtocol` without `all`, HAProxy `ssl-max-ver` below 1.3), carries
`post_quantum_key_exchange: "not_negotiable"` with the reason, and `summary.tls13_off` names the
places. `pqc_readiness` is not changed by it (row 626 is still to be checked against OpenSSL).
Control: `ssl_protocols TLSv1.2 TLSv1.3` says nothing of the kind.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path: Path, name: str, text: str) -> dict:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _off(result: dict) -> set[tuple[str, int]]:
    rows = {(p["path"], p["line"]) for p in result["evidence"]["protocols"]
            if p.get("post_quantum_key_exchange") == "not_negotiable"}
    assert rows == {(x["path"], x["line"]) for x in result["summary"].get("tls13_off", [])}
    return rows


@pytest.mark.parametrize("name,text,line", [
    ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n}\n", 3),
    ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.1 TLSv1.2;\n}\n", 3),
    ("postfix/main.cf", "smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1.3\n", 2),
    ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol all -TLSv1.3\n</VirtualHost>\n", 3),
    ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol TLSv1.2\n</VirtualHost>\n", 3),
    ("haproxy/haproxy.cfg", "frontend f\n  bind :443 ssl crt /x.pem ssl-max-ver TLSv1.2\n", 2),
])
def test_row_772_tls13_off_is_said(tmp_path, name, text, line):
    assert (name, line) in _off(_scan(tmp_path, name, text))


@pytest.mark.parametrize("name,text", [
    ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n"),
    ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol all -SSLv3\n</VirtualHost>\n"),
])
def test_row_772_control_tls13_on(tmp_path, name, text):
    assert _off(_scan(tmp_path, name, text)) == set()
