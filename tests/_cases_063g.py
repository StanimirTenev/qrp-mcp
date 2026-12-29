"""Batch 0.63.0, rows 1020, 1022 and 1023: the inputs, shared by test_batch063g.py and the Rust twin
(crates/qrpscan/src/tests063g.rs).

`python tests/_cases_063g.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row<N>g.json: the
files with Python's answers. A file's content is text, or bytes written as base64 in the fixture."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures"
FIELDS = ("path", "line", "algorithm", "evidence_kind", "description", "excerpt", "curve", "key_size", "role", "operation")
ROWS: dict[int, dict[str, tuple]] = {}

S2, S3, T0, T1, T2, T3 = "SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"


def _v(file: str, text: str, on: dict[int, tuple] | None = None, off: dict[int, tuple] | None = None, unread=()) -> tuple:
    """({file: text}, {line: the versions enabled}, {line: the versions forbidden}, the settings not decoded)."""
    return {file: text}, on or {}, off or {}, tuple(unread)


_KEY = "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\%s]\n"
_REG = "Windows Registry Editor Version 5.00\n"
_WCF = '<configuration>\n<!-- <transport sslProtocols="Ssl3"/> -->\n<transport sslProtocols="%s"/>\n</configuration>\n'
ROWS[1020] = {
    "vsftpd": _v("vsftpd.conf", "ssl_enable=YES\nssl_sslv2=YES\nssl_sslv3=NO\nssl_tlsv1=YES\n#ssl_sslv3=YES\n", {2: (S2,), 4: (T0,)}, {3: (S3,)}),
    "vsftpd_no_enable": _v("vsftpd.conf", "ssl_sslv3=YES\n", {1: (S3,)}),
    "vsftpd_tls_off": _v("vsftpd.conf", "ssl_enable=NO\nssl_sslv3=YES\n"),
    "cyrus": _v("imapd.conf", "tls_versions: ssl2 ssl3 tls1_0 tls1_2\n", {1: (S2, S3, T0, T2)}),
    "cyrus_new": _v("imapd.conf", "tls_versions: tls1_2 tls1_3\n# tls_versions: ssl3\n", {1: (T2, T3)}),
    "cyrus_unknown": _v("imapd.conf", "tls_versions: tls2_0\n", unread=[(1, "tls_versions")]),
    "squid_min": _v("squid.conf", "https_port 443 tls-cert=/a tls-min-version=1.0 \\\n  options=NO_SSLv3,NO_TLSv1_1\ntls_outgoing_options min-version=1.1\n",
                    {1: (T0,), 3: (T1,)}, {2: (S3, T1)}),
    "squid_min_new": _v("squid.conf", "https_port 443 tls-min-version=1.2\nhttp_port 3128\nacl a url_regex version=3\n", {1: (T2,)}),
    "squid_only": _v("squid.conf", "https_port 443 cert=/a version=4\ncache_peer p parent 443 0 ssl sslversion=3 login=joe:sesame\nsslproxy_version 2\nsslproxy_options NO_SSLv2:NO_TLSv1\n",
                     {1: (T0,), 2: (S3,), 3: (S2,)}, {4: (S2, T0)}),
    "schannel": _v("s.reg", _REG + _KEY % "SSL 3.0\\Server" + '"Enabled"=dword:ffffffff\n\n' + _KEY % "TLS 1.0\\Client" + '"Enabled"=dword:00000000\n"DisabledByDefault"=dword:00000000\n',
                   {3: (S3,)}, {6: (T0,)}),
    "schannel_by_default": _v("s.reg", _REG + _KEY % "TLS 1.1\\Client" + '"DisabledByDefault"=dword:00000000\n' + _KEY % "SSL 2.0\\Client" + '"DisabledByDefault"=dword:00000001\n', {3: (T1,)}),
    "schannel_removed": _v("s.reg", _REG + "[-" + (_KEY % "SSL 3.0\\Server")[1:] + '"Enabled"=dword:1\n'),
    "schannel_dtls": _v("s.reg", _REG + _KEY % "DTLS 1.0\\Server" + '"Enabled"=dword:1\n', {3: ("DTLSv1.0",)}),
    "schannel_pct": _v("s.reg", _REG + _KEY % "PCT 1.0\\Server" + '"Enabled"=dword:1\n', unread=[(3, "SCHANNEL PCT 1.0 Server")]),
    "winhttp": _v("s.reg", _REG + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp]\n"
                  '"DefaultSecureProtocols"=dword:000000a0\n"SecureProtocols"=dword:00000800\n', {3: (S3, T0), 4: (T2,)}),
    "wcf": _v("web.config", _WCF % "Tls|Tls11|Tls12", {3: (T0, T1, T2)}),
    "wcf_default": _v("app.config", _WCF % "Default", {3: (S3, T0)}),
    "wcf_none": _v("web.config", _WCF % "None"),
    "kestrel": _v("appsettings.json", '{"Kestrel": {"EndpointDefaults": {\n  "SslProtocols": ["Tls",\n    "Tls13"]}}}\n', {2: (T0,), 3: (T3,)}),
    "cassandra": _v("cassandra.yaml", "client_encryption_options:\n  enabled: true\n  protocol: TLSv1\n  accepted_protocols: [TLSv1.1, TLSv1.2]\nserver_encryption_options:\n"
                    "  accepted_protocols:\n    - TLSv1  # not SSLv3\n    - TLSv1.2\nother:\n  protocol: SSLv3\n", {3: (T0,), 4: (T1, T2), 7: (T0,), 8: (T2,)}),
    "cassandra_default": _v("cassandra.yaml", "client_encryption_options:\n  protocol: TLS\n  # accepted_protocols: [TLSv1]\n"),
    "rabbitmq": _v("rabbitmq.conf", "ssl_options.versions.1 = tlsv1.2\nssl_options.versions.2 = tlsv1\nmanagement.ssl.versions.1 = tlsv1.1\n# ssl_options.versions.3 = sslv3\n", {1: (T2,), 2: (T0,), 3: (T1,)}),
    "rabbitmq_erlang": _v("advanced.config", "[{ssl, [{versions, ['tlsv1.2',\n   'tlsv1.1', sslv3]}]},\n %% {versions, [tlsv1]}\n {rabbit, []}].\n", {1: (T2,), 2: (T1, S3)}),
    "exim": _v("exim.conf", "openssl_options = +no_sslv2 \\\n   -no_sslv3 +no_tlsv1\n", {2: (S3,)}, {1: (S2,), 2: (T0,)}),
    "exim_other_options": _v("exim.conf", "openssl_options = -all +microsoft_big_sslv3_buffer +dont_insert_empty_fragments\n"),
    "gnutls": _v("exim.conf", "tls_require_ciphers = NORMAL:+VERS-TLS1.0:-VERS-SSL3.0:!VERS-TLS1.1\n", {1: (T0,)}, {1: (S3, T1)}, unread=[(1, "tls_require_ciphers")]),
    "gnutls_all": _v("exim.conf", "x = NONE:+VERS-TLS-ALL:-VERS-TLS1.0\ny = NORMAL:-VERS-ALL:+VERS-TLS1.2\n", {1: (T1,), 2: (T2,)}, {1: (T0,)}),
    "proftpd": _v("proftpd.conf", "<IfModule mod_tls.c>\n  TLSProtocol SSLv3 TLSv1\n  TLSProtocol TLSv1.2 TLSv1.3\n</IfModule>\n", {2: (S3, T0), 3: (T2, T3)}),
    "proftpd_all": _v("proftpd.conf", "TLSProtocol ALL -SSLv3 -TLSv1\nTLSProtocol SSLv23\n", {1: (T1, T2, T3), 2: (S3, T0, T1, T2, T3)}, {1: (S3, T0)}),
    "asterisk": _v("sip.conf", "[general]\ntlsclientmethod=sslv3 ; sslv2\n;tlsclientmethod=sslv2\n", {2: (S3,)}),
    "asterisk_http": _v("http.conf", "[general]\ntlsenable=yes\ntlsdisablev1=no\ntlsdisablev11=yes\n", {3: (T0,)}, {4: (T1,)}),
    "asterisk_pjsip": _v("pjsip.conf", "[t]\ntype=transport\nprotocol=tls\nmethod=tlsv1_1\n[e]\ntype=endpoint\nmethod=tlsv1\n", {4: (T1,)}),
    "slapd": _v("slapd.conf", "TLSProtocolMin 3.1\nsyncrepl rid=1 credentials=sesame tls_protocol_min=3.2 bindmethod=simple\n", {1: (T0, T1), 2: (T1,)}),
    "slapd_new": _v("slapd.conf", "TLSProtocolMin 3.3\n", {1: (T2,)}),
    "slapd_major": _v("ldap.conf", "TLS_PROTOCOL_MIN 3\n", {1: (S3, T0, T1)}),
    "slapd_config": _v("values.yaml", "olcTLSProtocolMin: 3.1\n", {1: (T0, T1)}),
    "slapd_unknown": _v("slapd.conf", "TLSProtocolMin 9.9\n", unread=[(1, "TLSProtocolMin")]),
    "tf_cloudfront": _v("a.tf", 'resource "aws_cloudfront_distribution" "a" {\n  minimum_protocol_version = "TLSv1_2016"\n  origin_ssl_protocols = [\n    "SSLv3",\n    # "SSLv2",\n    "TLSv1.2"\n  ]\n}\n',
                        {2: (T0, T1), 4: (S3,), 6: (T2,)}),
    "tf_azure": _v("a.tf", 'min_tls_version = "TLS1_0"\nminimum_tls_version = "1.1"\nscm_minimum_tls_version = "1.2"\nssl_minimal_tls_version_enforced = "TLS1_1"\nmin_protocol_version = "TLSv1_1"\n'
                   'disabled_protocols = ["TLSv1_0", "TLSv1_1"]\nminimum_tls_version = "Disabled"\n', {1: (T0, T1), 2: (T1,), 3: (T2,), 4: (T1,), 5: (T1,), 7: (T0, T1)}, {6: (T0, T1)}),
    "tf_azure_api": _v("a.tf", "frontend_tls10_enabled = true\nenable_backend_ssl30 = true\nbackend_tls11_enabled = false\nenable_frontend_tls11 = var.old\n", {1: (T0,), 2: (S3,)}, {3: (T1,)}),
    "tf_policies": _v("a.tf", 'min_tls_version = "TLS_1_0"\nsecurity_policy = "TLS_1_0"\ntls_security_policy = "Policy-Min-TLS-1-0-2019-07"\n'
                      'tls_security_policy = "Policy-Min-TLS-1-2-2019-07"\nsecurity_policy = "projects/p/global/securityPolicies/x"\n', {1: (T0, T1), 2: (T0, T1), 3: (T0, T1), 4: (T2,)}),
    "tf_variable": _v("a.tf", 'min_tls_version = var.tls\nminimum_tls_version = "${var.tls}"\n'),
    "tf_unknown": _v("a.tf", 'min_tls_version = "modern"\n', unread=[(1, "min_tls_version")]),
    # Controls: the same words where they set nothing.
    "prose": _v("app.yaml", "note: Exim takes no_sslv3 and TLSProtocol SSLv3\nmethod: tlsv1\nversion: 3\nprotocol: TLSv1\n"),
    "terraform_words_elsewhere": _v("app.conf", 'min_tls_versions_seen = "TLS1_0"\ndisabled_protocols = ["TLSv1_0"]\n'),
    "source": _v("a.py", 'x = "TLSProtocol SSLv3"\nTLSProtocolMin = 3.1\n'),
}


def write(directory: Path, files: dict) -> None:
    for name, content in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))


def said(result: dict) -> dict:
    """What the Rust twin is compared on."""
    evidence = result["evidence"]
    return {"rows": [{k: e[k] for k in FIELDS if k in e} for e in evidence["source_code"] + evidence["iac"]],
            "keys": evidence["embedded_keys"],
            "not_decoded": result["coverage"]["examined_partly"]["items"],
            "protocols": [{k: p.get(k) for k in ("path", "line", "protocol", "version", "setting", "deprecated", "banned", "description", "excerpt")}
                          for p in evidence["protocols"]]}


def answers(row: int) -> dict:
    from qrp_mcp.scan import scan_directory
    out = []
    for name, (files, *_) in ROWS[row].items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            out.append({"name": name, "files": {k: v if isinstance(v, str) else {"base64": base64.b64encode(v).decode()} for k, v in files.items()},
                        **said(scan_directory(d))})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    for number in ROWS:
        (FIXTURES / f"row{number}g.json").write_text(json.dumps(answers(number), separators=(",", ":")) + "\n", encoding="utf-8")
