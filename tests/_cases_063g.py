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


# A throwaway P-256 certificate and its key, made for these cases.
CERT = """-----BEGIN CERTIFICATE-----
MIIBCTCBsaADAgECAgEHMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHRlc3QwHhcN
MjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAPMQ0wCwYDVQQDDAR0ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5JbAon4GbGValQw/DcwMUpc4Apnx6GVP
Bi/Kt9rt8hTcimskad8eI2gpaqefQdHq2sokNl9i6J7nGvH6pok5WzAKBggqhkjO
PQQDAgNHADBEAiAF1NkJIcTWGYEtkALLhZptqDzSpoq82lRY7I7CeAdi4wIgNd/+
GcdHNHCzFpUTIZDE1tbx+1SogdL9USR+Ch+9sT0=
-----END CERTIFICATE-----
"""
KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyEU4KP/WG2cmzZyW
8jTOJZNW9eyj1xB4XWV/BLIdQEChRANCAATklsCifgZsZVqVDD8NzAxSlzgCmfHo
ZU8GL8q32u3yFNyKayRp3x4jaClqp59B0erayiQ2X2Lonuca8fqmiTlb
-----END PRIVATE KEY-----
"""


def _x(file: str, text, rows=(), on=None, off=None, unread=()) -> tuple:
    """({file: text}, {(line, family, key size)}, versions enabled, versions forbidden, not decoded)."""
    return {file: text}, set(rows), on or {}, off or {}, tuple(unread)


_TOMCAT = '<?xml version="1.0"?>\n<!-- <Connector SSLProtocol="SSLv2"/> -->\n<Server port="8005" shutdown="sesame">\n%s\n</Server>\n'
_WILDFLY = '<server xmlns="urn:jboss:domain:20.0">\n%s\n<password>sesame</password><clear-password password="sesame"/>\n</server>\n'
_WLS = '<domain xmlns="http://xmlns.oracle.com/weblogic/domain"><server>\n%s\n<credential-encrypted>{AES}sesame</credential-encrypted></server></domain>\n'
_WAS = ('<security:Security xmlns:security="http://www.ibm.com/websphere/appserver/schemas/5.0/security.xmi">\n<repertoire><setting %s/></repertoire>\n'
        '<keyStores password="{xor}sesame"/></security:Security>\n')
_JETTY = ('<?xml version="1.0"?>\n<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "https://www.eclipse.org/jetty/configure_9_3.dtd">\n<Configure class="org.eclipse.jetty.util.ssl.SslContextFactory">\n'
          '%s\n<Set name="KeyStorePassword">sesame</Set></Configure>\n')
_PAN = '<config version="9.1.0" urldb="paloaltonetworks"><mgt-config><users><entry><phash>sesame</phash></entry></users></mgt-config>\n%s\n<pre-shared-key><key>sesame</key></pre-shared-key></config>\n'
_PF = '<pfsense>\n%s\n<pre-shared-key>sesame</pre-shared-key><openvpn><openvpn-server><shared_key>sesame</shared_key></openvpn-server></openvpn></pfsense>\n'
_IKE = "<ike-crypto-profiles><entry name='a'>%s</entry></ike-crypto-profiles>"
_IPSEC = "<ipsec-crypto-profiles><entry name='a'>%s</entry></ipsec-crypto-profiles>"
_LAUGHS = "<!DOCTYPE Server [" + "".join(f'<!ENTITY a{i + 1} "{f"&a{i};" * 10}">' for i in range(12)) + '<!ENTITY f SYSTEM "file:///etc/passwd">]>\n'
ROWS[1022] = {
    "tomcat": _x("server.xml", _TOMCAT % ('<Connector port="8443" keystorePass="sesame" sslEnabledProtocols="TLSv1, TLSv1.2" ciphers="TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n'
                 '  TLS_RSA_WITH_RC4_128_MD5"/>\n<Realm digest="MD5"/>'),
                 [(4, "RSA", "undetermined"), (4, "3DES", None), (4, "SHA1", None), (5, "RSA", "undetermined"), (5, "RC4", None), (5, "MD5", None), (6, "MD5", None)], {4: (T0, T2)}),
    "tomcat_signs": _x("server.xml", _TOMCAT % '<SSLHostConfig protocols="all,-TLSv1"/>\n<Connector SSLProtocol="SSLv3+TLSv1"/>\n<Connector sslProtocol="TLS"/>', (), {4: (T1, T2, T3), 5: (S3, T0)}, {4: (T0,)}),
    "tomcat_strong": _x("server.xml", _TOMCAT % '<SSLHostConfig protocols="TLSv1.3" cipherSuites="TLS_AES_256_GCM_SHA384"/>\n<CredentialHandler algorithm="SHA-256"/>', (), {4: (T3,)}),
    "liberty": _x("server.xml", '<server>\n<featureManager/>\n<ssl id="d" sslProtocol="TLSv1,TLSv1.2" enabledCiphers="SSL_RSA_WITH_RC4_128_SHA -SSL_RSA_WITH_3DES_EDE_CBC_SHA"/>\n<keyStore password="sesame"/>\n</server>\n',
                  [(3, "RSA", "undetermined"), (3, "RC4", None), (3, "SHA1", None)], {3: (T0, T2)}),
    "wildfly": _x("standalone.xml", _WILDFLY % '<https-listener enabled-protocols="TLSv1,TLSv1.1"/>\n<server-ssl-context protocols="TLSv1.1 TLSv1.3" cipher-suite-filter="ALL:!RC4:DES-CBC3-SHA"/>\n<ldap-attribute digest-algorithm="SHA-1"/>',
                  [(3, "3DES", None), (3, "SHA1", None), (4, "SHA1", None)], {2: (T0, T1), 3: (T1, T3)}),
    "weblogic": _x("config.xml", _WLS % ('<ssl><ciphersuite>TLS_RSA_WITH_RC4_128_SHA</ciphersuite>\n<minimum-tls-protocol-version>TLSv1.1</minimum-tls-protocol-version></ssl>\n'
                   '<server-start><arguments>-Dx.password=sesame -Dweblogic.security.SSL.protocolVersion=SSL3</arguments></server-start>\n'
                   '<server-start><arguments>-Dweblogic.security.SSL.minimumProtocolVersion=TLSv1</arguments></server-start>'),
                   [(2, "RSA", "undetermined"), (2, "RC4", None), (2, "SHA1", None)], {3: (T1,), 4: (S3,), 5: (T0, T1)}),
    "websphere": _x("security.xml", _WAS % 'sslProtocol="SSL_TLS" enabledCiphers="SSL_RSA_WITH_3DES_EDE_CBC_SHA -SSL_RSA_WITH_RC4_128_MD5"',
                    [(2, "RSA", "undetermined"), (2, "3DES", None), (2, "SHA1", None)], {2: (S3, T0)}),
    "websphere_v2": _x("security.xml", _WAS % 'sslProtocol="SSL_TLSv2"', (), {2: (S3, T0, T1, T2)}),
    "websphere_new": _x("security.xml", _WAS % 'sslProtocol="TLSv1.3"', (), {2: (T3,)}),
    "jetty": _x("jetty-ssl.xml", _JETTY % ('<Set name="IncludeProtocols"><Array type="String">\n<Item>TLSv1</Item>\n<Item>TLSv1.2</Item></Array></Set>\n'
                '<Call name="addExcludeProtocols"><Arg><Array type="String"><Item>SSLv3</Item><Item>SSLv2.*</Item></Array></Arg></Call>\n'
                '<Set name="IncludeCipherSuites"><Array><Item>SSL_RSA_WITH_RC4_128_MD5</Item></Array></Set>\n<Set name="ExcludeCipherSuites"><Array><Item>SSL_RSA_WITH_DES_CBC_SHA</Item></Array></Set>'),
                [(8, "RSA", "undetermined"), (8, "RC4", None), (8, "MD5", None)], {5: (T0,), 6: (T2,)}, {7: (S3,)}),
    "jetty_pattern": _x("jetty.xml", _JETTY % '<Set name="IncludeProtocols"><Array><Item>TLSv1.[12]</Item></Array></Set>', (), {}, {}, [(4, "IncludeProtocols")]),
    "panos_ike": _x("running-config.xml", _PAN % (_IKE % ("<encryption><member>3des</member><member>aes-256-cbc</member></encryption>\n<hash><member>md5</member><member>sha256</member></hash>\n"
                    "<dh-group><member>group2</member><member>group14</member><member>group20</member></dh-group>")),
                    [(2, "3DES", None), (3, "MD5", None), (4, "DH", 1024), (4, "DH", 2048), (4, "ECDH", 384)]),
    "panos_ipsec": _x("running-config.xml", _PAN % (_IPSEC % "<esp><encryption><member>des</member></encryption>\n<authentication><member>sha1</member></authentication></esp>\n<dh-group>no-pfs</dh-group>"),
                      [(2, "DES", None), (3, "SHA1", None)]),
    "panos_tls": _x("running-config.xml", _PAN % ("<protocol-settings><min-version>tls1-0</min-version><max-version>tls1-0</max-version>\n<enc-algo-3des>no</enc-algo-3des>\n<enc-algo-rc4>yes</enc-algo-rc4></protocol-settings>\n"
                    "<protocol-settings><min-version>tls1-0</min-version></protocol-settings>\n<protocol-settings><min-version>tls1-2</min-version></protocol-settings>"),
                    [(4, "RC4", None)], {2: (T0,), 5: (T0, T1), 6: (T2,)}),
    "panos_part": _x("vpn.xml", "<config><network>" + _IKE % "<hash><member>md5</member></hash>" + "</network></config>\n", [(1, "MD5", None)]),
    "weblogic_part": _x("config.xml", "<domain><server><ssl><minimum-tls-protocol-version>TLSv1.0</minimum-tls-protocol-version></ssl></server></domain>\n", (), {1: (T0, T1)}),
    "websphere_part": _x("security.xml", '<security:Security><repertoire><setting sslProtocol="SSLv3"/></repertoire></security:Security>\n', (), {1: (S3,)}),
    "panos_unknown": _x("running-config.xml", _PAN % (_IKE % "<encryption><member>gost-x</member></encryption>"), (), {}, {}, [(2, "ike-crypto-profiles/encryption")]),
    "pfsense": _x("config.xml", _PF % ("<phase1><encryption><item><encryption-algorithm><name>3des</name></encryption-algorithm>\n<hash-algorithm>md5</hash-algorithm>\n<dhgroup>2</dhgroup></item></encryption></phase1>\n"
                  "<phase2><encryption-algorithm-option><name>aes</name></encryption-algorithm-option><hash-algorithm-option>hmac_sha1</hash-algorithm-option><pfsgroup>0</pfsgroup></phase2>\n"
                  "<openvpn-server><crypto>DES-EDE3-CBC</crypto>\n<digest>SHA256</digest><dh_length>1024</dh_length></openvpn-server>"),
                  [(2, "3DES", None), (3, "MD5", None), (4, "DH", 1024), (5, "SHA1", None), (6, "3DES", None), (7, "DH", 1024)]),
    "opnsense": _x("config.xml", (_PF % "<Connection><proposals>aes256-sha256-modp1024</proposals></Connection>").replace("pfsense", "opnsense"), [(2, "DH", 1024)]),
    "pfsense_material": _x("config.xml", _PF % f"<cert><crt>{base64.b64encode(CERT.encode()).decode()}</crt>\n<prv>{base64.b64encode(KEY.encode()).decode()}</prv></cert>",
                           [(2, "EC", 256), (2, "ECDSA", 256)]),
    "panos_certificate": _x("running-config.xml", _PAN % f"<certificate><entry><public-key>{CERT}</public-key></entry></certificate>", [(2, "EC", 256), (2, "ECDSA", 256)]),
    # Reading: entities, depth, references, CDATA, a cut file, a marker.
    "entities": _x("server.xml", _LAUGHS + '<Server shutdown="x"><Connector ciphers="&a12;&f;" sslEnabledProtocols="TLSv1"/></Server>\n', (), {2: (T0,)}),
    "deep": _x("server.xml", '<Server shutdown="x"><Connector sslEnabledProtocols="TLSv1"/>\n' + "<a>" * 5000 + "\n", (), {1: (T0,)}, {}, [(2, "XML from this line on")]),
    "references": _x("config.xml", _PF % "<hash-algorithm>&#109;d5</hash-algorithm>\n<hash-algorithm><![CDATA[sha1]]></hash-algorithm>", [(2, "MD5", None), (3, "SHA1", None)]),
    "cut": _x("server.xml", '<Server shutdown="x">\n<Connector sslEnabledProtocols="TLSv1"/>\n<Connector ciphers="TLS_RSA', (), {2: (T0,)}, {}, [(3, "XML from this line on")]),
}
# Controls: any other XML stays the declared boundary.
NOT_CLAIMED = {
    "pom_like.xml": '<project><ciphers>TLS_RSA_WITH_RC4_128_MD5</ciphers></project>\n',
    "server.xml": '<server><ciphers>TLS_RSA_WITH_RC4_128_MD5</ciphers></server>\n',
    "config.xml": '<config version="1"><hash>md5</hash></config>\n',
    "domain.xml": '<domain type="kvm"><cipher>des</cipher></domain>\n',
    "broken.xml": "<!-- pfsense",
}


# Throwaway keys, keystores and parameters: openssl 3.0.13, ssh-keygen, keytool; password "sesame" or "sesame1".
KEYS = {n: base64.b64decode(b) for n, b in json.loads((Path(__file__).parent / "_keys_063g.json").read_text()).items()}


def _k(file: str, key, *rows, absent=()) -> tuple:
    """({file: content}, [(line, family, key size, curve)], families that must not be there)."""
    return {file: KEYS[key] if isinstance(key, str) else key[0]}, list(rows), absent


_WEAK_LOCK = ("DES", "3DES", "RC2", "RC4", "MD5", "MD2", "SHA1")
_INDENTED = "tls:\n  key: |\n" + "".join(f"    {line}\n" for line in KEYS["pbe_PBE-MD5-DES"].decode().splitlines())
ROWS[1023] = {
    # DEK-Info.
    "dek_des": _k("k.pem", "dek_des", (1, "DES", None, None), (1, "RSA", "undetermined", None), absent=("3DES",)),
    "dek_3des": _k("k.pem", "dek_3des", (1, "3DES", None, None), absent=("DES",)),
    "dek_rc2": _k("k.pem", "dek_rc2", (1, "RC2", None, None)),
    "dek_aes": _k("k.pem", "dek_aes", (1, "RSA", "undetermined", None), absent=_WEAK_LOCK),
    # PBES1 and the PKCS #12 schemes.
    "pbes1_md5_des": _k("k.p8", "pbe_PBE-MD5-DES", (1, "MD5", None, None), (1, "DES", None, None)),
    "pbes1_md2_des": _k("k.pem", "pbe_MD2-DES", (1, "MD2", None, None), (1, "DES", None, None)),
    "pbes1_sha1_rc2": _k("k.pem", "pbe_PBE-SHA1-RC2-64", (1, "SHA1", None, None), (1, "RC2", None, None)),
    "pkcs12_3des": _k("k.pem", "pbe_PBE-SHA1-3DES", (1, "SHA1", None, None), (1, "3DES", None, None)),
    "pkcs12_rc4": _k("k.pem", "pbe_PBE-SHA1-RC4-128", (1, "SHA1", None, None), (1, "RC4", None, None)),
    # PBES2.
    "pbes2_3des": _k("k.pem", "pbes2_3des", (1, "3DES", None, None), absent=("DES",)),
    "pbes2_des": _k("k.pem", "pbes2_des", (1, "DES", None, None)),
    "pbes2_der": _k("k.key", "pbes2_3des_der", (1, "3DES", None, None)),
    "pbes2_aes": _k("k.pem", "pbes2_aes", absent=_WEAK_LOCK),
    "in_a_configuration": _k("values.yaml", (_INDENTED.encode(),), (3, "MD5", None, None), (3, "DES", None, None)),
    # OpenSSH.
    "openssh_3des": _k("id_ecdsa", "ssh_3des", (1, "3DES", None, None), (1, "EC", 256, "P-256")),
    "openssh_aes": _k("id_ecdsa", "ssh_aes", (1, "EC", 256, "P-256"), absent=_WEAK_LOCK),
    "ssh_dss": _k("authorized_keys", (b"# old\n" + KEYS["ssh_dss"],), (2, "DSA", 1024, None)),
    "ssh_dss_pub": _k("id_dsa.pub", "ssh_dss", (1, "DSA", 1024, None)),
    # Java keystores.
    "jks": _k("a.jks", "jks", (1, "RSA", 1024, None), (1, "SHA1", None, None), absent=("MD5", "3DES")),
    "jks_sha1": _k("a.jks", "jks_sha1", (1, "RSA", 1024, None), (1, "SHA1", None, None)),
    "jceks": _k("a.jceks", "jceks", (1, "RSA", 1024, None), (1, "MD5", None, None), (1, "3DES", None, None), absent=("SHA1",)),
    "jceks_secret": _k("a.jceks", "jceks_secret", (1, "RSA", 1024, None)),
    "jks_cut": _k("a.jks", (KEYS["jks"][:-200],), (1, "SHA1", None, None)),
    # Signatures and curves.
    "md2": _k("a.cer", "cert_md2", (1, "MD2", None, None), (1, "RSA", 1024, None)),
    "md4": _k("a.cer", "cert_md4", (1, "MD4", None, None), (1, "RSA", 1024, None)),
    "secp160r1": _k("a.pem", "ec_secp160r1", (1, "EC", 160, "secp160r1")),
    "sect163k1": _k("a.pem", "ec_sect163k1", (1, "EC", 163, "sect163k1")),
    "secp160r1_certificate": _k("a.crt", "cert_secp160r1", (1, "EC", 160, "secp160r1"), (1, "ECDSA", "undetermined", None)),
    # Parameters.
    "x942": _k("a.pem", "dhx", (1, "DH", 1024, None)),
    "dh": _k("a.pem", "dh", (1, "DH", 1024, None)),
    "dsa_parameters": _k("a.pem", "dsaparam", (1, "DSA", 1024, None)),
}

# What `cryptography` does with these depends on the OpenSSL inside it (50.0.1 has 4.0.2, which has neither
# this curve nor SHA-1 signatures), and the Rust engine reads both: the rows agree, the key's fields do not.
NOT_COMPARED = ("jks_sha1", "sect163k1")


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
        if name in NOT_COMPARED:
            continue
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            out.append({"name": name, "files": {k: v if isinstance(v, str) else {"base64": base64.b64encode(v).decode()} for k, v in files.items()},
                        **said(scan_directory(d))})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    for number in ROWS:
        (FIXTURES / f"row{number}g.json").write_text(json.dumps(answers(number), separators=(",", ":")) + "\n", encoding="utf-8")
