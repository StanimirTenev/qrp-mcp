"""Protocol versions in the settings of services that write them in their own way (row 1020).

`scan` gives a protocol row for each version a setting enables or forbids, and (line, setting) for a
version setting whose value is not decoded. A minimum means what it allows: the named version and
the deprecated ones above it, less those the same directive forbids. The excerpt is the setting
alone, never the line: a Squid cache_peer or a syncrepl line also holds a password.

Sources (read 29.12.2026):
  vsftpd.conf(5), 3.0.x: ssl_sslv2, ssl_sslv3, ssl_tlsv1 "permit ... protocol connections"; all "Only
    applies if ssl_enable is activated".
  Cyrus imapd.conf(5): tls_versions "A list of SSL/TLS versions to not disable".
  Squid src/cf.data.pre, 3.5 and master: tls-min-version=1.N, min-version=1.N, version= / sslversion= /
    sslproxy_version ("2 SSLv2 only, 3 SSLv3 only, 4 TLSv1.0 only, 5 TLSv1.1 only, 6 TLSv1.2 only"),
    options=NO_SSLv2,NO_SSLv3,NO_TLSv1,NO_TLSv1_1,NO_TLSv1_2.
  Windows Server "TLS registry settings": SCHANNEL\\Protocols\\<version>\\<Client|Server>, Enabled 1 or 0;
    KB3140245: DefaultSecureProtocols and SecureProtocols, 0x8 SSL 2.0, 0x20 SSL 3.0, 0x80 TLS 1.0,
    0x200 TLS 1.1, 0x800 TLS 1.2, and DisabledByDefault 0 as the way to enable a version.
  .NET: <transport sslProtocols> of netTcpBinding, the SslProtocols enumeration ("Default permits only
    ... SSL 3.0 or ... TLS 1.0"), Kestrel "SslProtocols": ["Tls11", "Tls12"].
  Cassandra conf/cassandra.yaml: protocol and accepted_protocols of the *encryption_options sections.
  RabbitMQ "TLS Support" and its cuttlefish schemas: ssl_options.versions.N, management.ssl.versions.N,
    and {versions, ['tlsv1.2', 'tlsv1.1']} of advanced.config / rabbitmq.config.
  Exim spec, openssl_options: items "+added or -subtracted", no_sslv2 ... no_tlsv1_2;
    GnuTLS "Priority Strings": VERS-TLS1.0 ..., VERS-ALL, VERS-TLS-ALL.
  ProFTPD mod_tls, TLSProtocol: a list, or ALL first and then + or -; "SSLv23 ... all versions".
  Asterisk sip.conf (tlsclientmethod), http.conf (tlsdisablev1, v11, v12), and the values of a
    pjsip transport's method (res_pjsip/config_transport.c).
  OpenLDAP slapd.conf(5), slapd-config(5), ldap.conf(5): "To require TLS 1.x or higher, set this
    option to 3.(x+1)".
  Terraform: aws cloudfront_distribution, api_gateway_domain_name, opensearch_domain; azurerm 3.116 and
    current storage_account, mssql_server, *_web_app, mysql/postgresql_server, application_gateway,
    api_management; google compute_ssl_policy; cloudflare zone settings.
  Row 1015, the services closed as an operation (data/operations/protover.toml has page and quote of
  each): Redis tls-protocols, Mosquitto tls_version, MongoDB disabledProtocols, stunnel options,
  lighttpd ssl-conf-cmd, Grafana min_tls_version, Prometheus min_version, Kubernetes
  --tls-min-version, Consul's JSON, NATS min_version, CouchDB tls_versions, Hitch tls-protos,
  HAProxy force-tlsv1N and no-tlsv1N, ejabberd protocol_options.
"""

from __future__ import annotations

import re
from typing import Any

from . import blocks
from .assets import _DEPRECATED_TLS, _without_xml_comments

ORDER = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
DEPRECATED = frozenset(_DEPRECATED_TLS | {"DTLSv1.0"})
_BODY = r"((?:[^\n\\]|\\.|\\\n)*)"  # to the end of the line, over a backslash at its end
_VERSION = re.compile(r"^(ssl|tls|dtls)[ _-]?v?([0-9])?(?:[._-]?([0-9]))?(?:_20[0-9]{2})?$", re.I)
_TOKEN = re.compile(r"[A-Za-z][\w.]*")
_CUT = re.compile(r"\s(?:#|;|//).*$")
_COMMENT = ("#", ";", "//", "%", "<!--")
_YES, _NO = frozenset({"yes", "true", "1", "on", "y", "t"}), frozenset({"no", "false", "0", "off", "n", "f"})

# One version for each name, and a switch as its value.
_SWITCH = re.compile(r"^(ssl_(?:sslv[23]|tlsv1))=(\w+)[ \t]*$|"
                     r"^[ \t]*(tlsdisablev1[12]?)[ \t]*=>?[ \t]*(\w+)|"
                     r"^[ \t]*((?:enable_)?(?:back|front)end_(?:ssl30|tls1[01])(?:_enabled)?)[ \t]*=[ \t]*(\w+)", re.M | re.I)
_SWITCH_VERSION = re.compile(r"(sslv?|tlsv?|disablev)([0-9])([0-9])?", re.I)
_VSFTPD_OFF = re.compile(r"^ssl_enable=(?:no|false|0)[ \t]*$", re.M | re.I)
_VSFTPD_ON = re.compile(r"^ssl_enable=(?:yes|true|1)[ \t]*$", re.M | re.I)
# Lists of the versions that are on: (setting)(the list).
_LISTS = {
    "cyrus": re.compile(r"^(tls_versions)[ \t]*:([^\n]*)", re.M),
    "asterisk": re.compile(r"^[ \t]*(tlsclientmethod)[ \t]*=>?[ \t]*([^\n]*)", re.M | re.I),
    "rabbitmq": re.compile(r"^[ \t]*([\w.]*(?:ssl|tls)\w*\.versions\.\w+)[ \t]*=[ \t]*([^\n]*)", re.M),
    "erlang": re.compile(r"\{\s*(versions)\s*,\s*\[([^\]]{0,4000})\]"),
    "wcf": re.compile(r"(?<![\w-])(sslProtocols)\s*=\s*\"([^\"]{0,4000})\""),
    "kestrel": re.compile(r"\"(SslProtocols)\"\s*:\s*\[([^\]]{0,4000})\]", re.I),
    "cloudfront": re.compile(r"^[ \t]*(origin_ssl_protocols)[ \t]*=[ \t]*\[([^\]]{0,4000})\]", re.M),
    "app_gateway": re.compile(r"^[ \t]*(disabled_protocols)[ \t]*=[ \t]*\[([^\]]{0,4000})\]", re.M),
}
# Row 1015. Lists of the versions that are on, of those that are off, and the lowest one.
_LISTS_1015 = {
    "tls-protocols": re.compile(r"^[ \t]*(tls-protocols)[ \t]+([^\n]*)", re.M),
    "tls-protos": re.compile(r"^[ \t]*(tls-protos)[ \t]*=([^\n]*)", re.M),
    "tls_versions": re.compile(r"^[ \t]*(tls_versions)[ \t]*=[ \t]*\[([^\]]{0,4000})\]", re.M),
    "bridge_tls_version": re.compile(r"^[ \t]*(bridge_tls_version)[ \t]+(tlsv1(?:\.[0-3])?)[ \t]*$", re.M),
}
_BANS_1015 = {
    "disabledprotocols": re.compile(r"(?<![\w-])((?:--(?:tls|ssl)D|d)isabledProtocols)[\"']?[ \t]*[:= ][ \t]*[\"']?((?:TLS1_[0-3][ \t]*,?[ \t]*)+)"),
    "options": re.compile(r"^[ \t]*(options)[ \t]*=[ \t]*NO_((?:SSLv[23]|TLSv1(?:[._][1-3])?))[ \t]*$", re.M),
}
_MINIMUM = re.compile(r"^[ \t]*(tls_version)[ \t]+(tlsv1(?:\.[0-3])?)[ \t]*$|"
                      r"^[ \t]*(min_tls_version)[ \t]*=[ \t]*\"?(TLS1\.[0-3])\"?[ \t]*$|"
                      r"^[ \t-]*(min_version)[ \t]*:[ \t]*[\"']?(TLS1[0-3]|SSL30)[\"']?[ \t]*$|"
                      r"(--tls-min-version)[\"']?[=, \t]\s*[\"']?Version(TLS1[0-3])(?!\w)|"
                      r"\"(tls_min_version)\"\s*:\s*\"(tls1[0-3]|TLSv1_[0-3])\"", re.M)
_MAXIMUM = re.compile(r"^[ \t-]*(max_version)[ \t]*:[ \t]*[\"']?(TLS1[0-3]|SSL30)[\"']?[ \t]*$", re.M)
_NATS = re.compile(r"(?<![\w-])tls[ \t]*[:=]?[ \t]*\{([^{}]{0,4000})\}")
_NATS_MIN = re.compile(r"(?<![\w-])(min_version)[ \t]*[:=]?[ \t]*[\"']?1\.([0-3])(?![\w.])")
_LIGHTTPD = re.compile(r"(?<![\w.-])ssl\.openssl\.ssl-conf-cmd\s*\+?=\s*\(([^)]{0,4000})\)")
_LIGHTTPD_ITEM = re.compile(r"\"(MinProtocol|MaxProtocol|Protocol)\"\s*=>\s*\"([^\"]*)\"", re.I)
_LIGHTTPD_SWITCH = re.compile(r"^[ \t]*(ssl\.use-sslv([23]))[ \t]*=[ \t]*\"(enable|disable)\"", re.M)
_HAPROXY = re.compile(r"^[ \t]*(bind|server|default-server|ssl-default-bind-options|ssl-default-server-options)[ \t]+([^\n]*)", re.M)
_HAPROXY_ITEM = re.compile(r"(?<!\S)(force|no)-(sslv3|tlsv1[0-3])(?!\S)")
_EJABBERD = re.compile(r"^([ \t-]*)(?:\w+_)?protocol_options:([^\n]*(?:\n[ \t]*-[^\n]*)*)", re.M)
_EJABBERD_ITEM = re.compile(r"(?<!\w)no_(sslv[23]|tlsv1(?:_[1-3])?)(?!\w)")
_PROFTPD = re.compile(r"^[ \t]*(TLSProtocol)[ \t]+([^\n]*)", re.M | re.I)
_SIGNED = re.compile(r"([+-]?)([A-Za-z][\w.]*)")
_EXIM = re.compile(r"^[ \t]*(openssl_options)[ \t]*=" + _BODY, re.M)
_EXIM_ITEM = re.compile(r"([+-])\s*no_(sslv[23]|tlsv1(?:_[123])?)(?!\w)", re.I)
_GNUTLS = re.compile(r"(?<![\w.])([+!-])VERS-((?:D?TLS|SSL)[0-9]\.[0-9]|(?:TLS-)?ALL)(?![\w.])")
_SQUID = re.compile(r"^[ \t]*(https?_port|ftp_port|cache_peer|tls_outgoing_options|icap_service|sslproxy_options|"
                    r"sslproxy_version)[ \t]+" + _BODY, re.M)
_SQUID_MIN = re.compile(r"(?<![\w-])((?:tls-)?min-version)=1\.([0-3])(?!\S)")
_SQUID_ONLY = re.compile(r"(?<![\w-])((?:ssl)?version)=([2-6])(?!\S)")
_SQUID_VERSION = re.compile(r"^([2-6])\s*$")
_SQUID_NO = re.compile(r"(?<![\w!-])NO_(SSLv[23]|TLSv1(?:_[123])?)(?!\w)")
_LDAP = re.compile(r"(?:^[ \t]*(TLSProtocolMin|olcTLSProtocolMin|TLS_PROTOCOL_MIN)[ \t]*:?[ \t]+|"
                   r"(?<!\w)(tls_protocol_min)=)([0-9])(?:\.([0-9]+))?(?!\S)", re.M | re.I)
_TF_MIN = re.compile(r"^[ \t]*((?:scm_)?min(?:imum)?_tls_version|ssl_minimal_tls_version_enforced|min(?:imum)?_protocol_version|"
                     r"(?:tls_)?security_policy)[ \t]*=[ \t]*\"([^\"$\n]*)\"", re.M)
_TF_POLICY = re.compile(r"^Policy-Min-TLS-1-([0-3])-")
_CASSANDRA = re.compile(r"^(\w*encryption_options)[ \t]*:[^\n]*((?:\n(?:[ \t][^\n]*)?)*)", re.M)
_CASSANDRA_SETTING = re.compile(r"^[ \t]+(accepted_protocols|protocol)[ \t]*:[ \t]*(\[[^\]]{0,4000}\]|(?:\n[ \t]*-[^\n]*)+|[^\n]*)", re.M)
_PJSIP = re.compile(r"^[ \t]*\[[^\n]*((?:\n(?![ \t]*\[)[^\n]*)*)", re.M)
_PJSIP_TRANSPORT = re.compile(r"^[ \t]*type[ \t]*=>?[ \t]*transport[ \t]*$", re.M)
_PJSIP_METHOD = re.compile(r"^[ \t]*(method)[ \t]*=>?[ \t]*(\w+)", re.M)
_REG_KEY = re.compile(r"^\[(-?)([^\n]*)\][ \t]*$")
_REG_PROTOCOL = re.compile(r"\\SCHANNEL\\Protocols\\((?:SSL|D?TLS|PCT) [0-9]\.[0-9])\\(Client|Server)$", re.I)
_REG_VALUE = re.compile(r"^\"(Enabled|DisabledByDefault|DefaultSecureProtocols|SecureProtocols)\"=dword:([0-9a-f]{1,8})[ \t]*$", re.I)
_REG_BITS = {0x8: "SSLv2", 0x20: "SSLv3", 0x80: "TLSv1.0", 0x200: "TLSv1.1", 0x800: "TLSv1.2"}


def version(name: str, bare: bool = False) -> str | None:
    """A product's word for a version. `bare`: `Tls` alone is TLS 1.0, as in .NET."""
    m = _VERSION.match(name)
    if not m:
        return None
    family, major, minor = m.group(1).lower(), m.group(2), m.group(3)
    if family == "ssl":
        return f"SSLv{major}" if major in ("2", "3") and minor in (None, "0") else None
    if major is None:
        return "TLSv1.0" if bare and family == "tls" else None
    if major != "1" or (minor or "0") not in "0123":
        return None
    return f"{'D' if family == 'dtls' else ''}TLSv1.{minor or 0}"


def row(number: int, name: str, setting: str, excerpt: str, banned: bool = False, lowest: str | None = None, note: str = "") -> dict[str, Any]:
    said = (f"{name} is forbidden here ({setting})." if banned else
            (f"{name} is allowed here: {setting} sets {lowest} as the lowest version." if lowest and lowest != name else
             f"{name} is enabled here ({setting}).") + f"{note} Which algorithms it negotiates is not stated by the version.")
    return {"line": number, "excerpt": " ".join(excerpt.split())[:200], "protocol": "tls", "version": name, "banned": banned,
            "basis": "configured_protocol", "setting": setting, "deprecated": name in DEPRECATED, "description": said}


def allowed_from(name: str, highest: str | None = None) -> list[str]:
    """The minimum itself and the deprecated versions above it, up to a maximum where one is set."""
    later = ORDER[ORDER.index(name):ORDER.index(highest) + 1 if highest else None]
    return [v for v in later if v == name or v in DEPRECATED]


def scan(lines: list[str], suffix: str) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    """(protocol rows, version settings not decoded)."""
    text = _without_xml_comments(lines) if suffix == ".config" else "\n".join(lines)
    low = text.lower()
    if "tls" not in low and "ssl" not in low and suffix != ".reg":
        return [], []
    text = "\n".join("" if line.lstrip().startswith(_COMMENT) else _CUT.sub("", line) for line in text.split("\n"))
    low = text.lower()
    rows: list[dict[str, Any]] = []
    unread: list[tuple[int, str]] = []

    at = blocks.line_finder(text)
    given: set[tuple[int, str, bool]] = set()

    def add(pos: int, name: str, setting: str, excerpt: str, banned: bool = False, lowest: str | None = None, note: str = "") -> None:
        number = at(pos)
        if (number, name, banned) in given:
            return
        given.add((number, name, banned))
        rows.append(row(number, name, setting, excerpt, banned, lowest, note))

    def minimum(pos: int, name: str, setting: str, excerpt: str, off: frozenset[str] = frozenset()) -> None:
        for later in allowed_from(name):
            if later not in off:
                add(pos, later, setting, excerpt, lowest=name)

    def listed(m: re.Match, start: int = 0, bare: bool = False, banned: bool = False) -> None:
        """Every version the list in group 2 names."""
        for item in _TOKEN.finditer(m.group(2)):
            pos, word = start + m.start(2) + item.start(), item.group(0)
            if bare and word == "Default":
                add(pos, "SSLv3", m.group(1), m.group(0))
                add(pos, "TLSv1.0", m.group(1), m.group(0))
            elif name := version(word, bare):
                add(pos, name, m.group(1), m.group(0), banned)
            elif word.lower() not in ("none", "tls", "ssl", "sslv23"):
                unread.append((at(pos), m.group(1)))

    if "ssl_" in low or "tlsdisablev1" in low or "end_" in low:
        for m in _SWITCH.finditer(text):
            i = next(i for i in (1, 3, 5) if m.group(i))
            setting, value = m.group(i), m.group(i + 1).lower()
            v = _SWITCH_VERSION.search(setting)
            name = f"SSLv{v.group(2)}" if v.group(1).lower().startswith("ssl") else f"TLSv1.{v.group(3) or 0}"
            if value not in _YES | _NO or i == 1 and _VSFTPD_OFF.search(text):
                continue
            note = " It applies only with ssl_enable=YES, which this file does not set." if i == 1 and not _VSFTPD_ON.search(text) else ""
            add(m.start(i), name, setting, m.group(0), (value in _YES) == (i == 3), note=note)
    for product, pattern in _LISTS.items():
        if ("versions" if product in ("cyrus", "rabbitmq", "erlang") else "tlsclientmethod" if product == "asterisk" else "protocols") in low:
            for m in pattern.finditer(text):
                if (product != "erlang" or suffix == ".config") and (product != "app_gateway" or suffix == ".tf"):
                    listed(m, bare=product in ("wcf", "kestrel"), banned=product == "app_gateway")
    if "tlsprotocol" in low:
        for m in _PROFTPD.finditer(text):
            items = [(m.start(2) + i.start(), i.group(1), i.group(2)) for i in _SIGNED.finditer(m.group(2))]
            off = {version(word) for _, sign, word in items if sign == "-"}
            for pos, sign, word in items:
                if word.upper() in ("ALL", "SSLV23") and sign != "-":
                    for name in ORDER[1:]:
                        if name not in off:
                            add(pos, name, f"TLSProtocol {word}", m.group(0), note=" It stands for every version the build supports.")
                elif name := version(word):
                    add(pos, name, "TLSProtocol", m.group(0), sign == "-")
                else:
                    unread.append((at(pos), "TLSProtocol"))
    if "openssl_options" in low:
        for m in _EXIM.finditer(text):
            for i in _EXIM_ITEM.finditer(m.group(2)):
                add(m.start(2) + i.start(), version(i.group(2)), "openssl_options", i.group(0), i.group(1) == "+")
    if "vers-" in low:
        for start, line in _logical(text):
            items = list(_GNUTLS.finditer(line))
            off = {version(i.group(2)) for i in items if i.group(1) != "+"}
            for i in items:
                if not i.group(2).endswith("ALL"):
                    add(start + i.start(), version(i.group(2)), "GnuTLS priority string", i.group(0), i.group(1) != "+")
                elif i.group(1) == "+":
                    for name in ("TLSv1.0", "TLSv1.1"):
                        if name not in off:
                            add(start + i.start(), name, "GnuTLS priority string", i.group(0))
    if "version" in low or "no_" in low:
        for m in _SQUID.finditer(text):
            directive, body, start = m.group(1), m.group(2), m.start(2)
            bans = [(i, version(i.group(1))) for i in _SQUID_NO.finditer(body)]
            for i, name in bans:
                add(start + i.start(), name, f"{directive} options", i.group(0), True)
            for i in _SQUID_MIN.finditer(body):
                minimum(start + i.start(), f"TLSv1.{i.group(2)}", f"{directive} {i.group(1)}", i.group(0), frozenset(n for _, n in bans))
            for i in _SQUID_ONLY.finditer(body):
                add(start + i.start(), _squid(i.group(2)), f"{directive} {i.group(1)}", i.group(0))
            if directive == "sslproxy_version" and (i := _SQUID_VERSION.match(body)):
                add(start, _squid(i.group(1)), directive, f"{directive} {i.group(1)}")
    if "protocolmin" in low or "protocol_min" in low:
        for m in _LDAP.finditer(text):
            setting, major, minor = m.group(1) or m.group(2), m.group(3), int(m.group(4) or 0)
            name = "SSLv2" if major == "2" else "SSLv3" if (major, minor) == ("3", 0) else f"TLSv1.{minor - 1}"
            if major in "23" and name in ORDER:
                minimum(m.start(3), name, setting, m.group(0))
            elif major != "0":
                unread.append((at(m.start(3)), setting))
    if suffix in (".tf", ".tfvars"):
        for m in _TF_MIN.finditer(text):
            setting, value = m.group(1), m.group(2)
            policy = _TF_POLICY.match(value)
            name = f"TLSv1.{policy.group(1)}" if policy else version(f"TLS{value}" if value[:2] == "1." else value)
            if value == "Disabled" and setting == "minimum_tls_version":  # "all TLS versions are allowed"
                name = "TLSv1.0"
            if name in ORDER:
                minimum(m.start(1), name, setting, m.group(0))
            elif not setting.endswith("policy"):
                unread.append((at(m.start(1)), setting))
    if "encryption_options" in low:
        for section in _CASSANDRA.finditer(text):
            for m in _CASSANDRA_SETTING.finditer(section.group(2)):
                listed(m, section.start(2))
    if "transport" in low and "method" in low:
        for section in _PJSIP.finditer(text):
            if _PJSIP_TRANSPORT.search(section.group(1)):
                for m in _PJSIP_METHOD.finditer(section.group(1)):
                    if m.group(2).lower() not in ("default", "unspecified"):
                        listed(m, section.start(1))
    for word, pattern in _LISTS_1015.items():
        if word in low:
            for m in pattern.finditer(text):
                listed(m)
    for word, pattern in _BANS_1015.items():
        if word in low and (word != "options" or "no_sslv" in low or "no_tlsv" in low):
            for m in pattern.finditer(text):
                listed(m, banned=True)
    if "min_" in low or "tls_version" in low or "tls-min-version" in low:
        for m in _MINIMUM.finditer(text):
            i = next(i for i in range(1, 11, 2) if m.group(i))
            minimum(m.start(i), version(m.group(i + 1)), m.group(i), m.group(0))
        if suffix == ".conf":
            for block in _NATS.finditer(text):
                for m in _NATS_MIN.finditer(block.group(1)):
                    minimum(block.start(1) + m.start(1), f"TLSv1.{m.group(2)}", "tls min_version", m.group(0))
    if "max_version" in low:
        for m in _MAXIMUM.finditer(text):
            add(m.start(1), version(m.group(2)), m.group(1), m.group(0))
    if "ssl-conf-cmd" in low:
        for block in _LIGHTTPD.finditer(text):
            for m in _LIGHTTPD_ITEM.finditer(block.group(1)):
                start, setting = block.start(1) + m.start(2), f"ssl-conf-cmd {m.group(1)}"
                if m.group(1).lower() == "minprotocol" and version(m.group(2)) in ORDER:
                    minimum(start, version(m.group(2)), setting, m.group(0))
                    continue
                for i in _SIGNED.finditer(m.group(2)):
                    if name := version(i.group(2)):
                        add(start + i.start(), name, setting, m.group(0), i.group(1) == "-")
    if "ssl.use-sslv" in low:
        for m in _LIGHTTPD_SWITCH.finditer(text):
            add(m.start(1), f"SSLv{m.group(2)}", m.group(1), m.group(0), m.group(3) == "disable")
    if any(word in low for word in ("force-sslv3", "force-tlsv1", "no-sslv3", "no-tlsv1")):
        for m in _HAPROXY.finditer(text):
            for i in _HAPROXY_ITEM.finditer(m.group(2)):
                word = i.group(2)
                add(m.start(2) + i.start(), "SSLv3" if word == "sslv3" else f"TLSv1.{word[-1]}", f"{m.group(1)} {i.group(0)}",
                    i.group(0), i.group(1) == "no")
    if "protocol_options:" in low:
        for m in _EJABBERD.finditer(text):
            for i in _EJABBERD_ITEM.finditer(m.group(2)):
                add(m.start(2) + i.start(), version(i.group(1)), "protocol_options", i.group(0), True)
    if suffix == ".reg":
        _registry(text, add, at, unread)
    return rows, sorted(set(unread))


def _squid(code: str) -> str:
    return ORDER[int(code) - 2]


def _logical(text: str):
    """(offset, line) with a line that ends in a backslash joined to the next."""
    start = 0
    while start < len(text):
        end = text.find("\n", start)
        while end > 0 and text[end - 1] == "\\":
            end = text.find("\n", end + 1)
        end = len(text) if end < 0 else end
        yield start, text[start:end]
        start = end + 1


def _registry(text: str, add, at, unread: list[tuple[int, str]]) -> None:
    offset, name, key, seen = 0, None, "", {}
    for line in [*text.split("\n"), "[]"]:
        if m := _REG_KEY.match(line):
            if "enabled" not in seen and seen.get("disabledbydefault", (1,))[0] == 0:
                _, pos, said = seen["disabledbydefault"]
                add(pos, name, key, said)
            p = None if m.group(1) else _REG_PROTOCOL.search(m.group(2))
            name, key, seen = p and version(p.group(1)), p and f"SCHANNEL {p.group(1)} {p.group(2)}", {}
        elif m := _REG_VALUE.match(line):
            setting, value = m.group(1), int(m.group(2), 16)
            if setting.lower().endswith("secureprotocols"):
                for bit, version_name in _REG_BITS.items():
                    if value & bit:
                        add(offset, version_name, setting, line)
            elif key and not name:
                unread.append((at(offset), key))
            elif key:
                seen[setting.lower()] = (value, offset, line)
                if setting.lower() == "enabled":
                    add(offset, name, key, line, value == 0)
        offset += len(line) + 1


def merge(rel_path: str, rows: list[dict[str, Any]], protocols: list[dict[str, Any]]) -> None:
    """A row another reader gave for the same version of the line stays, unless it says the opposite."""
    if rows:
        held = {(p.get("line"), p.get("version")): p for p in protocols if p.get("path") == rel_path}
        for item in rows:
            other = held.get((item["line"], item["version"]))
            if other is None:
                protocols.append({**item, "path": rel_path})
            elif bool(other.get("banned")) != item["banned"]:
                other.clear()
                other.update(item, path=rel_path)


def report(rel_path: str, suffix: str, lines: list[str], protocols: list[dict[str, Any]], problems: list[dict[str, Any]]) -> None:
    """Adds the file's rows, and its settings that were not decoded."""
    rows, unread = scan(lines, suffix)
    merge(rel_path, rows, protocols)
    problems.extend({"path": rel_path, "line": n, "label": setting, "reason": "setting_not_decoded"} for n, setting in unread)
