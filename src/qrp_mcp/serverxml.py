"""XML settings of Java servers and firewalls (row 1022): TLS versions and suites, IKE, IPsec and
OpenVPN algorithms, password digests.

An `.xml` file is read when its root element is one of these products'; every other XML stays the
declared boundary it was. The reader below knows no entities but XML's five and character
references: a DOCTYPE is stepped over, nothing it declares is fetched or expanded. Depth is bounded.

No password or shared key can reach the output: the other readers do not see the file's lines but
`Reading.lines`, which hold only the settings listed in ATTRIBUTES, TEXTS and Jetty's four, and a
`qrp:ignore` comment. PEM blocks (and base64 of one, as pfSense keeps them) are read from the bytes
by the certificate reader, which reports what a key is, never the key.

Sources (read 29.12.2026):
  Tomcat 9 and 7, "The HTTP Connector": ciphers, cipherSuites, protocols ("SSLv2Hello SSLv3 TLSv1 TLSv1.1
    TLSv1.2 TLSv1.3 all ... A plus sign adds the protocol, a minus sign removes it"; "all is an alias
    for SSLv2Hello,TLSv1,TLSv1.1,TLSv1.2,TLSv1.3"), sslProtocol and the aliases sslEnabledProtocols, SSLProtocol,
    SSLCipherSuite; "CredentialHandler": algorithm.
  WildFly: wildfly-elytron_18_0.xsd (server-ssl-context protocols, cipher-suite-filter,
    cipher-suite-names, digest-algorithm, simple-digest-mapper), wildfly-undertow_14_0.xsd (enabled-protocols,
    enabled-cipher-suites), wildfly-config_15_0.xsd (security-realm ssl protocol, engine).
  WebLogic SSLMBean (MinimumTLSProtocolVersion, Ciphersuites) and "Specifying the SSL/TLS Protocol
    Version": SSLv3, TLSv1, TLSvx.y; -Dweblogic.security.SSL.minimumProtocolVersion, .protocolVersion=SSL3|TLS1.
  WebSphere 9.0.5 "SSL configurations", security.xml: SSL_TLS "SSLv3 and TLSv1", SSL "SSLv3", TLS "TLSv1",
    SSL_TLSv2 "SSLv3, TLSv1, TLSv1.1, and TLSv1.2"; Open Liberty `ssl`: sslProtocol, enabledCiphers.
  Jetty 9.4 SslContextFactory: Protocol, Include/Exclude Protocols and CipherSuites, "the exact Protocol
    name or a a regular expression".
  PAN-OS: pan-os-python panos/network.py (ike-crypto-profiles, ipsec-crypto-profiles and their values);
    knowledge base kA10g000000CmqeCAC and the PAN-DB guide (ssl-tls-service-profile protocol-settings).
  pfSense ipsec.inc, vpn_ipsec_phase1/2.php, openvpn.inc (RELENG_2_4_5 and master); OPNsense
    models/OPNsense/IPsec/Swanctl.xml (proposals, esp_proposals).
"""

from __future__ import annotations

import base64
import re
from typing import Any

from . import blocks, certificates, oldtls
from .ike import IKE_GROUPS

MAX_DEPTH = 200
_HEAD = 65536
_PROLOG = re.compile(r"[\s﻿]*")
_DOCTYPE_END = re.compile(r"\]\s*>")
_NAME = re.compile(r"[^\s/>=<]+")
_ATTR = re.compile(r"\s+([^\s/>=<\"']+)\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")
_REFERENCE = re.compile(r"&(?:(amp|lt|gt|quot|apos)|#([0-9]{1,7})|#x([0-9a-fA-F]{1,6}));")
_FIVE = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}
MARK = "qrp:ignore"

# element@attribute, or @attribute on any element.
ATTRIBUTES: dict[str, dict[str, str]] = {
    "Tomcat": {"@ciphers": "ciphers", "@cipherSuites": "ciphers", "@SSLCipherSuite": "ciphers", "@protocols": "versions",
               "@sslEnabledProtocols": "versions", "@SSLProtocol": "versions", "@sslProtocol": "versions",
               "CredentialHandler@algorithm": "algorithm", "Realm@digest": "algorithm"},
    "Liberty": {"ssl@enabledCiphers": "ciphers", "ssl@sslProtocol": "versions"},
    "WildFly": {"@cipher-suite-filter": "ciphers", "@cipher-suite-names": "ciphers", "@enabled-cipher-suites": "ciphers",
                "server-ssl-context@protocols": "versions", "client-ssl-context@protocols": "versions",
                "@enabled-protocols": "versions", "ssl@protocol": "versions", "@digest-algorithm": "algorithm",
                "simple-digest-mapper@algorithm": "algorithm", "salted-simple-digest-mapper@algorithm": "algorithm"},
    "WebSphere": {"setting@enabledCiphers": "ciphers", "setting@sslProtocol": "versions"},
}
# The end of an element's path.
TEXTS: dict[str, dict[str, str]] = {
    "WebLogic": {"ssl/ciphersuite": "ciphers", "ssl/minimum-tls-protocol-version": "minimum", "server-start/arguments": "arguments"},
    "PAN-OS": {"ike-crypto-profiles/entry/encryption/member": "algorithm", "ike-crypto-profiles/entry/hash/member": "algorithm",
               "ike-crypto-profiles/entry/dh-group/member": "group", "ipsec-crypto-profiles/entry/esp/encryption/member": "algorithm",
               "ipsec-crypto-profiles/entry/esp/authentication/member": "algorithm",
               "ipsec-crypto-profiles/entry/ah/authentication/member": "algorithm", "ipsec-crypto-profiles/entry/dh-group": "group",
               "protocol-settings/min-version": "minimum", "protocol-settings/enc-algo-3des": "3DES", "protocol-settings/enc-algo-rc4": "RC4",
               "protocol-settings/auth-algo-sha1": "SHA1", "protocol-settings/keyxchg-algo-rsa": "RSA",
               "protocol-settings/keyxchg-algo-dhe": "DH", "protocol-settings/keyxchg-algo-ecdhe": "ECDH",
               "certificate/entry/private-key": "key"},
    "pfSense": {"encryption-algorithm/name": "algorithm", "encryption-algorithm-option/name": "algorithm", "hash-algorithm": "algorithm",
                "hash-algorithm-option": "algorithm", "dhgroup": "group", "pfsgroup": "group", "crypto": "algorithm",
                "data_ciphers": "algorithm", "data_ciphers_fallback": "algorithm", "ncp-ciphers": "algorithm", "digest": "algorithm",
                "dh_length": "bits", "ecdh_curve": "curve", "proposals": "proposals", "esp_proposals": "proposals",
                "cert/prv": "key", "ca/prv": "key"},
}
_FAMILY = re.compile(r"^(?:(des-ede3?-cbc|3des)|(des|des-cbc)|(rc4)|(rc2(?:-40|-64)?-cbc)|(?:hmac_|rsa-|(?:salted-)?simple-digest-|"
                     r"password-salt-digest-|salt-password-digest-)?(?:(md5)|(sha|sha1|sha-1)|(md2)))$", re.I)
_FAMILIES = ("3DES", "DES", "RC4", "RC2", "MD5", "SHA1", "MD2")
_STRONG = re.compile(r"^(?:aes.*|chacha20.*|camellia.*|aria.*|.*sha-?(?:2|3|512).*|blake2.*|pbkdf2.*|null|none|no-pfs|off|auto|0)$", re.I)
_IBM = {"SSL_TLS": ("SSLv3", "TLSv1.0"), "SSL_TLSV2": ("SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2")}
_IBM_BARE = {"SSL": ("SSLv3",), "TLS": ("TLSv1.0",)}  # WebSphere traditional only: elsewhere the JVM decides
_SIGNED = re.compile(r"([+-]?)([A-Za-z][\w.]*)")
_WORD = re.compile(r"[^\s,;:]+")
_ARGUMENT = re.compile(r"-Dweblogic\.security\.SSL\.(minimumProtocolVersion|protocolVersion)=(\w[\w.]*)")
_GROUP = re.compile(r"^(?:group)?([0-9]{1,3})$")
_JETTY = re.compile(r"^(?:set|add)?(Protocol|(?:Include|Exclude)(?:Protocols|CipherSuites))$", re.I)


class Node:
    __slots__ = ("name", "parent", "attributes", "text", "at")

    def __init__(self, name: str, parent: int, at: int):
        self.name, self.parent, self.at = name, parent, at
        self.attributes: list[tuple[str, str, int]] = []
        self.text: list[tuple[int, str]] = []


class Reading:
    def __init__(self, count: int):
        self.lines = [""] * count
        self.rows: list[dict[str, Any]] = []
        self.protocols: list[dict[str, Any]] = []
        self.keys: list[dict[str, Any]] = []
        self.unread: list[tuple[int, str]] = []


def _past(text: str, i: int) -> int:
    """The end of the comment, CDATA, instruction or declaration at `i`; -1 when it does not end."""
    for start, end in (("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")):
        if text.startswith(start, i):
            j = text.find(end, i + len(start))
            return j + len(end) if j >= 0 else -1
    j, inside = text.find(">", i), text.find("[", i)
    if 0 <= inside < j:
        m = _DOCTYPE_END.search(text, inside)
        return m.end() if m else -1
    return j + 1 if j >= 0 else -1


def kind(lines: list[str]) -> str | None:
    """The product whose configuration this XML is, by its root element."""
    head, size = [], 0
    for line in lines:
        head.append(line)
        size += len(line) + 1
        if size > _HEAD:
            break
    text = "\n".join(head)[:_HEAD]
    i = _PROLOG.match(text).end()
    while text.startswith(("<?", "<!"), i):
        i = _past(text, i)
        if i < 0:
            return None
        i = _PROLOG.match(text, i).end()
    m = _NAME.match(text, i + 1) if text.startswith("<", i) else None
    if not m:
        return None
    root, end = m.group(0), text.find(">", i)
    tag = text[i:end if end >= 0 else None]
    name = root.rpartition(":")[2]
    if name == "Server" and ("shutdown=" in tag or "<Service" in text):
        return "Tomcat"
    if name in ("server", "domain", "host") and "urn:jboss:domain" in tag:
        return "WildFly"
    if name == "domain" and ("weblogic/domain" in tag or "bea.com/ns/weblogic" in tag or "<ciphersuite>" in text
                             or "<minimum-tls-protocol-version>" in text):
        return "WebLogic"
    if name == "server" and ("<featureManager" in text or "<ssl " in text or "<keyStore " in text):
        return "Liberty"
    if name == "Security" and ("websphere" in tag or "<repertoire" in text):
        return "WebSphere"
    if name == "Configure" and "jetty" in text.lower():
        return "Jetty"
    if name == "config" and ("urldb=" in tag or any(f"<{own}>" in text for own in ("mgt-config", "ike-crypto-profiles", "ipsec-crypto-profiles",
                                                                                    "ssl-tls-service-profile"))):
        return "PAN-OS"
    return "pfSense" if name in ("pfsense", "opnsense") else None


def parse(text: str) -> tuple[list[Node], list[tuple[int, str]], int | None]:
    """(elements in document order, qrp:ignore comments, where reading stopped or None)."""
    nodes: list[Node] = []
    marks: list[tuple[int, str]] = []
    stack: list[int] = []
    pos = 0
    while True:
        i = text.find("<", pos)
        if i < 0:
            return nodes, marks, len(text) if stack else None
        if stack and i > pos:
            nodes[stack[-1]].text.append((pos, _unescape(text[pos:i])))
        if text.startswith(("<!", "<?"), i):
            end = _past(text, i)
            if end < 0:
                return nodes, marks, i
            if text.startswith("<![CDATA[", i) and stack:
                nodes[stack[-1]].text.append((i + 9, text[i + 9:end - 3]))
            elif text.startswith("<!--", i) and MARK in text[i:end]:
                marks.append((i, text[i:end]))
            pos = end
        elif text.startswith("</", i):
            end = text.find(">", i)
            if end < 0:
                return nodes, marks, i
            name = text[i + 2:end].strip().rpartition(":")[2]
            if any(nodes[n].name == name for n in stack):
                while nodes[stack.pop()].name != name:
                    pass
            pos = end + 1
        else:
            m = _NAME.match(text, i + 1)
            if not m or len(stack) >= MAX_DEPTH:
                return nodes, marks, i
            node = Node(m.group(0).rpartition(":")[2], stack[-1] if stack else -1, i)
            pos = m.end()
            while a := _ATTR.match(text, pos):
                which = 2 if a.group(2) is not None else 3
                node.attributes.append((a.group(1).rpartition(":")[2], _unescape(a.group(which)), a.start(1)))
                pos = a.end()
            while pos < len(text) and text[pos] in " \t\n\r":
                pos += 1
            nodes.append(node)
            if text.startswith("/>", pos):
                pos += 2
            elif text.startswith(">", pos):
                stack.append(len(nodes) - 1)
                pos += 1
            else:
                return nodes, marks, i


def _unescape(value: str) -> str:
    def one(m: re.Match) -> str:
        if m.group(1):
            return _FIVE[m.group(1)]
        code = int(m.group(2)) if m.group(2) else int(m.group(3), 16)
        return chr(code) if 0 < code < 0xD800 or 0xE000 <= code < 0x110000 else m.group(0)
    return _REFERENCE.sub(one, value) if "&" in value else value


def _decoded(value: str) -> str:
    try:
        return base64.b64decode(value, validate=True).decode("latin-1")
    except ValueError:
        return ""


def read(lines: list[str], product: str) -> Reading:
    text = "\n".join(lines)
    out = Reading(len(lines))
    line_of = blocks.line_finder(text)
    nodes, marks, stopped = parse(text)

    def show(pos: int, said: str) -> None:
        for n, part in enumerate(said.split("\n"), line_of(pos)):
            if n <= len(out.lines):
                out.lines[n - 1] += (" " if out.lines[n - 1] else "") + part

    def path(node: Node) -> str:
        names = [node.name]
        while node.parent >= 0 and len(names) < 5:
            node = nodes[node.parent]
            names.append(node.name)
        return "/".join(reversed(names))

    def text_of(node: Node) -> tuple[int, str]:
        """(where it starts, the element's own text)."""
        whole = "".join(t for _, t in node.text)
        for start, part in node.text:
            if part.strip():
                return start + len(part) - len(part.lstrip()), whole.strip()
        return node.at, ""

    def unread(number: int, setting: str) -> None:
        if (number, setting) not in out.unread:
            out.unread.append((number, setting))

    def version(number: int, name: str, setting: str, excerpt: str, banned: bool = False, lowest: str | None = None, note: str = "") -> None:
        if not any(p["line"] == number and p["version"] == name and p["banned"] == banned for p in out.protocols[-12:]):
            out.protocols.append(oldtls.row(number, name, f"{product} {setting}", excerpt, banned, lowest, note))

    def versions(number: int, setting: str, value: str, excerpt: str) -> None:
        items = _SIGNED.findall(value)
        off = {oldtls.version(word) for sign, word in items if sign == "-"}
        for sign, word in items:
            whole = _IBM.get(word.upper()) or (_IBM_BARE.get(word.upper()) if product == "WebSphere" else None)
            if whole is None and word.lower() == "all" and product == "Tomcat" and sign != "-":
                whole = oldtls.ORDER[2:]
            if whole:
                for name in whole:
                    if name not in off:
                        version(number, name, setting, excerpt, note=f" It is one of the versions {word} stands for.")
            elif name := oldtls.version(word):
                version(number, name, setting, excerpt, sign == "-")
            elif word.lower() not in ("tls", "ssl", "all", "sslv2hello", "default"):
                unread(number, setting)

    def add(number: int, family: str, said: str, excerpt: str, **more: Any) -> None:
        if not any(r["line"] == number and r["algorithm"] == family and r.get("key_size") == more.get("key_size") for r in out.rows[-12:]):
            out.rows.append({"line": number, "algorithm": family, "excerpt": " ".join(excerpt.split())[:200],
                             "evidence_kind": "declaration", "description": said, **more})

    def algorithm(number: int, setting: str, value: str, excerpt: str) -> None:
        for m in _WORD.finditer(value):
            word = m.group(0)
            if f := _FAMILY.match(word):
                family = _FAMILIES[f.lastindex - 1]
                add(number, family, f"{family} set by {product} `{setting}`", excerpt)
            elif not _STRONG.match(word):
                unread(number, setting)

    def act(what: str, pos: int, setting: str, value: str, excerpt: str, node: Node) -> None:
        number = line_of(pos)
        if what == "ciphers":
            setting = setting.rpartition("/")[2]
            kept = [w for w in re.split(r"([\s,]+)", value) if not w.startswith("-")] if product in ("WebSphere", "Liberty") else [value]
            show(pos, f'{setting}="{"".join(kept)}"')
        elif what == "proposals":
            show(pos, f"{setting} = {value}")  # as swanctl.conf writes them: ike.py reads it
        elif what == "versions":
            versions(number, setting, value, excerpt)
        elif what == "minimum":
            low = oldtls.version(value)
            high = None
            if product == "PAN-OS":
                top = [n for n in nodes[node.parent + 1:node.parent + 64] if n.parent == node.parent and n.name == "max-version"][:1]
                high = oldtls.version(text_of(top[0])[1]) if top else None
            if low in oldtls.ORDER:
                for name in oldtls.allowed_from(low, high if high in oldtls.ORDER and oldtls.ORDER.index(high) >= oldtls.ORDER.index(low) else None):
                    version(number, name, setting, excerpt, lowest=low)
            else:
                unread(number, setting)
        elif what == "arguments":
            for m in _ARGUMENT.finditer(value):
                name = "SSLv3" if m.group(2) == "SSL3" else oldtls.version(m.group(2))
                for later in [] if name not in oldtls.ORDER else [name] if name == "SSLv3" and m.group(1) == "protocolVersion" else oldtls.allowed_from(name):
                    version(number, later, f"weblogic.security.SSL.{m.group(1)}", m.group(0), lowest=name)
        elif what == "algorithm":
            algorithm(number, setting, value, excerpt)
        elif what == "group":
            for m in _WORD.finditer(value):
                g = _GROUP.match(m.group(0))
                group = IKE_GROUPS.get(int(g.group(1))) if g else None
                if group:
                    family, name, size, curve = group
                    add(number, family, f"IKE key exchange group {g.group(1)} ({name}, IANA IKEv2 Transform Type 4), named by {product} `{setting}`",
                        excerpt, **({"key_size": size} if size else {}), **({"curve": curve} if curve else {}))
                elif not _STRONG.match(m.group(0)):
                    unread(number, setting)
        elif what == "bits":
            if value.isascii() and value.isdigit() and len(value) < 6 and int(value):
                add(number, "DH", f"DH parameters of {int(value)} bits set by {product} `{setting}`", excerpt, key_size=int(value))
        elif what == "curve":
            if value.lower() != "none":
                show(pos, f"ecdh-curve {value}")
        elif what == "key":  # pfSense keeps the base64 of the PEM text
            pem = value if value.startswith("-----BEGIN") else _decoded(value)
            for block in [m for m in certificates.pem_blocks(pem) if m.group(1).strip().endswith("PRIVATE KEY")][:1]:
                out.keys.append({"line": number, "type": f"private key in a {product} configuration",
                                 "description": f"private key material kept in a {product} configuration", **certificates._load_private_key(block.group(0).encode())})
        elif value.lower() == "yes":  # a switch: `what` is the family it lets in
            add(number, what, f"{what} allowed by {product} `{setting}`", excerpt)

    attributes, texts = ATTRIBUTES.get(product, {}), TEXTS.get(product, {})
    for index, node in enumerate(nodes):
        for name, value, pos in node.attributes:
            what = attributes.get(f"{node.name}@{name}") or attributes.get(f"@{name}")
            if what and value.strip():
                act(what, pos, name, value, f'{name}="{value}"', node)
        if texts:
            at = path(node)
            while at:
                if at in texts:
                    pos, value = text_of(node)
                    if value:
                        act(texts[at], pos, at.replace("/entry", "").removesuffix("/member"), value, f"<{node.name}>{value}</{node.name}>", node)
                    break
                at = at.partition("/")[2]
        if product == "Jetty" and node.name in ("Set", "Call"):
            m = _JETTY.match(next((v for n, v, _ in node.attributes if n == "name"), ""))
            if m:
                _jetty(nodes, index, m.group(1).lower(), text_of, act, version, line_of)
    for pos, comment in marks:
        show(pos, comment)
    if stopped is not None:
        unread(line_of(stopped), "XML from this line on")
    return out


def _jetty(nodes: list[Node], first: int, what: str, text_of, act, version, line_of) -> None:
    """Set, or Call with Arg, Array and Item, of SslContextFactory's protocols and suites."""
    node = nodes[first]
    inside, held = {first}, [node]
    for n in range(first + 1, len(nodes)):
        if nodes[n].parent not in inside:
            break
        inside.add(n)
        held.append(nodes[n])
    name = next(v for n, v, _ in node.attributes if n == "name")
    for item in held:
        if item.name not in ("Set", "Arg", "Item"):
            continue
        pos, value = text_of(item)
        if not value:
            continue
        excerpt = f"{name}: {value}"
        if what == "includeciphersuites":
            act("ciphers", pos, name, value, excerpt, item)
        elif what in ("protocol", "includeprotocols"):
            act("versions", pos, name, value, excerpt, item)
        elif what == "excludeprotocols":
            for word in value.split(","):
                if banned := oldtls.version(word.strip()):
                    version(line_of(pos), banned, name, excerpt, True)


def report(rel_path: str, in_test: bool, reading: Reading, source: list[dict[str, Any]], protocols: list[dict[str, Any]],
           keys: list[dict[str, Any]], problems: list[dict[str, Any]]) -> None:
    """Adds the reading's rows; a row of the same family on the same line gives way to it."""
    ours = {(r["line"], r["algorithm"]) for r in reading.rows}
    source[:] = [f for f in source if f.get("path") != rel_path or (f["line"], f["algorithm"]) not in ours]
    source.extend({**r, "path": rel_path, "in_test_code": in_test} for r in reading.rows)
    protocols.extend({**p, "path": rel_path} for p in reading.protocols)
    keys.extend({**k, "path": rel_path} for k in reading.keys)
    problems.extend({"path": rel_path, "line": n, "label": setting, "reason": "setting_not_decoded"} for n, setting in sorted(reading.unread))
