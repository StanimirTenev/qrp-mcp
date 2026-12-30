"""What this version detects, asked by name, and which library's documentation it was read from.

`qrp-mcp algorithms [NAME]` and the library table of docs/what-it-reads.md are both read from data
the package already carries: the classifier's families (list_algorithms), the detectors' own
families outside that table, and the catalogue of closed operations (data/operations). No scan and
no network call.

The catalogue names no library: each spelling cites the page it was read from. The library and its
version are read from that address. An address with no version says "not stated"; a branch or a
"latest" page is said as such, because it moves.
"""

from __future__ import annotations

import re
from typing import Any

from . import adaptive, detectors, operations
from .classifier import classify_algorithm, known_algorithms

NOT_STATED = "not stated"
# An address (host and path) that starts so -> the library or tool documented there.
_PAGES = (
    ("docs.oracle.com/en/java/", "Java SE (JCA)"),
    ("learn.microsoft.com/en-us/dotnet", ".NET"),
    ("learn.microsoft.com/en-us/nuget", "NuGet"),
    ("learn.microsoft.com/en-us/visualstudio", ".NET"),
    ("learn.microsoft.com/en-us/powershell", "PowerShell"),
    ("learn.microsoft.com/en-us/windows", "Windows (CNG, CryptoAPI, SignTool)"),
    ("openquantumsafe.org/liboqs", "liboqs"),
    ("www.wolfssl.com/", "wolfSSL"),
    ("docs.openssl.org/", "OpenSSL"),
    ("downloads.bouncycastle.org/java", "Bouncy Castle (Java)"),
    ("man.openbsd.org/", "OpenSSH"),
    ("docs.strongswan.org/", "strongSwan"),
    ("libreswan.org/", "Libreswan"),
    ("nginx.org/", "nginx"),
    ("docs.haproxy.org/", "HAProxy"),
    ("redmine.lighttpd.net/", "lighttpd"),
    ("www.mongodb.com/docs/", "MongoDB"),
    ("caddyserver.com/", "Caddy"),
    ("www.gnupg.org/", "GnuPG and Libgcrypt"),
    ("www.gnutls.org/", "GnuTLS"),
    ("docs.python.org/", "Python standard library"),
    ("cryptography.io/", "pyca/cryptography"),
    ("doc.libsodium.org/", "libsodium"),
    ("docs.ethers.org/", "ethers"),
    ("nodejs.org/", "Node.js"),
    ("developer.mozilla.org/", "Web Crypto (MDN)"),
    ("developer.android.com/", "Android"),
    ("developer.apple.com/documentation/cryptokit", "Apple CryptoKit"),
    ("developer.apple.com/", "Apple codesign"),
    ("stuvel.eu/python-rsa-doc", "python-rsa"),
    ("kubernetes.io/", "Kubernetes"),
    ("docs.spring.io/", "Spring"),
    ("docs.docker.com/", "Docker Compose"),
    ("eth-account.readthedocs.io/", "eth-account"),
    ("m2crypto.readthedocs.io/", "M2Crypto"),
    ("pyjwt.readthedocs.io/", "PyJWT"),
    ("hyperledger-fabric-ca.readthedocs.io/", "Hyperledger Fabric CA"),
    ("docs.paramiko.org/", "Paramiko"),
    ("www.pycryptodome.org/", "PyCryptodome"),
    ("www.pyopenssl.org/", "pyOpenSSL"),
    ("numpy.org/", "NumPy"),
    ("pip.pypa.io/", "pip"),
    ("setuptools.pypa.io/", "setuptools"),
    ("packaging.python.org/", "Python packaging"),
    ("www.php.net/", "PHP"),
    ("en.cppreference.com/w/cpp", "C++ standard library"),
    ("en.cppreference.com/w/c", "C standard library"),
    ("man7.org/", "Linux (man-pages)"),
    ("www.gnu.org/software/bash", "Bash"),
    ("git.zx2c4.com/wireguard-tools", "WireGuard"),
    ("www.wireguard.com/", "WireGuard"),
    ("jedisct1.github.io/minisign", "minisign"),
    ("go.dev/", "Go toolchain"),
)
_STANDARDS = (("www.rfc-editor.org/", "RFC"), ("www.iana.org/", "IANA TLS registry"),
              ("docs.oasis-open.org/pkcs11", "PKCS#11"), ("yaml.org/", "YAML"))
# Repositories whose own name is not the library's.
_REPOSITORIES = {"openssl/openssl": "OpenSSL", "ruby/openssl": "Ruby OpenSSL gem",
                 "Mbed-TLS/mbedtls": "Mbed TLS", "bcgit/bc-java": "Bouncy Castle (Java)",
                 "wolfSSL/wolfssl": "wolfSSL", "openjdk/jdk": "Java SE (JCA)"}
_VERSION = re.compile(r"^(?:v|[a-z]+[-_])?(\d+(?:\.\d+)+)$")


def _ref(ref: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return f"commit {ref[:7]}"
    said = _VERSION.match(ref)
    return said.group(1) if said else f"branch {ref}"


def of_source(url: str) -> tuple[str, str, str]:
    """(kind, name, version) of a cited page; kind is `library`, `standard` or `none`."""
    if url == "none":
        return "none", "no documentation source", NOT_STATED
    # Split by hand: the package imports no network module, not even one that only parses.
    at = re.split(r"[?#;]", url.split("://", 1)[-1], maxsplit=1)[0]
    host, _, path = at.partition("/")
    parts = [re.sub(r"%([0-7][0-9A-Fa-f])", lambda m: chr(int(m.group(1), 16)), p)
             for p in path.strip("/").split("/")]
    for start, name in _STANDARDS:
        if at.startswith(start):
            return "standard", name, NOT_STATED
    if host in ("github.com", "raw.githubusercontent.com") and len(parts) > 2:
        repository = "/".join(parts[:2])
        ref = parts[3] if parts[2] in ("blob", "tree") and len(parts) > 3 else parts[2]
        return "library", _REPOSITORIES.get(repository, repository), _ref(ref)
    if host == "pkg.go.dev":
        package, _, version = "/".join(parts).partition("@")
        if "." not in parts[0]:
            return "library", "Go standard library", NOT_STATED
        return "library", "/".join(package.split("/")[:3]), version.split("/")[0] or NOT_STATED
    if host == "unpkg.com":                 # a file of an npm package: unpkg.com/@noble/curves@2.2.0/README.md
        package = "/".join(parts[:2] if parts[0].startswith("@") else parts[:1])
        name, _, version = package.rpartition("@")
        return "library", name or package, version if name else NOT_STATED
    if host == "docs.rs":
        return "library", parts[0], (parts[1] if len(parts) > 1 else NOT_STATED)
    if host == "metacpan.org" and len(parts) > 1:      # a Perl module's page: metacpan.org/pod/Digest::MD5
        return "library", parts[1], NOT_STATED
    if host.endswith("javadoc.io") and len(parts) > 3:
        return "library", f"{parts[1]}:{parts[2]}", parts[3]
    for start, name in _PAGES:
        if at.startswith(start):
            break
    else:
        name = host
    version = next((m.group(1) for m in map(_VERSION.match, parts) if m), None)
    javase = re.search(r"/javase/(\d+)/", "/" + path)
    if version is None:
        version = javase.group(1) if javase else next(
            (p for p in parts if p in ("latest", "stable")), NOT_STATED)
    return "library", name, version


def spellings() -> list[dict[str, Any]]:
    """Every catalogue spelling with its operation, ecosystem, library, version and families."""
    out = []
    for doc in operations.catalogue():
        for eco in doc["ecosystems"]:
            for s in eco["spellings"]:
                kind, library, version = of_source(s["source"])
                families = sorted({str(r["match"].get("algorithm") or r["match"].get("family"))
                                   for r in s["expect"].get("rows") or []
                                   if r["match"].get("algorithm") or r["match"].get("family")})
                out.append({"spelling": s["spelling"], "families": families,
                            "operation": doc["operation"], "ecosystem": eco["ecosystem"],
                            "source_kind": kind, "library": library, "version": version,
                            "source": s["source"]})
    return out


def families() -> list[dict[str, Any]]:
    """The classifier's table, then the families only the detectors' rules name."""
    out = [dict(a) for a in known_algorithms()]
    seen = {a["family"] for a in out}
    named = {row[0] for row in (*detectors.ALGORITHM_PATTERNS, *detectors.IAC_ALGORITHM_PATTERNS)}
    for name in sorted(named - seen):
        finding = classify_algorithm(name, "unknown", source="table", location="table")
        if finding.algorithm_family in seen or finding.classification == "unknown":
            continue                       # another spelling of a family already listed
        seen.add(finding.algorithm_family)
        out.append({"family": finding.algorithm_family, "classification": finding.classification,
                    "kind": {"deprecated_weak": "weak or withdrawn",
                             "symmetric_reduced": "symmetric"}.get(finding.classification,
                                                                   finding.classification)})
    return out


def library_rows() -> list[dict[str, Any]]:
    """One row per library and ecosystem: versions read, operations closed with the count of
    spellings, and the ecosystem's other operations, none of whose spellings are this library's."""
    held: dict[tuple[str, str], dict[str, Any]] = {}
    in_ecosystem: dict[str, set[str]] = {e: set(ops) for e, ops in adaptive.KNOWN_OPERATIONS.items()}
    for s in spellings():
        in_ecosystem.setdefault(s["ecosystem"], set()).add(s["operation"])
        if s["source_kind"] != "library":
            continue
        row = held.setdefault((s["library"], s["ecosystem"]), {"versions": set(), "closed": {}})
        row["versions"].add(s["version"])
        row["closed"][s["operation"]] = row["closed"].get(s["operation"], 0) + 1
    return [{"library": lib, "ecosystem": eco, "versions": sorted(row["versions"]),
             "closed": dict(sorted(row["closed"].items())),
             # The parts catalogued under a name of their own do not open an operation.
             "not_closed": sorted(in_ecosystem[eco] - set(row["closed"])
                                  - adaptive._NOT_IN_STATUS)}
            for (lib, eco), row in sorted(held.items(), key=lambda x: (x[0][0].lower(), x[0][1]))]


def describe(name: str | None = None) -> dict[str, Any]:
    """The answer of `qrp-mcp algorithms [NAME]`. NAME is matched, in any case, against whole
    family names first; where none matches, against part of a family, library or spelling."""
    table, held = families(), spellings()
    counts: dict[str, int] = {}
    for s in held:
        for family in s["families"]:
            counts[family] = counts.get(family, 0) + 1
    for row in table:
        row["catalogue_spellings"] = counts.get(row["family"], 0)
    if name is None:
        return {"families": table, "libraries": library_rows()}
    want = name.casefold()
    exact = [f for f in table if f["family"].casefold() == want]
    found = exact or [f for f in table if want in f["family"].casefold()]
    names = {f["family"] for f in found}
    libraries = [r for r in library_rows() if want in r["library"].casefold()]
    calls = [s for s in held if names & set(s["families"])] if exact else [
        s for s in held if names & set(s["families"]) or want in s["library"].casefold()
        or want in s["spelling"].casefold()]
    return {"name": name, "families": found, "libraries": libraries, "calls": calls}


def text(answer: dict[str, Any]) -> str:
    """The same answer for a terminal."""
    lines = []
    if answer["families"]:
        lines.append(f"{'family':<32}{'classification':<30}{'kind':<20}spellings")
        lines += [f"{f['family']:<32}{f['classification']:<30}{f['kind']:<20}"
                  f"{f['catalogue_spellings']}" for f in answer["families"]]
    if "name" not in answer:
        lines += ["", f"{len(answer['libraries'])} library rows in the catalogue of closed "
                      "operations; --format json lists them, NAME searches them.",
                  "spellings: documented spellings tested one by one. A family with 0 is still "
                  "detected by its rules."]
        return "\n".join(lines) + "\n"
    if answer["libraries"]:
        lines += ["", "libraries"]
        lines += [f"  {r['library']} ({r['ecosystem']}), version {', '.join(r['versions'])}: "
                  + ", ".join(f"{op} {n}" for op, n in r["closed"].items())
                  for r in answer["libraries"]]
    if answer["calls"]:
        lines += ["", f"{len(answer['calls'])} calls and names read"]
        group = None
        for s in sorted(answer["calls"], key=lambda s: (s["library"].lower(), s["ecosystem"],
                                                        s["operation"], s["spelling"])):
            if group != (group := (s["library"], s["ecosystem"], s["operation"])):
                lines.append(f"  {s['library']} ({s['ecosystem']}, {s['operation']})")
            lines.append(f"    {' '.join(s['spelling'].split())}")
    return "\n".join(lines).lstrip("\n") + "\n"


START = "<!-- library-table: generated by scripts/gen_library_table.py; do not edit -->"
END = "<!-- library-table: end -->"


def markdown_table() -> str:
    """The generated part of docs/what-it-reads.md, markers included."""
    rows, held = library_rows(), spellings()
    apart = {k: sum(1 for s in held if s["source_kind"] == k) for k in ("standard", "none")}
    lines = [START, "",
             "| Library or tool | Ecosystem | Version read | Operations closed (spellings) | "
             "Operations not closed |", "|---|---|---|---|---|"]
    for r in rows:
        closed = ", ".join(f"`{op}` {n}" for op, n in r["closed"].items())
        still = ", ".join(f"`{op}`" for op in r["not_closed"]) or "none known"
        lines.append(f"| {r['library']} | {r['ecosystem']} | {', '.join(r['versions'])} | "
                     f"{closed} | {still} |")
    lines += ["", f"{len(rows)} rows, {sum(sum(r['closed'].values()) for r in rows)} spellings. "
              f"{apart['standard']} more come from standards (RFC, IANA, PKCS#11, YAML) and "
              f"{apart['none']} have no documentation source.", "", END]
    return "\n".join(lines)
