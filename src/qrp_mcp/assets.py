"""Cryptographic assets that are present without an algorithm being written down.

Three kinds, and the reason they are here rather than in `detectors`:

* **Protocols.** `MinVersion: tls.VersionTLS12` or `Protocol 2` in sshd_config
  says a protocol is configured and pinned. It does not say which algorithms
  will be negotiated, and TLS 1.3 is quantum-vulnerable with X25519 and is not
  with X25519MLKEM768. So a version line is an asset, not a verdict.
* **Dependencies.** `node-forge` in a package.json means the RSA implementation
  is installed. It does not mean a line of code calls it. Declared is not
  observed, and the finding says which it is.
* Neither gets an algorithm family invented for it. A tool that reports
  "unknown" and counts it as a find is measuring its own output, which is the
  practice this scanner was built to argue against.

Every asset carries `basis`, which is what separates these from a call site:
`configured_protocol` or `declared_dependency`, never `observed_call`.

The library-to-algorithm table below is the factual content of the
`vulnerableDependencies` list in QuantaKrypto's qscan (@quantakrypto/core,
Apache-2.0, github.com/quantakrypto/pqc-tools) -- the same licence as this file.
Which library implements which algorithm is a fact about those libraries; the
wording here is ours, and the credit is theirs.
"""

from __future__ import annotations

import ast
import keyword
import posixpath
import re
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import blocks, nesting, pathname

# ecosystem -> package name -> the classical families it implements
DEPENDENCY_FAMILIES: dict[str, dict[str, tuple[str, ...]]] = {
    "npm": {
        "node-forge": ("RSA",),
        "elliptic": ("ECDSA", "ECDH", "EdDSA"),
        "jsrsasign": ("RSA", "ECDSA", "DSA"),
        "node-rsa": ("RSA",),
        "ursa": ("RSA",),
        "sshpk": ("RSA", "ECDSA", "EdDSA", "DSA"),
        "jsonwebtoken": ("RSA", "ECDSA"),
        "jose": ("RSA", "ECDH", "ECDSA", "EdDSA"),
        "jws": ("RSA", "ECDSA"),
        "eccrypto": ("ECIES", "ECDH", "ECDSA"),
        "secp256k1": ("ECDSA", "ECDH"),
        "tweetnacl": ("X25519", "EdDSA"),
        "ed25519": ("EdDSA",),
        "@noble/curves": ("ECDSA", "ECDH", "EdDSA", "X25519"),
        "@noble/secp256k1": ("ECDSA", "ECDH"),
        "@noble/ed25519": ("EdDSA", "X25519"),
        "paseto": ("EdDSA", "RSA"),
        "bcrypto": ("RSA", "ECDSA", "ECDH", "EdDSA", "DSA"),
        "ecpair": ("ECDSA",),
        "keypair": ("RSA",),
        "ethers": ("ECDSA",),
        "web3": ("ECDSA",),
        "bitcoinjs-lib": ("ECDSA",),
        # Row 784: secp256k1 only. tiny-secp256k1 v2 (README): sign/verify and
        # signSchnorr/verifySchnorr; bip32: HD keys on secp256k1 that sign ECDSA (its Schnorr
        # methods were not read, so not claimed).
        "tiny-secp256k1": ("ECDSA", "Schnorr"),
        "bip32": ("ECDSA",),
        "ethereumjs-util": ("ECDSA",),
        "openpgp": ("RSA", "ECDSA", "ECDH", "EdDSA"),
        "node-jose": ("RSA", "ECDSA", "ECDH"),
        "jwa": ("RSA", "ECDSA"),
        "jwk-to-pem": ("RSA", "ECDSA"),
        "fast-jwt": ("RSA", "ECDSA"),
        "ssh2": ("RSA", "ECDSA", "EdDSA"),
        "@peculiar/x509": ("RSA", "ECDSA"),
        "pkijs": ("RSA", "ECDSA", "ECDH"),
        "http-signature": ("RSA", "ECDSA"),
        "libsodium-wrappers": ("EdDSA", "X25519"),
        "ecdsa-sig-formatter": ("ECDSA",),
        # No public-key algorithm; its weak hashes and ciphers (ZA-OPRAVYANE row 149).
        "crypto-js": ("MD5", "SHA1", "DES", "3DES", "RC4"),
    },
    "pypi": {
        "pycryptodome": ("RSA", "ECDSA", "DSA"),
        "pycrypto": ("RSA", "DSA"),
        "jwcrypto": ("RSA", "ECDSA", "ECDH"),
        "authlib": ("RSA", "ECDSA"),
        "pycryptodomex": ("RSA", "ECDSA", "DSA"),
        "rsa": ("RSA",),
        "ecdsa": ("ECDSA", "ECDH"),
        "cryptography": ("RSA", "ECDH", "ECDSA", "DSA"),
        "pyjwt": ("RSA", "ECDSA"),
        "python-jose": ("RSA", "ECDSA"),
        "paramiko": ("RSA", "ECDSA", "EdDSA", "DSA"),
        "pyopenssl": ("RSA", "ECDSA"),
        "pynacl": ("X25519", "EdDSA"),
        "tink": ("RSA", "ECDSA", "EdDSA", "ECIES"),
        # Rows 735, 713: secp256k1 only.
        "coincurve": ("ECDSA", "ECDH"),
        "secp256k1": ("ECDSA", "ECDH"),
    },
    "go": {
        "golang.org/x/crypto": ("RSA", "ECDSA", "EdDSA", "ECDH"),
        "github.com/golang-jwt/jwt/v5": ("RSA", "ECDSA"),
        "github.com/golang-jwt/jwt/v4": ("RSA", "ECDSA"),
        "github.com/go-jose/go-jose/v4": ("RSA", "ECDSA", "ECDH"),
        "github.com/cloudflare/circl": ("ECDH", "EdDSA"),
        "github.com/decred/dcrd/dcrec/secp256k1/v4": ("ECDSA", "ECDH"),
        "github.com/btcsuite/btcd/btcec/v2": ("ECDSA", "ECDH"),
        "github.com/tink-crypto/tink-go/v2": ("RSA", "ECDSA", "EdDSA", "ECIES"),
        "github.com/google/tink/go": ("RSA", "ECDSA", "EdDSA", "ECIES"),
    },
    "cargo": {
        "rsa": ("RSA",),
        "ring": ("RSA", "ECDSA", "EdDSA", "ECDH"),
        "openssl": ("RSA", "ECDSA"),
        "p256": ("ECDSA", "ECDH"),
        "p384": ("ECDSA", "ECDH"),
        "k256": ("ECDSA", "ECDH"),
        "secp256k1": ("ECDSA", "ECDH"),
        "ed25519-dalek": ("EdDSA",),
        "x25519-dalek": ("X25519",),
    },
    "maven": {
        "bcprov-jdk18on": ("RSA", "ECDSA", "ECDH", "DSA"),
        "bcprov-jdk15on": ("RSA", "ECDSA", "ECDH", "DSA"),
        "bcpkix-jdk18on": ("RSA", "ECDSA"),
        "java-jwt": ("RSA", "ECDSA"),
        "nimbus-jose-jwt": ("RSA", "ECDSA", "ECDH"),
        "jjwt-api": ("RSA", "ECDSA"),
        "tink": ("RSA", "ECDSA", "EdDSA", "ECIES"),
    },
    "rubygems": {
        "jwt": ("RSA", "ECDSA"),
        "net-ssh": ("RSA", "ECDSA", "ECDH"),
        "rbnacl": ("X25519", "EdDSA"),
        "ed25519": ("EdDSA",),
    },
    # Row 313. JOSESwift's README lists RS*/PS*, ES* and RSA1_5/RSA-OAEP/ECDH-ES as supported
    # (https://github.com/airsidemobile/JOSESwift, read 04.11.2026).
    "cocoapods": {
        "JOSESwift": ("RSA", "ECDSA", "ECDH"),
    },
    "swiftpm": {
        "joseswift": ("RSA", "ECDSA", "ECDH"),
    },
    "nuget": {
        "BouncyCastle.Cryptography": ("RSA", "ECDSA", "ECDH", "DSA"),
        "Portable.BouncyCastle": ("RSA", "ECDSA", "ECDH", "DSA"),
        "System.IdentityModel.Tokens.Jwt": ("RSA", "ECDSA"),
        "Microsoft.IdentityModel.Tokens": ("RSA", "ECDSA"),
    },
    "composer": {
        "phpseclib/phpseclib": ("RSA", "DSA", "ECDSA", "DH"),
        "paragonie/sodium_compat": ("X25519", "EdDSA"),
        "paragonie/halite": ("X25519", "EdDSA"),
        "paragonie/paseto": ("EdDSA", "RSA"),
        "firebase/php-jwt": ("RSA", "ECDSA"),
        "lcobucci/jwt": ("RSA", "ECDSA"),
        "web-token/jwt-framework": ("RSA", "ECDSA", "ECDH"),
        "mdanter/ecc": ("ECDSA", "ECDH"),
        "simplito/elliptic-php": ("ECDSA", "ECDH"),
    },
}


# --- manifests --------------------------------------------------------------

MANIFEST_FILENAMES: dict[str, str] = {
    "package.json": "npm",
    "requirements.txt": "pypi",
    "pyproject.toml": "pypi",
    "Pipfile": "pypi",
    "setup.cfg": "pypi",
    "setup.py": "pypi",
    "go.mod": "go",
    "Cargo.toml": "cargo",
    "pom.xml": "maven",
    "build.gradle": "maven",
    "build.gradle.kts": "maven",
    "gradle.lockfile": "maven",     # row 1015
    "buildscript-gradle.lockfile": "maven",
    "Gemfile": "rubygems",
    "composer.json": "composer",
    # A manifest says what was asked for; a lockfile says what shipped. For a
    # register of what is installed, the lockfile is the honest one, and this
    # scanner read none of them.
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "Cargo.lock": "cargo",
    "Gemfile.lock": "rubygems",
    "composer.lock": "composer",
    "Pipfile.lock": "pypi",
    "poetry.lock": "pypi",
}

# NuGet has no fixed filename: the project file is named after the project.
_NUGET_SUFFIXES = (".csproj", ".vbproj", ".fsproj")
# Row 313: manifests named after the project too. A Gradle script of any name
# (`samples-demo.gradle`, `settings.gradle`) is read as build.gradle is; a gem's
# `.gemspec` (`add_dependency`), a CocoaPods `.podspec` (`s.dependency`) and SwiftPM's
# Package.resolved (`pins[].identity`, v2/v3; `object.pins[].package`, v1).
_SUFFIX_ECOSYSTEMS = {".gradle": "maven", ".gemspec": "rubygems",
                      ".podspec": "cocoapods"}
_RESOLVED_NAMES = {"Package.resolved": "swiftpm"}
_GEMSPEC_DEP = re.compile(
    r"""^\s*\w+\.add_(?:runtime_|development_)?dependency\s*\(?\s*['"]([^'"]+)['"]""")
_PODSPEC_DEP = re.compile(r"^\s*\w+(?:\.(?:ios|osx|macos|tvos|watchos|visionos))?"
                          r"""\.dependency\s*\(?\s*['"]([^'"/]+)""")
_NUGET_FILENAMES = {"packages.config", "Directory.Packages.props"}

# A dependency is read from the structure of the manifest, never from the text
# anywhere in it: qscan reports RSA for a comment line in a go.mod, which is the
# false positive not to copy.
_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([a-z0-9][\w./-]*\.[a-z]{2,}/[\w./-]+)\s+v\d")
_PY_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[=<>!~]|$|;)")
_CARGO_DEP = re.compile(r'^\s*([A-Za-z0-9][\w-]*)\s*=\s*[{"\d]')
_MAVEN_ARTIFACT = re.compile(r"<artifactId>\s*([^<\s]+)\s*</artifactId>")
_GRADLE_DEP = re.compile(r"""['"][\w.-]+:([\w.-]+):""")
# Rows 903, 1015: the map notation (`group: 'g', name: 'a', version: 'v'`; Kotlin and a version
# catalog write `=`), a coordinate without a version, whose version a platform or a catalog's
# `version`/`version.ref` gives, and a line of gradle.lockfile. The bare form, any two words with a
# colon between them, counts only for a package the table knows.
_GRADLE_MAP = re.compile(r"""\bgroup\s*[:=]\s*['"][\w.-]+['"]\s*,\s*name\s*[:=]\s*['"]([\w.-]+)['"]"""
                         r"""(?:\s*,\s*(version(?:\.ref)?)\s*[:=]\s*['"]([^'"\s]+)['"])?""")
_GRADLE_BARE = re.compile(r"""['"][\w.-]+:([\w.-]+)['"](?:\s*,\s*(version(?:\.ref)?)\s*=\s*['"]([^'"\s]+)['"])?""")
_GRADLE_LOCK = re.compile(r"^[\w.-]+:([\w.-]+):([^=:\s]+)=")
_CATALOG_VERSION = re.compile(r"""^\s*([\w-]+)\s*=\s*['"]([^'"\s]+)['"]""")
_GEM = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"]""")
_NUGET_PACKAGE = re.compile(r"""<(?:PackageReference|PackageVersion|package)\s[^>]*?(?:Include|id)\s*=\s*["']([^"']+)["']""")
_LOCK_NPM_PATH = re.compile(r'^\s*"node_modules/((?:@[^/"]+/)?[^/"]+)"\s*:')
# One entry may answer several requests: `sshpk@^1.7.0, sshpk@^1.14.1:`.
_LOCK_YARN = re.compile(r'^"?((?:@[^/@"]+/)?[^@"\s][^@"]*)@[^"\s]+"?(?:,\s+"?[^"\s]+"?)*\s*:\s*$')
_LOCK_TOML_NAME = re.compile(r'^\s*name\s*=\s*"([^"]+)"')
# `ed25519 (1.2.4-java)`: a platform follows the version.
_LOCK_GEM = re.compile(r"^\s{4}([A-Za-z0-9._-]+)\s*\(([^)\s-]*)")
# pnpm writes its package keys two ways across lockfile versions:
#   v9:  `  node-forge@1.3.1:`   ·  scoped `  @scope/pkg@1.2.3:`
#   v6:  `  /node-forge/1.3.1:`  ·  scoped `  /@scope/pkg/1.2.3:`
# v9 quotes a scoped key, and the peers follow the version: `1.0.0(react@17.0.2)`, `1.0.0_react@17.0.2`.
_LOCK_PNPM = re.compile(
    r"""^\s+['"]?/?((?:@[^/@\s]+/)?[^/@\s'"]+)[@/](\d[^\s:(_/'"]*)(?:[(_/'"][^\s:]*)?:\s*$""")
# The version beside a name, in the block that name opens. A version is a release's number: npm writes
# a URL or `npm:other@1.0` there for what is not from the registry, Composer `dev-main` for a branch.
_LOCK_JSON_KEY = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:\s*\{')
_LOCK_JSON_VERSION = re.compile(r'^\s*"version"\s*:\s*"([^"]*)"')
_LOCK_YARN_VERSION = re.compile(r'^\s+"?version"?:?\s+"?([^"\s]+)"?\s*$')
_LOCK_TOML_VERSION = re.compile(r'^\s*version\s*=\s*"([^"]+)"')
_RELEASE = re.compile(r"v?\d[0-9A-Za-z.+!_-]*")

# Every lockfile this tool claims, routed by its exact name. Routing by the
# `.lock` suffix sent `pnpm-lock.yaml` to a JSON parser and `composer.lock` --
# which is JSON -- to a Ruby regex; both were counted as read while their
# dependencies were silently dropped. An external retest of 0.11.0 found both.
_LOCKFILES = {
    "package-lock.json", "Pipfile.lock", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "poetry.lock", "Gemfile.lock", "composer.lock",
}


def _release(value: Any) -> str | None:
    return value if isinstance(value, str) and _RELEASE.fullmatch(value) else None


def _version_below(lines: list[str], number: int, version: re.Pattern[str],
                   ends: Callable[[str], bool]) -> str | None:
    """The version in the block opened on line `number`, up to the line that ends the block."""
    for text in lines[number:]:
        if ends(text):
            return None
        match = version.match(text)
        if match:
            return _release(match.group(1))
    return None


def _entries_of_json_lock(data: dict[str, Any]) -> list[tuple[str, Any, bool]]:
    """(key, entry, listed) in the order of the file. npm's first lockfile version nests the second
    copy of a package under the one that needs it; the later ones list every copy in `packages`, and
    what is nested in their `dependencies` is there already."""
    out: list[tuple[str, Any, bool]] = []
    nested = not isinstance(data.get("packages"), dict)
    for key in ("packages", "dependencies", "default", "develop"):
        block = data.get(key)
        todo = [(raw, entry, True) for raw, entry in reversed(block.items())] if isinstance(
            block, dict) else []
        while todo:
            raw, entry, listed = todo.pop()
            out.append((raw, entry, listed))
            below = entry.get("dependencies") if key == "dependencies" and isinstance(
                entry, dict) else None
            if isinstance(below, dict):
                todo += [(k, e, nested) for k, e in reversed(below.items())]
    return out


def _packages_from_lockfile(name: str, lines: list[str]) -> list[tuple[str, int, str | None]]:
    """(package, line, version) out of a lockfile, read by its own shape."""
    out: list[tuple[str, int, str | None]] = []
    if name in {"package-lock.json", "Pipfile.lock"}:
        # JSON, so parsed rather than matched: a lockfile is often one long line.
        try:
            data = nesting.loads("\n".join(lines))
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            # The lines on which each key opens a block; its nth entry is on the nth.
            opens: dict[str, list[int]] = {}
            for number, text in enumerate(lines, 1):
                for match in _LOCK_JSON_KEY.finditer(text):
                    opens.setdefault(match.group(1), []).append(number)
            for raw, entry, listed in _entries_of_json_lock(data):
                at = opens.get(raw) or []
                line = at.pop(0) if at else None
                package = raw.split("node_modules/")[-1] if raw else ""
                if not package or not listed:
                    continue
                entry = entry if isinstance(entry, dict) else {}
                # An alias: `node_modules/jose-4` holding `"name": "jose"`.
                if "node_modules/" in raw and entry.get("name") and isinstance(entry["name"], str):
                    package = entry["name"]
                version = entry.get("version")
                if name == "Pipfile.lock" and isinstance(version, str):
                    version = version.removeprefix("==")
                out.append((package, line or _first_line(lines, raw), _release(version)))
        if out:
            return out
        for number, text in enumerate(lines, 1):
            match = _LOCK_NPM_PATH.match(text)
            if match:
                out.append((match.group(1), number, _version_below(
                    lines, number, _LOCK_JSON_VERSION, lambda t: "}" in t or "{" in t)))
    elif name in {"pnpm-lock.yaml", "Gemfile.lock"}:
        pattern = _LOCK_PNPM if name == "pnpm-lock.yaml" else _LOCK_GEM
        for number, text in enumerate(lines, 1):
            match = pattern.match(text)
            if match:
                out.append((match.group(1), number, _release(match.group(2))))
    elif name == "yarn.lock":
        for number, text in enumerate(lines, 1):
            match = _LOCK_YARN.match(text) or _LOCK_NPM_PATH.match(text)
            if match:
                version = _version_below(lines, number, _LOCK_YARN_VERSION,
                                         lambda t: not t[:1].isspace())
                # Berry's word for a package of the project itself.
                out.append((match.group(1), number,
                            None if version == "0.0.0-use.local" else version))
    elif name in {"Cargo.lock", "poetry.lock"}:
        for number, text in enumerate(lines, 1):
            match = _LOCK_TOML_NAME.match(text)
            if match:
                out.append((match.group(1), number, _version_below(
                    lines, number, _LOCK_TOML_VERSION, lambda t: t.lstrip().startswith("["))))
    elif name == "composer.lock":
        # JSON, with the names under `packages[]` and `packages-dev[]`.
        try:
            data = nesting.loads("\n".join(lines))
        except (ValueError, TypeError):
            return out
        if isinstance(data, dict):
            for key in ("packages", "packages-dev"):
                for entry in data.get(key) or []:
                    package = entry.get("name") if isinstance(entry, dict) else None
                    if not package:
                        continue
                    line = next((n for n, text in enumerate(lines, 1) if package in text), 1)
                    out.append((package, line, _release(entry.get("version"))))
    return out


# Rows 425-428 (W1, 04.11.2026): the .NET and Go lockfiles, each read by its documented
# structure (the sources are quoted in tests/test_lockfiles_dotnet_and_go.py). Their names are
# not fixed: `App.deps.json`, `packages.<project>.lock.json`, and modules.txt only under vendor/.
_PROJECT_LOCK = re.compile(r"^packages(?:\.[^/\\]+)?\.lock\.json$")
_GO_SUM_LINE = re.compile(r"^\s*(\S+)\s+(v\S+?)(/go\.mod)?\s+h\d+:\S+\s*$")
_GO_VENDOR_MODULE = re.compile(r"^#\s+(\S+)\s+(v\S+)(?:\s|$)")


def _lock_kind(path: Path) -> str | None:
    name = path.name
    if name == "go.sum":
        return "go.sum"
    if name == "modules.txt" and path.parent.name == "vendor":
        return "modules.txt"
    if name.endswith(".deps.json") and len(name) > len(".deps.json"):
        return "deps.json"
    if _PROJECT_LOCK.match(name):
        return "packages.lock.json"
    return None


def is_lockfile(path: Path) -> bool:
    """A file read only for the packages it lists, never matched as text."""
    return path.name in _LOCKFILES or _lock_kind(path) is not None


def states_installed(rel_path: str) -> bool:
    """A file that lists the versions installed. go.sum also keeps hashes of versions not used."""
    path = Path(rel_path)
    return path.name != "go.sum" and (
        is_lockfile(path) or path.name.endswith("gradle.lockfile") or path.name in _RESOLVED_NAMES)


def _first_line(lines: list[str], text: str) -> int:
    return next((n for n, line in enumerate(lines, 1) if text in line), 1)


def _packages_from_lock(kind: str, lines: list[str]) -> list[tuple[str, int, str | None]]:
    """(package, line, version) out of a .NET or Go lockfile."""
    out: list[tuple[str, int, str | None]] = []
    if kind == "go.sum":
        for number, text in enumerate(lines, 1):
            match = _GO_SUM_LINE.match(text)
            # A `/go.mod` line hashes the module's go.mod only: the module was consulted while
            # resolving versions, not downloaded (go.dev/ref/mod#go-sum-files).
            if match and not match.group(3):
                out.append((match.group(1), number, match.group(2)))
        return out
    if kind == "modules.txt":
        for number, text in enumerate(lines, 1):
            match = _GO_VENDOR_MODULE.match(text)
            if match:
                out.append((match.group(1), number, match.group(2)))
        return out
    try:
        data = nesting.loads("\n".join(lines))
    except (ValueError, TypeError):
        return out
    if not isinstance(data, dict):
        return out
    if kind == "deps.json":
        for key, entry in (data.get("libraries") or {}).items():
            if not isinstance(entry, dict) or entry.get("type") != "package" or "/" not in key:
                continue
            package, _, version = key.rpartition("/")
            out.append((package, _first_line(lines, f'"{key}"'), version or None))
        return out
    seen: set[tuple[str, str | None]] = set()
    for framework in (data.get("dependencies") or {}).values():
        if not isinstance(framework, dict):
            continue
        for package, entry in framework.items():
            if not isinstance(entry, dict) or entry.get("type") == "Project":
                continue
            version = entry.get("resolved") if isinstance(entry.get("resolved"), str) else None
            if (package, version) in seen:
                continue
            seen.add((package, version))
            out.append((package, _first_line(lines, f'"{package}"'), version))
    return out


# external/Go (24.11.2026): a go.mod line is read by the directive it belongs to (go.dev/ref/mod). A
# line in an `exclude ( ... )` or `replace ( ... )` block has the shape of a requirement and is not
# one; `exclude golang.org/x/crypto v0.1.0` says that version is not to be used.
_GO_MOD_DIRECTIVE = re.compile(r"^\s*(require|replace|exclude|retract|godebug|tool|ignore)\b\s*(\()?")
_GO_REPLACE = re.compile(r"^\s*(?:replace\s+)?([^\s=]+)(?:\s+(v\S+))?\s*=>\s*(\S+(?:\s+v\S+)?)")


def _go_mod_directives(lines: list[str]) -> list[str | None]:
    """The directive each go.mod line is under: `require` for a require line or a line of its
    block, and so on; None for module, go, toolchain, blank and comment lines."""
    out: list[str | None] = []
    block: str | None = None
    for text in lines:
        stripped = text.split("//", 1)[0].strip()
        if block is not None:
            if stripped == ")":
                out.append(None)
                block = None
            else:
                out.append(block if stripped else None)
            continue
        match = _GO_MOD_DIRECTIVE.match(text)
        if match and match.group(2):
            block = match.group(1)
            out.append(None)
        else:
            out.append(match.group(1) if match else None)
    return out


def _go_mod_replacements(lines: list[str]) -> dict[str, tuple[str | None, str]]:
    """module -> (the version replaced, or None for every version; what replaces it)."""
    out: dict[str, tuple[str | None, str]] = {}
    for text, directive in zip(lines, _go_mod_directives(lines)):
        if directive == "replace":
            match = _GO_REPLACE.match(text.split("//", 1)[0])
            if match:
                out[match.group(1)] = (match.group(2), match.group(3))
    return out


def _gradle_without_colon_version(text: str) -> list[tuple[str, str | None, str | None]]:
    """(package, "version" or "version.ref", its value) in the map, catalog and bare notations and
    a lock line."""
    lock = _GRADLE_LOCK.match(text)
    if lock:
        return [(lock.group(1), "version", lock.group(2))]
    return [m.groups() for m in _GRADLE_MAP.finditer(text)] + [
        m.groups() for m in _GRADLE_BARE.finditer(text) if m.group(1) in DEPENDENCY_FAMILIES["maven"]]


_JSON_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
                  "require", "require-dev")
_REPOSITORY = re.compile(r"(?:https?://|ssh://git@|git@)([\w.-]+)[:/]((?:[\w.-]+/)+[\w.-]+?)(?:\.git)?/?")


def _resolved_pins(lines: list[str]) -> list[tuple[str, int, str | None, str | None]]:
    """(package, line, version, `host/owner/repository`) out of SwiftPM's Package.resolved."""
    try:
        data = nesting.loads("\n".join(lines))
    except (ValueError, TypeError):
        return []
    out: list[tuple[str, int, str | None, str | None]] = []
    pins = (data.get("pins") or (data.get("object") or {}).get("pins") or []
            if isinstance(data, dict) else [])
    for pin in pins if isinstance(pins, list) else []:
        package = pin.get("identity") or pin.get("package") if isinstance(pin, dict) else None
        if isinstance(package, str):
            state = pin.get("state")
            where = _REPOSITORY.fullmatch(str(pin.get("location") or pin.get("repositoryURL")))
            out.append((package.lower(), _first_line(lines, f'"{package}"'),
                        _release(state.get("version")) if isinstance(state, dict) else None,
                        f"{where.group(1)}/{where.group(2)}" if where else None))
    return out


def _names_from_manifest(ecosystem: str, name: str, lines: list[str]) -> list[tuple[str, int]]:
    """(package name, line number) pairs, read structurally."""
    out: list[tuple[str, int]] = []
    if name in _LOCKFILES:
        return [(package, number) for package, number, _ in _packages_from_lockfile(name, lines)]
    if ecosystem == "npm" or (ecosystem == "composer" and name == "composer.json"):
        try:
            data = nesting.loads("\n".join(lines))
        except (ValueError, TypeError):
            return []
        if not isinstance(data, dict):
            return []
        for section in _JSON_SECTIONS:
            block = data.get(section)
            if isinstance(block, dict):
                for package in block:
                    line = next((n for n, text in enumerate(lines, 1)
                                 if f'"{package}"' in text), 1)
                    out.append((package, line))
        return out

    if ecosystem == "nuget":
        return [(m.group(1), n) for n, text in enumerate(lines, 1)
                for m in _NUGET_PACKAGE.finditer(text)]
    if ecosystem == "swiftpm":
        return [(package, number) for package, number, _, _ in _resolved_pins(lines)]
    inside_cargo_deps = excluded = False
    # external/Go: only the lines of a require directive are requirements.
    go_directives = _go_mod_directives(lines) if ecosystem == "go" and name == "go.mod" else None
    for number, text in enumerate(lines, 1):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ecosystem == "go":
            if go_directives is not None and go_directives[number - 1] != "require":
                continue
            match = _GO_REQUIRE.match(text)
            if match:
                out.append((match.group(1), number))
        elif ecosystem == "pypi" and name == "requirements.txt":
            if stripped.startswith("-"):
                continue
            match = _PY_REQUIREMENT.match(text)
            if match:
                out.append((match.group(1), number))
        elif ecosystem == "cargo":
            if stripped.startswith("["):
                inside_cargo_deps = "dependencies" in stripped
                continue
            if inside_cargo_deps:
                match = _CARGO_DEP.match(text)
                if match:
                    out.append((match.group(1), number))
        elif ecosystem == "maven":
            pattern = _MAVEN_ARTIFACT if name == "pom.xml" else _GRADLE_DEP
            excluded = excluded or "<exclusion>" in text      # an artifact left out of the build
            for match in pattern.finditer(text) if not excluded else ():
                out.append((match.group(1), number))
            excluded = excluded and "</exclusion>" not in text
            if name != "pom.xml":
                out += [(package, number) for package, _, _ in _gradle_without_colon_version(text)]
        elif ecosystem == "cocoapods":
            match = _PODSPEC_DEP.match(text)
            if match:
                out.append((match.group(1), number))
        elif ecosystem == "rubygems":
            match = (_GEMSPEC_DEP if name.endswith(".gemspec") else _GEM).match(text)
            if match:
                out.append((match.group(1), number))
    return out


# pyproject.toml and Pipfile (ZA-OPRAVYANE rows 125, 149): read by their tables, line by
# line, so that each package keeps its line (tomllib gives none, and is 3.11+). PEP 621
# `[project] dependencies`, `[project.optional-dependencies]`, PEP 735 `[dependency-groups]`
# (arrays of PEP 508 strings); Poetry's `[tool.poetry.dependencies]`, its dev and group
# tables, and Pipfile's `[packages]`/`[dev-packages]` (`name = "spec"` or an inline table
# with `version`). What a package asks for is kept as written: a range is a request.
_TOML_TABLE = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")
_TOML_ARRAY_KEY = re.compile(r"^\s*([A-Za-z0-9_.\"'-]+)\s*=\s*\[")
_TOML_KEY_VALUE = re.compile(r"""^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=\s*(.+?)\s*$""")
_TOML_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')
_PEP508 = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)")
_INLINE_VERSION = re.compile(r"""\bversion\s*=\s*["']([^"']*)["']""")
_KEY_VALUE_TABLES = re.compile(
    r"^(?:tool\.poetry\.(?:dev-)?dependencies|tool\.poetry\.group\.[^.]+\.dependencies|"
    r"packages|dev-packages)$")


def _without_comment(text: str) -> str:
    strings = [m.span() for m in _TOML_STRING.finditer(text)]
    for i, char in enumerate(text):
        if char == "#" and not any(s <= i < e for s, e in strings):
            return text[:i]
    return text


def _requested(spec: str) -> str | None:
    spec = spec.strip()
    return None if spec in {"", "*"} else spec


def _pep_requests(name: str, lines: list[str]) -> list[tuple[str, int, str | None]]:
    """(package, line, what it asks for) from a pyproject.toml or a Pipfile."""
    out: list[tuple[str, int, str | None]] = []
    table, in_array = "", False
    for number, text in enumerate(lines, 1):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        header = _TOML_TABLE.match(text) if not in_array else None
        if header:
            table = header.group(1).strip()
            continue
        if not in_array and name == "pyproject.toml":
            key = _TOML_ARRAY_KEY.match(text)
            if key and ((table == "project" and key.group(1) == "dependencies")
                        or table in {"project.optional-dependencies", "dependency-groups"}):
                in_array = True
                text = text[key.end():]
        if in_array:
            code = _without_comment(text)
            for match in _TOML_STRING.finditer(code):
                requirement = _PEP508.match(match.group(1) or match.group(2) or "")
                if requirement:
                    out.append((requirement.group(1), number, _requested(requirement.group(2))))
            if "]" in _TOML_STRING.sub("", code):
                in_array = False
            continue
        if _KEY_VALUE_TABLES.match(table):
            pair = _TOML_KEY_VALUE.match(text)
            if not pair or pair.group(1) in {"python", "python_version", "python_full_version"}:
                continue
            value = pair.group(2)
            if value.startswith("{"):
                version = _INLINE_VERSION.search(value)
                out.append((pair.group(1), number, _requested(version.group(1)) if version else None))
            else:
                string = _TOML_STRING.match(value)
                out.append((pair.group(1), number,
                            _requested((string.group(1) or string.group(2) or "")) if string else None))
    return out


def _requirement_request(text: str) -> str | None:
    """What a requirements-file line asks for, as written, without its marker or options."""
    # `cryptography==44.0.0 \\` and its hashes on the next lines.
    requirement = _PEP508.match(re.split(r"\s--|\s#", text, 1)[0].rstrip().removesuffix("\\"))
    return _requested(requirement.group(2)) if requirement else None


# setuptools (Dependencies Management; Configuring setuptools using setup.cfg files):
# setup.cfg `[options] install_requires` and `[options.extras_require]`, a PEP 508 string per
# line (on the key's line or the indented lines below it), and setup.py's
# `install_requires=[...]` and `extras_require={"extra": [...]}`, as string literals.
_CFG_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_CFG_KEY = re.compile(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*)$")


def _setuptools_requests(name: str, lines: list[str]) -> list[tuple[str, int, str | None]]:
    out: list[tuple[str, int, str | None]] = []

    def add(spec: str, number: int) -> None:
        requirement = _PEP508.match(spec)
        if requirement:
            out.append((requirement.group(1), number, _requested(requirement.group(2))))

    if name == "setup.cfg":
        section, key = "", None
        for number, text in enumerate(lines, 1):
            if not text.strip() or text.lstrip().startswith(("#", ";")):
                continue
            header = _CFG_SECTION.match(text)
            if header:
                section, key = header.group(1).strip(), None
                continue
            value = text
            if not text[:1].isspace():
                pair = _CFG_KEY.match(text)
                key, value = (pair.group(1), pair.group(2)) if pair else (None, "")
            if value.strip() and (section == "options.extras_require"
                                  or (section == "options" and key == "install_requires")):
                add(value.strip(), number)
        return out
    return _setup_py_requests(lines)


_SETUP_NAMES = {"install_requires", "extras_require"}
# setup.py is read by one pass of a regular lexer and an explicit stack, not by `ast`: on
# CPython 3.10 `ast.parse` segfaults (exit 139, the whole scan dies) on `x = a+a+...` with
# 150 000 terms, and no size cap in front of it is safe for every stack size (third review of
# 0.50.0, 18.11). Nothing here recurses, and each character is matched once: an unterminated
# string ends at its line (a triple-quoted one at the end of the file). A file Python cannot
# parse -- Python 2, a syntax error -- is read like any other.
_PY_TOKEN = re.compile(
    r"[ \t\f]*(?:(?P<c>#[^\r\n]*)"
    r"|(?P<s>(?P<p>[rRbBuUfF]{1,2})?(?:'''(?:[^'\\]|\\[\s\S]|\\\Z|'(?!''))*(?:'''|\Z)"
    r'|"""(?:[^"\\]|\\[\s\S]|\\\Z|"(?!""))*(?:"""|\Z)'
    r"|'(?:[^'\\\r\n]|\\[\s\S]|\\\Z)*(?:'|(?=[\r\n])|\Z)"
    r'|"(?:[^"\\\r\n]|\\[\s\S]|\\\Z)*(?:"|(?=[\r\n])|\Z)))'
    r"|(?P<n>\w+)|(?P<l>\r?\n|\r)|\\\r?\n"
    r"|(?P<o>\*\*=?|//=?|>>=?|<<=?|:=|->|[-+*/%@&|^<>!=]=|[^\s\w])|\s|\Z)")
_PY_KEYWORDS = frozenset(keyword.kwlist) - {"None", "True", "False"}
# Anything else an element of the value does -- `%`, `.`, `and`, a comparison, a comprehension,
# `*` -- means its value is not the literal written, and its strings are not read.
_SETUP_KEEPS = {"+", ",", ":", "[", "]", "(", ")", "{", "}"}


def _setup_py_requests(lines: list[str]) -> list[tuple[str, int, str | None]]:
    """setup.py read token by token, so a list ends where Python ends it and a `#` in a string
    is not a comment (second review of 0.50.0, 18.11). The value of `install_requires=` or
    `extras_require=` (a keyword or an assignment): literal lists, `+` of them, `(...)` around
    them, both branches of `A if C else B`, the values of a dict, a string, an f-string's
    leading literal name. A variable, a
    call, a tuple, a set and an element that computes something are skipped, not guessed."""
    text = "\n".join(lines).lstrip("\ufeff")
    if "install_requires" not in text and "extras_require" not in text:
        return []
    found: list[tuple[str, int, str | None]] = []
    # The value being read, innermost bracket last: each frame is a dict with `opener`, `kept`
    # (strings of finished elements), `element` (strings of the element being read),
    # `spoilt` (that element computes something), `keyed` (it follows a dict key's `:`),
    # `tuple` (a `,` in a `(`) and `call` (a call's or subscript's brackets: never read).
    value: list[dict[str, Any]] | None = None
    run: list[tuple[str, str, int]] = []  # adjacent string literals: (prefix, token, line)
    line, depth, excess, previous, before = 1, 0, 0, "", ""
    tail = 0  # strings the operand just ended put into the element

    def new_frame(opener: str, call: bool) -> dict[str, Any]:
        return {"opener": opener, "kept": [], "element": [], "spoilt": False, "keyed": False,
                "tuple": False, "call": call, "cond": False}

    def end_element(frame: dict[str, Any]) -> None:
        if run:
            frame["element"].append(list(run))
            run.clear()
        if not frame["spoilt"] and (frame["opener"] != "{" or frame["keyed"]):
            frame["kept"].extend(frame["element"])
        frame["element"], frame["spoilt"], frame["keyed"], frame["cond"] = [], False, False, False

    def operand_ended() -> bool:
        return previous in {")", "]", "}", "'"} or (
            previous[:1].isalnum() or previous[:1] == "_") and previous not in _PY_KEYWORDS

    for match in _PY_TOKEN.finditer(text):
        kind = match.lastgroup
        if kind == "p":
            kind = "s"
        at = line
        line += match.group(0).count("\n")
        if kind is None or kind == "c":
            continue
        word = match.group(kind)
        if value is not None and len(value) == 1 and (
                kind == "l" and depth == 0
                or (kind == "n" and word not in _PY_KEYWORDS or kind == "s" and previous != "'")
                and operand_ended()):
            # The statement ended, or two operands meet with no operator between them: what
            # follows is not this value (a syntax error, or Python 2, ends the value there).
            end_element(value[0])
            found += _setup_rows(value[0]["kept"])
            value = None
        if kind == "l":
            # Inside brackets Python joins the lines: what was just read stays, so a subscript
            # on the next line is one (row 533, N7: `["requests", "paramiko"]` / `[:1]`).
            if depth == 0:
                previous = before = ""
                tail = 0
            continue
        if value is None:
            if kind == "o" and word in "([{":
                depth += 1
            elif kind == "o" and word in ")]}":
                depth = max(depth - 1, 0)
            elif kind == "o" and word == "=" and previous in _SETUP_NAMES and before != ".":
                value = [new_frame("=", False)]
                tail = 0
            previous, before = (word if kind != "s" else "'"), previous
            continue
        frame = value[-1]
        next_tail = 0
        if kind == "s":
            if not frame["cond"]:
                run.append((match.group("p") or "", word[len(match.group("p") or ""):], at))
            previous, before = "'", previous
            continue
        if run:
            frame["element"].append(list(run))
            run.clear()
            tail = 1
        if kind == "o" and word in "([{":
            depth += 1
            if tail and previous in {")", "]", "}", "'"}:
                # A subscript of a literal computes it: its strings are dropped, the `+`
                # operands beside it stay (fourth review of 0.50.0, 18.11:
                # `["requests", "paramiko"][:1]` gave paramiko).
                del frame["element"][-tail:]
            if len(value) < 200:
                value.append(new_frame(word, operand_ended() or frame["cond"]))
            else:
                # Deeper brackets are read into the 200th frame, so memory stays bounded.
                excess += 1
        elif kind == "o" and word in ")]}" and excess:
            depth, excess = max(depth - 1, 0), excess - 1
        elif kind == "o" and word in ")]}" or kind == "o" and word in ",;" and len(value) == 1:
            if word in ")]}":
                depth = max(depth - 1, 0)
            end_element(frame)
            if len(value) == 1:
                found += _setup_rows(frame["kept"])
                value = None
            else:
                value.pop()
                if not frame["call"] and not frame["tuple"]:
                    value[-1]["element"].extend(frame["kept"])
                    next_tail = len(frame["kept"])
        elif kind == "o" and word == ",":
            end_element(frame)
            frame["tuple"] = frame["opener"] == "("
        elif kind == "o" and word == ":" and frame["opener"] == "{" and not frame["keyed"]:
            # Only the key's `:`; a later one (`lambda:`) keeps the element spoilt.
            frame["element"], frame["spoilt"], frame["keyed"] = [], False, True
        elif kind == "n" and word == "if" and not frame["cond"]:
            # `A if C else B`: both branches are read (either may be what is installed), the
            # condition is not.
            frame["cond"] = True
        elif kind == "n" and word == "else" and frame["cond"]:
            frame["cond"] = False
        elif frame["cond"]:
            pass
        elif kind == "n" and word in _PY_KEYWORDS or kind == "o" and word not in _SETUP_KEEPS:
            frame["spoilt"] = True
        previous, before, tail = word, previous, next_tail
    if value is not None:
        end_element(value[0])
        found += _setup_rows(value[0]["kept"])
    return found


def _setup_rows(strings: list[list[tuple[str, str, int]]]) -> list[tuple[str, int, str | None]]:
    """The rows of a value's string literals, adjacent literals joined as Python joins them.
    A bytes literal, and one that is not a complete literal, is not a requirement."""
    out = []
    for parts in strings:
        written: str | None = ""
        formatted = False
        for prefix, token, _ in parts:
            quote = token[:3] if token[:3] in ('"""', "'''") else token[:1]
            if ("b" in prefix.lower() or len(token) < 2 * len(quote)
                    or not token.endswith(quote)):
                written = None
                break
            if "f" in prefix.lower() or "r" in prefix.lower() or "\\" not in token:
                written += token[len(quote):-len(quote)]
                formatted = formatted or "f" in prefix.lower()
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    written += ast.literal_eval(prefix + token)
            except (SyntaxError, ValueError, MemoryError):
                written = None
                break
        if written is None:
            continue
        # setuptools reads a string a line at a time: blank and `#` lines dropped, a ` #`
        # comment cut (third review of 0.50.0, 18.11: "cryptography\nparamiko" was one row).
        # A line's number is its own when the literal's lines are the file's lines.
        own = len(parts) == 1 and parts[0][1].count("\n") == written.count("\n")
        for offset, text in enumerate(written.splitlines()):
            text = text.partition(" #")[0].strip()
            if not text or text.startswith("#"):
                continue
            number = parts[0][2] + (offset if own else 0)
            braced = formatted and "{" in text  # `f"pyopenssl"` is a plain literal
            head = text.split("{", 1)[0] if braced else text
            requirement = _PEP508.match(head)
            if braced:
                # `f"acme>={version}"`: the name is literal when the literal goes on past it.
                if requirement and requirement.end(1) < len(head):
                    out.append((requirement.group(1), number,
                                _requested(_PEP508.match(text).group(2))))
            elif requirement:
                out.append((requirement.group(1), number, _requested(requirement.group(2))))
    return out


# A version pinned to one release, which is the only version a manifest states as a
# fact: `cryptography==44.0.0` in requirements.txt, `github.com/x/y v1.2.3` in go.mod.
# A range (`>=42`) is a request, not a version, and yields nothing. pyproject.toml,
# Pipfile and the lockfiles are not read for this.
# pip's per-requirement options may follow the pin ("--config-settings --hash (for
# Hash-checking Mode )", requirements file format).
_PY_PIN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*"
    r"([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:[;#\\]|--|$)")
_GO_PIN = re.compile(r"^\s*(?:require\s+)?([a-z0-9][\w./-]*\.[a-z]{2,}/[\w./-]+)\s+(v[\w.+-]+)")


_BARE_VERSION = re.compile(r"^(\d[A-Za-z0-9.+!_-]*)$")
_EXACT_REQUEST = re.compile(r"^===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*$")


def pinned_versions(path: Path, lines: list[str]) -> list[tuple[str, str, str, int]]:
    """(ecosystem, package, version, line) for each package pinned to one version."""
    if path.name == "requirements.txt":
        ecosystem, pattern = "pypi", _PY_PIN
    elif path.name == "go.mod":
        ecosystem, pattern = "go", _GO_PIN
    else:
        return []
    out = []
    # external/Go: a version in an exclude or replace line is not the one required.
    go_directives = _go_mod_directives(lines) if path.name == "go.mod" else None
    for number, text in enumerate(lines, 1):
        if text.strip().startswith(("#", "//", "-")):
            continue
        if go_directives is not None and go_directives[number - 1] != "require":
            continue
        match = pattern.match(text)
        if match:
            out.append((ecosystem, match.group(1), match.group(2), number))
    return out


# --- crypto libraries a Dockerfile installs from the system package manager (row 223) ------
#
# `apt-get install -y openssl=3.0.15-1~deb12u1 libssl3=...` was read and gave nothing: the
# system OpenSSL was not in the inventory. The families are the ones the table above gives the
# same library's bindings (`openssl` in cargo, `libsodium-wrappers` in npm).
_OS_INSTALL = re.compile(r"\b(?:(apt-get|apt)\s+(?:-\S+\s+)*install|(apk)\s+(?:-\S+\s+)*add|"
                         r"(dnf|yum|microdnf)\s+(?:-\S+\s+)*install)\b(?P<rest>[^&;|]*)")
_OS_ECOSYSTEM = {"apt-get": "deb", "apt": "deb", "apk": "apk", "dnf": "rpm", "yum": "rpm",
                 "microdnf": "rpm"}
_OS_CRYPTO_PACKAGES: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile(r"(?:openssl|openssl-libs|openssl-dev(?:el)?|libssl[\d.]*(?:-dev)?|libcrypto[\d.]*)"),
     ("RSA", "ECDSA")),
    (re.compile(r"(?:gnutls|gnutls-utils|libgnutls[\w.-]*)"), ("RSA", "ECDSA")),
    (re.compile(r"(?:nss|libnss3(?:-dev)?)"), ("RSA", "ECDSA")),
    (re.compile(r"(?:libsodium[\w.-]*)"), ("EdDSA", "X25519")),
)


def os_packages(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Crypto libraries a Dockerfile's `RUN` installs, as declared dependencies."""
    out: list[dict[str, Any]] = []
    # A list continued with `\` on the next lines: (line, text, tool) still to read.
    carry: tuple[str, str] | None = None
    for number, text in enumerate(lines, 1):
        if text.lstrip().startswith("#"):
            continue
        spans: list[tuple[str, str, bool]] = []
        if carry is not None:
            rest = re.split(r"&&|;|\|", text, maxsplit=1)
            spans.append((carry[0], rest[0], len(rest) == 1))
        for match in _OS_INSTALL.finditer(text):
            tool = match.group(1) or match.group(2) or match.group(3)
            ended = text[match.end():].lstrip().startswith(("&", ";", "|"))
            spans.append((tool, match.group("rest"), not ended))
        carry = None
        for tool, rest, open_end in spans:
            if open_end and text.rstrip().endswith("\\"):
                carry = (tool, "")
            ecosystem = _OS_ECOSYSTEM[tool]
            for token in rest.replace("\\", " ").split():
                if token.startswith("-"):
                    continue
                name, _, version = token.partition("=")
                families = next((f for pattern, f in _OS_CRYPTO_PACKAGES
                                 if pattern.fullmatch(name)), None)
                if not families:
                    continue
                item = {"path": rel_path, "line": number, "package": name,
                        "ecosystem": ecosystem, "families": list(families),
                        "basis": "os_package",
                        "description": (f"{name} is installed by {tool} here; it implements "
                                        f"{', '.join(families)}. Declared, not observed: "
                                        f"nothing here says a line of code calls it.")}
                if version and ecosystem in {"deb", "apk"}:
                    item["version"] = version
                out.append(item)
    return out


def _suffix_ecosystem(path: Path) -> str | None:
    if path.name.endswith((".gradle.kts", ".versions.toml")):   # a version catalog (row 1015)
        return "maven"
    return _SUFFIX_ECOSYSTEMS.get(pathname.suffix(path))


def is_manifest(path: Path) -> bool:
    return (path.name in MANIFEST_FILENAMES or _lock_kind(path) is not None
            or path.name in _NUGET_FILENAMES
            or pathname.suffix(path) in _NUGET_SUFFIXES
            or path.name in _RESOLVED_NAMES or _suffix_ecosystem(path) is not None)


def _ecosystem_of(path: Path) -> str | None:
    kind = _lock_kind(path)
    if kind is not None:
        return "go" if kind in ("go.sum", "modules.txt") else "nuget"
    if path.name in _NUGET_FILENAMES or pathname.suffix(path) in _NUGET_SUFFIXES:
        return "nuget"
    return (MANIFEST_FILENAMES.get(path.name) or _RESOLVED_NAMES.get(path.name)
            or _suffix_ecosystem(path))


# Row 779: what a pom.xml, a Gradle build or a package.json asks for, by (package, line). A
# literal version is `==` (so the row's `version`); a property or a range stays a request.
_POM_VERSION = re.compile(r"<version>\s*([^<\s]+)\s*</version>")
_GRADLE_COORDINATE = re.compile(r"""['"][\w.-]+:([\w.-]+):([^'"@:\s]+)""")
_LITERAL_VERSION = re.compile(r"\d(?:[\w.+-]*[\w-])?")       # Gradle's `1.+` is a range
# One exact version, by each tool's own rule. npm (node-semver, "X-Ranges"): "a partial version range is
# treated as an X-Range", so all three numbers. Cargo ("Comparison requirements"): `=1.2.3`, while a bare
# `1.2.3` is a caret range. Composer ("Exact Version Constraint") and RubyGems, whose rule CocoaPods
# follows: a bare version. Maven and NuGet ("Version ranges"): `[1.0]`; a bare one in a NuGet project
# is "minimum version, inclusive".
_EXACT = {
    "npm": re.compile(r"=?\s*v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)"),
    "cargo": re.compile(r"=\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)"),
    "composer": re.compile(r"={0,2}\s*(v?\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.]+)?)"),
    "ruby": re.compile(r"(?:=\s*)?(\d+(?:\.[0-9A-Za-z]+)*)"),
    "bracket": re.compile(r"\[\s*(\d[\w.+-]*)\s*\]"),
}
_CARGO_REQUEST = re.compile(r"""^\s*([A-Za-z0-9][\w-]*)\s*=\s*(?:\{.*?\bversion\s*=\s*)?"([^"]*)\"""")
_RUBY_REQUEST = re.compile(r"""\s*,\s*\[?\s*['"]\s*((?:[=<>~!]+\s*)?\d[^'"]*?)\s*['"](?:\.freeze)?""")
# What may follow the name before the requirements: `.freeze`, a subspec's `/Core'`.
_RUBY_NAME_END = re.compile(r"""(?:/?[^'",]*['"])?(?:\.freeze)?""")
_NUGET_NEXT = re.compile(r"</?Package")
_NUGET_VERSION = re.compile(r"""\s[Vv]ersion\s*=\s*["']([^"']+)["']|<Version>\s*([^<\s]+)\s*</Version>""")


def _as_request(value: str, rule: re.Pattern[str] | None = None) -> str:
    if rule is not None:
        exact = rule.fullmatch(value.strip())
        return f"=={exact.group(1)}" if exact else value
    return f"=={value}" if _LITERAL_VERSION.fullmatch(value) else value


def _json_requests(ecosystem: str, lines: list[str]) -> list[tuple[str, int, str | None]]:
    """(package, line, what it asks for) of a package.json or a composer.json."""
    try:
        data = nesting.loads("\n".join(lines))
    except (ValueError, TypeError):
        return []
    out: list[tuple[str, int, str | None]] = []
    for section in _JSON_SECTIONS if isinstance(data, dict) else ():
        block = data.get(section)
        for package, value in block.items() if isinstance(block, dict) else ():
            value = value if isinstance(value, str) else ""
            line = next((n for n, text in enumerate(lines, 1)
                         if f'"{package}"' in text and f'"{value}"' in text),
                        _first_line(lines, f'"{package}"'))
            out.append((package, line, _as_request(value, _EXACT[ecosystem]) if value else None))
    return out


def _manifest_requests(name: str, lines: list[str]) -> dict[tuple[str, int], str]:
    out: dict[tuple[str, int], str] = {}
    if name == "pom.xml":
        for number, text in enumerate(lines, 1):
            artifact = _MAVEN_ARTIFACT.search(text)
            if not artifact:
                continue
            for later in lines[number - 1:number + 6]:
                version = _POM_VERSION.search(later)
                if version:
                    out[(artifact.group(1), number)] = _as_request(
                        version.group(1), _EXACT["bracket"] if "[" in version.group(1) else None)
                    break
                if "</dependency>" in later or "</plugin>" in later or "</parent>" in later:
                    break
    elif name.endswith((".gradle", ".gradle.kts", ".versions.toml", "gradle.lockfile")):
        versions = {}
        if name.endswith(".versions.toml"):
            versions = {m.group(1): m.group(2) for m in map(_CATALOG_VERSION.match, lines) if m}
        for number, text in enumerate(lines, 1):
            for m in _GRADLE_COORDINATE.finditer(text):
                # `1.2.3!!` is Gradle's short form of `strictly`.
                out[(m.group(1), number)] = _as_request(m.group(2).removesuffix("!!"))
            for package, key, value in _gradle_without_colon_version(text):
                value = versions.get(value or "") if key == "version.ref" else value
                if value:
                    # A line of a lockfile names the version resolved, a number or not (`r09`).
                    out[(package, number)] = (f"=={value}" if name.endswith("gradle.lockfile")
                                              else _as_request(value))
    elif name == "Cargo.toml":
        for number, text in enumerate(lines, 1):
            m = _CARGO_REQUEST.match(text)
            if m and _requested(m.group(2)):
                out[(m.group(1), number)] = _as_request(m.group(2), _EXACT["cargo"])
    elif name == "Gemfile" or name.endswith((".gemspec", ".podspec")):
        pattern = _GEM if name == "Gemfile" else _GEMSPEC_DEP if name.endswith(
            ".gemspec") else _PODSPEC_DEP
        for number, text in enumerate(lines, 1):
            m = pattern.match(text)
            if not m:
                continue
            rest, asked = text[m.end():], []
            rest = rest[_RUBY_NAME_END.match(rest).end():]
            while (one := _RUBY_REQUEST.match(rest)):
                asked.append(one.group(1))
                rest = rest[one.end():]
            if asked:
                out[(m.group(1), number)] = (_as_request(asked[0], _EXACT["ruby"])
                                             if len(asked) == 1 else ", ".join(asked))
    elif name in _NUGET_FILENAMES or pathname.suffix(Path(name)) in _NUGET_SUFFIXES:
        for number, text in enumerate(lines, 1):
            for m in _NUGET_PACKAGE.finditer(text):
                tag = text[m.start():].split(">", 1)[0]
                version = _NUGET_VERSION.search(tag)
                if version is None and not tag.endswith("/"):
                    below = "\n".join([text[m.end():], *lines[number:number + 5]])
                    version = _NUGET_VERSION.search(_NUGET_NEXT.split(below, maxsplit=1)[0])
                if version:
                    asked_for = version.group(1) or version.group(2)
                    out[(m.group(1), number)] = _as_request(
                        asked_for, None if name == "packages.config" else _EXACT["bracket"])
    return out


# --- what a package is called outside its ecosystem: the package URL ---------------------------
#
# package-url/purl-spec, types/*-definition.json at 08c6a3bb. npm: "The npm scope @ sign prefix is
# always percent encoded"; pypi: lower case, "Replace runs of consecutive dash '-', underscore '_', or
# dot '.' characters with a single dash '-'"; golang and composer: lower case; maven: "The group id is
# the namespace", required; swift: "The namespace is source host and user/organization and is
# required". Without the part a type requires there is no package URL. `deb`, `apk` and `rpm` need the
# distribution, which a Dockerfile's install line does not name.
_PURL_TYPES = {"npm": "npm", "pypi": "pypi", "go": "golang", "cargo": "cargo", "maven": "maven",
               "rubygems": "gem", "composer": "composer", "nuget": "nuget", "cocoapods": "cocoapods",
               "swiftpm": "swift"}
_POM_BLOCK = re.compile(r"</?(?:dependency|plugin|parent|exclusion|project)\b[^>]*>")
_POM_GROUP = re.compile(r"<groupId>\s*([\w.-]+)\s*</groupId>")
_GRADLE_GROUP = re.compile(r"""(?:['"]|^)([\w.-]+):([\w.-]+)(?=[:'"@])|"""
                           r"""\bgroup\s*[:=]\s*['"]([\w.-]+)['"]\s*,\s*name\s*[:=]\s*['"]([\w.-]+)['"]""")


def _percent_encoded(text: str, safe: str) -> str:
    """Letters, digits, `_.-~` and `safe` stay (not urllib: this package imports nothing of it)."""
    return "".join(chr(b) if chr(b).isascii() and (chr(b).isalnum() or chr(b) in "_.-~" + safe)
                   else f"%{b:02X}" for b in text.encode("utf-8"))


def purl(row: dict[str, Any]) -> str | None:
    """The package URL of a dependency row that has a version. What a go.mod's replace directive puts
    in the module's place is another module, so that row has none."""
    ecosystem, package, version = row["ecosystem"], row["package"], row.get("version")
    if ecosystem not in _PURL_TYPES or not version or row.get("replaced_by"):
        return None
    path: str | None = package
    if ecosystem in ("maven", "swiftpm"):
        path = row.get("coordinate")
    elif ecosystem == "pypi":
        path = re.sub(r"[-_.]+", "-", package).lower()
    elif ecosystem in ("go", "composer"):
        path = package.lower()
    if not path:
        return None
    # "/" parts the segments; "@" and "+" are encoded, ":" is not (purl-specification, "Rules for each
    # purl component").
    return f"pkg:{_PURL_TYPES[ecosystem]}/{_percent_encoded(path, '/')}@{_percent_encoded(version, ':')}"


def _maven_coordinates(name: str, lines: list[str]) -> dict[tuple[str, int], str]:
    """(artifact, line) -> `group/artifact`, where the same block or notation states the group."""
    out: dict[tuple[str, int], str] = {}
    if name != "pom.xml":
        for number, text in enumerate(lines, 1):
            for m in _GRADLE_GROUP.finditer(text):
                group, artifact = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                out[(artifact, number)] = f"{group}/{artifact}"
        return out
    for number, text in enumerate(lines, 1):
        for artifact in _MAVEN_ARTIFACT.finditer(text):
            above = _POM_BLOCK.split("\n".join([*lines[max(0, number - 7):number - 1],
                                               text[:artifact.start()]]))[-1]
            below = _POM_BLOCK.split("\n".join([text[artifact.end():], *lines[number:number + 6]]))[0]
            group_id = _POM_GROUP.search(above) or _POM_GROUP.search(below)
            if group_id:
                out[(artifact.group(1), number)] = f"{group_id.group(1)}/{artifact.group(1)}"
    return out


def scan_manifest(path: Path, rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Dependencies that carry classical cryptography, as declared assets."""
    ecosystem = _ecosystem_of(path)
    if ecosystem is None:
        return []
    table = DEPENDENCY_FAMILIES.get(ecosystem, {})
    findings: list[dict[str, Any]] = []
    kind = _lock_kind(path)
    # (package, line, what is asked for, the version a lockfile states)
    named: list[tuple[str, int, str | None, str | None]]
    coordinates = _maven_coordinates(path.name, lines) if ecosystem == "maven" else {}
    if kind is not None or path.name in _LOCKFILES:
        named = [(package, number, None, version) for package, number, version in (
            _packages_from_lock(kind, lines) if kind is not None
            else _packages_from_lockfile(path.name, lines))]
    elif ecosystem == "swiftpm":
        pins = _resolved_pins(lines)
        named = [(package, number, None, version) for package, number, version, _ in pins]
        coordinates = {(package, number): where for package, number, _, where in pins if where}
    else:
        if path.name in {"pyproject.toml", "Pipfile"}:
            requests = _pep_requests(path.name, lines)
        elif path.name in {"setup.cfg", "setup.py"}:
            requests = _setuptools_requests(path.name, lines)
        elif path.name == "requirements.txt":
            requests = [(package, number, _requirement_request(lines[number - 1]))
                        for package, number in _names_from_manifest(ecosystem, path.name, lines)]
        elif path.name in {"package.json", "composer.json"}:
            requests = _json_requests(ecosystem, lines)
        else:
            asked = _manifest_requests(path.name, lines)
            requests = [(package, number, asked.get((package, number))) for package, number
                        in _names_from_manifest(ecosystem, path.name, lines)]
        named = [(*request, None) for request in requests]
    # The one version a manifest pins (ZA-OPRAVYANE row 165): requirements.txt and go.mod by
    # pinned_versions, and a pyproject/Pipfile request that is a single `==` (below).
    pinned = {(package.lower(), number): version
              for _, package, version, number in pinned_versions(path, lines)}
    replacements = _go_mod_replacements(lines) if path.name == "go.mod" else {}
    for package, number, requested, locked in named:
        families = table.get(package)
        if families is None and ecosystem in ("pypi", "nuget"):
            # NuGet ids are case-insensitive; a lockfile spells them as restored.
            families = table.get(package.lower()) or next(
                (f for key, f in table.items() if key.lower() == package.lower()), None)
        if not families:
            continue
        item = {
            "path": rel_path,
            "line": number,
            "package": package,
            "ecosystem": ecosystem,
            "families": list(families),
            # The distinction the whole bucket exists for.
            "basis": "declared_dependency",
            "description": (f"{package} is declared in {path.name}; it implements "
                            f"{', '.join(families)}. Declared, not observed: nothing "
                            f"here says a line of code calls it."),
        }
        # What the manifest asks for, as written: `>=47.0.0` is a request, not a version.
        if requested:
            item["requested"] = requested
        exact = _EXACT_REQUEST.match(requested or "") or (
            # Poetry: "`1.2.3` is an example of an exact version specification". In a PEP 508 string
            # a version never stands without an operator.
            _BARE_VERSION.match(requested or "") if path.name == "pyproject.toml" else None)
        version = (pinned.get((package.lower(), number)) or locked
                   or (exact.group(1) if exact else None))
        if version:
            item["version"] = version
        # external/Go: a replace directive swaps the module's code for another module or a
        # directory (go.dev/ref/mod: "replace golang.org/x/net v1.2.3 => example.com/fork/net
        # v1.4.5"); the row says what replaces it, for every version or for the one required.
        if replacements and package in replacements:
            replaced, target = replacements[package]
            if replaced is None or replaced == item.get("version"):
                item["replaced_by"] = target
        # The part of the package's name its own field does not hold, for the package URL.
        if (package, number) in coordinates:
            item["coordinate"] = coordinates[(package, number)]
        findings.append(item)
    return findings


# --- a declaration joined to the code that imports it (ZA-OPRAVYANE row 157) --------------
#
# Caleb Montour / Magpie: `paramiko` in requirements.txt read "declared, not observed" while
# client.py called `paramiko.SSHClient().connect`. An import is not a call of any algorithm,
# so the row stays a declaration; it says where the package is imported. The import names a
# PyPI distribution gives itself where they differ from its name; npm imports by its name.
_PY_IMPORT_NAMES = {"pycryptodome": "Crypto", "pycryptodomex": "Cryptodome",
                    "pyopenssl": "OpenSSL", "pyjwt": "jwt", "python-jose": "jose",
                    "pynacl": "nacl", "tink": "tink"}
_PY_IMPORT = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w]*)[\w.]*\s+import\b|"
                        r"import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))")
_JS_IMPORT = re.compile(r"""(?:\brequire\s*\(\s*|\bfrom\s+|^\s*import\s+)['"]((?:@[^/'"]+/)?[^/'"]+)""")
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts")
# Manifests that state what was asked for; a lockfile lists every transitive package, which
# is not a list of what the project chose.
_REQUESTED_MANIFESTS = {"requirements.txt", "pyproject.toml", "Pipfile", "package.json",
                        "pom.xml", "build.gradle", "build.gradle.kts"}  # Maven, Gradle: row 779


def _py_module(package: str) -> str:
    return _PY_IMPORT_NAMES.get(package.lower(), package.lower().replace("-", "_"))


def join_imports(root: Path, files_read: list[str], dependencies: list[dict[str, Any]]) -> None:
    """Each pypi/npm dependency row gets `imported_in` (path:line, the first ten) where a file
    read imports it, and its description says so. Nothing else on the row changes."""
    wanted = {"pypi": {_py_module(d["package"]) for d in dependencies if d["ecosystem"] == "pypi"},
              "npm": {d["package"] for d in dependencies if d["ecosystem"] == "npm"}}
    if not wanted["pypi"] and not wanted["npm"]:
        return
    seen: dict[tuple[str, str], list[str]] = {}
    for rel in files_read:
        ecosystem = ("pypi" if rel.endswith(".py") else
                     "npm" if rel.endswith(_JS_SUFFIXES) else None)
        if ecosystem is None or not wanted[ecosystem]:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if ecosystem == "pypi":
                m = _PY_IMPORT.match(line)
                names = ([m.group(1)] if m and m.group(1) else
                         [n.strip().split(".")[0] for n in m.group(2).split(",")] if m else [])
            else:
                names = [m.group(1) for m in _JS_IMPORT.finditer(line)]
            for name in names:
                if name in wanted[ecosystem]:
                    seen.setdefault((ecosystem, name), []).append(f"{rel}:{number}")
    for d in dependencies:
        key = (d["ecosystem"], _py_module(d["package"]) if d["ecosystem"] == "pypi"
               else d["package"])
        places = seen.get(key)
        if not places:
            continue
        # Read from other files, so beside the row and outside its identity (closure,
        # baseline): `description` keeps the manifest's own statement.
        d["imported_in"] = places[:10]
        d["imported_count"] = len(places)
        d["imported"] = (f"imported in {places[0]}"
                         f"{f' and {len(places) - 1} more places' if len(places) > 1 else ''}: "
                         f"declared and imported, not only declared; which algorithm a call uses "
                         f"is not read from the import")


def declared_not_known(path: Path, lines: list[str]) -> list[tuple[str, int]]:
    """Packages a requesting manifest declares that the table does not hold: whether they
    carry cryptography is not determined (row 157: a provider's SDK doing TLS inside)."""
    if path.name not in _REQUESTED_MANIFESTS:
        return []
    ecosystem = _ecosystem_of(path)
    table = DEPENDENCY_FAMILIES.get(ecosystem or "", {})
    if path.name in {"pyproject.toml", "Pipfile"}:
        named = [(p, n) for p, n, _ in _pep_requests(path.name, lines)]
    else:
        named = _names_from_manifest(ecosystem or "", path.name, lines)
    if path.name == "pom.xml":
        # The project's own artifactId and its plugins are not dependencies (row 779).
        inside, lines_in = False, set()
        for number, text in enumerate(lines, 1):
            if "<dependency>" in text:
                inside = True
            if inside:
                lines_in.add(number)
            if "</dependency>" in text:
                inside = False
        named = [(p, n) for p, n in named if n in lines_in]
    return [(p, n) for p, n in named
            if p not in table and p.lower() not in table and p.lower() != "python"]


# --- secrets encrypted at rest (ZA-OPRAVYANE row 146) -----------------------
#
# A sops/age/OpenPGP file in the tree is ciphertext whose key was agreed with a recipient's
# public key; whoever copies it today opens it once that key falls (harvest now, decrypt
# later). An age recipient (`age1` + 58 bech32 characters, age-encryption.org/v1) is an
# X25519 key. An OpenPGP recipient's family is not in a fingerprint, so none is named. The
# fingerprint lines are read only in a file that is sops's own (`.sops.yaml`, or one with
# its `sops:` metadata), where `pgp:` and `fp:` mean exactly that.
_AGE_RECIPIENT = re.compile(r"(?<![A-Za-z0-9])age1[02-9ac-hj-np-z]{58}(?![A-Za-z0-9])")
_AT_REST_ARMOUR = re.compile(r"-----BEGIN (AGE ENCRYPTED FILE|PGP MESSAGE)-----")
_SOPS_PGP = re.compile(r"^\s*-?\s*(?:fp|pgp)\s*:\s*[\"']?[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
_SOPS_METADATA = re.compile(r"^sops:\s*$")
_HNDL_NOTE = ("encrypted at rest: a copy taken today opens once the recipient's key is broken "
              "(harvest now, decrypt later)")


def scan_encrypted_at_rest(rel_path: str, lines: list[str]) -> tuple[list[dict[str, Any]],
                                                                      list[dict[str, Any]]]:
    """(X25519 findings for age recipients, protocol assets for what is encrypted at rest)."""
    findings: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    sops = (posixpath.basename(rel_path) == ".sops.yaml"
            or any(_SOPS_METADATA.match(text) for text in lines))
    for number, text in enumerate(lines, 1):
        excerpt = text.strip()[:200]
        if "age1" in text and _AGE_RECIPIENT.search(text):
            findings.append({
                "path": rel_path, "line": number, "algorithm": "X25519",
                "description": f"X25519 named by an age recipient; {_HNDL_NOTE}",
                "excerpt": excerpt, "evidence_kind": "declaration", "hndl": True,
            })
            assets.append(_at_rest("age", rel_path, number, excerpt, "X25519"))
        armour = _AT_REST_ARMOUR.search(text) if "-----BEGIN" in text else None
        if armour:
            assets.append(_at_rest("age" if armour.group(1).startswith("AGE") else "openpgp",
                                   rel_path, number, excerpt, None))
        elif sops and _SOPS_PGP.match(text):
            assets.append(_at_rest("openpgp", rel_path, number, excerpt, None))
    return findings, assets


def _at_rest(protocol: str, path: str, line: int, excerpt: str,
             family: str | None) -> dict[str, Any]:
    asset = {
        "protocol": protocol, "banned": False, "basis": "encrypted_at_rest",
        "deprecated": False, "hndl": True, "path": path, "line": line, "excerpt": excerpt,
        "description": (f"A secret {_HNDL_NOTE}. " + (
            f"The recipient key is {family}." if family else
            "The recipient's key family is not in the tree: an OpenPGP fingerprint does "
            "not state it." if protocol == "openpgp" else
            "The armour does not state the recipient's key family.")),
    }
    if family:
        asset["recipient_family"] = family
    return asset


# --- protocols --------------------------------------------------------------

# The spellings a version pin actually takes, across the languages that pin one.
_TLS_VERSION = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"TLSv1(?:[._-](\d))?|"                      # TLSv1.2, TLSv1_2, TLSv1, FortiOS TLSv1-1
    r"SSLv(2|3)|"                                # SSLv3
    r"tls\.VersionTLS(1[0-3])|"                  # Go
    r"SslProtocols\.Tls(1[123])?|"               # .NET
    # .NET SecurityProtocolType, C# `.Tls11` and PowerShell `]::Tls` (row 378).
    r"SecurityProtocolType(?:\.|\]::)(?:(Ssl3)|Tls(1[123])?)|"
    # Rust openssl crate `SslVersion::TLS1_2` / `::TLS1` / `::SSL3`, rustls
    # `version::TLS13`, mbedTLS `MBEDTLS_SSL_VERSION_TLS1_2` (row 411).
    r"SslVersion::(?:(SSL3)|TLS1(?:_([0-3]))?)|version::TLS1([23])|"
    r"MBEDTLS_SSL_VERSION_TLS1_([23])|"
    r"PROTOCOL_TLSv1(?:_(\d))?|"                 # Python ssl
    r"TLS1_(\d)_VERSION|"                        # OpenSSL
    r"TLS_?v?1\.(\d)|"                           # rustls, prose in config
    r"tls1\.(\d)|"                               # Caddy `protocols tls1.2 tls1.3`
    # Istio's TLSProtocol enum (`TLSV1_0`) and Traefik's bare Go constant name
    # (`minVersion: VersionTLS10`), ZA-OPRAVYANE row 332.
    r"TLSV1_([0-3])|"
    r"VersionTLS(1[0-3])|"
    # FortiOS (7.6.4 CLI reference, row 226): admin-https-ssl-versions `tlsv1-1 tlsv1-2`,
    # vpn ssl settings ssl-min/max-proto-ver `tls1-0`..`tls1-3`.
    r"tlsv1-([0-3])|tls1-([0-3])"
    r")(?![A-Za-z0-9])")

# Where a protocol is being configured rather than mentioned. Without one of
# these on the line, "TLSv1.2" in a sentence stays a sentence.
_TLS_CONTEXT = re.compile(
    r"min_?version|max_?version|MinVersion|MaxVersion|ssl_protocols|"
    # Python's ssl: `ctx.minimum_version = ssl.TLSVersion.TLSv1_3` (ZA-OPRAVYANE row 166).
    r"(?:minimum|maximum)_version\s*=|TLSVersion\.|"
    r"enabled-protocols|SSL(?:Proxy)?Protocol|set_ciphers|SslProtocols|protocol_version|"
    r"SecurityProtocolType|"
    # Java SSLSocket/SSLEngine `setEnabledProtocols`, SSLParameters `setProtocols`, the
    # `jdk.tls.client|server.protocols` properties (row 406); Ruby `ssl_version =` (row 409);
    # Rust `set_min|max_proto_version`, rustls `builder_with_protocol_versions`, mbedTLS
    # `mbedtls_ssl_conf_min|max_tls_version` (row 411).
    r"set(?:Enabled)?Protocols\s*\(|jdk\.tls\.(?:client|server)\.protocols|"
    r"ssl_version\s*=|_proto_version\s*\(|protocol_versions\s*\(|"
    r"mbedtls_ssl_conf_(?:min|max)_tls_version|"
    r"PROTOCOL_TLS|SSL_CTX_set_|supported_protocols|versions\s*[:=]|"
    r"ServerOptions|SSLContext|tls\.Config|rustls|sslVersion|"
    # HAProxy: `ssl-min-ver`/`ssl-max-ver` on a bind or server line, and the global
    # defaults that carry them (Configuration Manual 3.5; ZA-OPRAVYANE row 30).
    r"ssl-(?:min|max)-ver|ssl-default-(?:bind|server)-options|"
    # Caddy's `tls` block: `protocols <min> [<max>]` (ZA-OPRAVYANE row 111).
    r"^\s*protocols\s+tls1\.[0-3]|"
    # ZA-OPRAVYANE row 332, each from the product's documentation: Ingress-NGINX
    # `ssl-protocols`, Istio `minProtocolVersion`/`maxProtocolVersion`, Dovecot
    # `ssl_min_protocol`, Kafka `ssl.enabled.protocols`/`ssl.protocol`, ZooKeeper
    # `ssl.enabledProtocols`/`ssl.protocol`, MySQL `tls_version`. (Traefik's `minVersion`
    # is MinVersion above.)
    r"ssl-protocols|(?:min|max)ProtocolVersion|ssl_(?:min|max)_protocol|"
    r"ssl\.enabled\.?protocols|ssl\.(?:quorum\.)?protocol\s*=|^\s*tls_version\s*=|"
    # FortiOS: `set admin-https-ssl-versions`, `set ssl-min-proto-ver(sion)`, `-max-`.
    r"^\s*set\s+[\w-]*ssl-versions\s|^\s*set\s+ssl-(?:min|max)-proto-ver|"
    # Postfix, postconf(5): smtpd_tls_protocols, smtp_tls_mandatory_protocols, lmtp_... --
    # "The valid protocol names ... are "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2" and
    # "TLSv1.3"", with `!` to exclude one and `>=`/`<=` for bounds (row 336).
    r"(?:^\s*|-o\s+)(?:smtpd?|lmtp)_tls_(?:mandatory_)?protocols\s*=",
    re.IGNORECASE)

# SSH transport, configured the same way.
_SSH_PROTOCOL = re.compile(
    r"^\s*Protocol\s+(1|2|1,2|2,1)\s*$|"
    # Directives whose names are specific enough to mean SSH wherever they appear.
    r"(?<![A-Za-z])(?:HostKeyAlgorithms|KexAlgorithms|PubkeyAcceptedAlgorithms|"
    r"PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms)(?![A-Za-z])|"
    # Ciphers and MACs are ordinary words. Only at the start of a line, the way
    # sshd_config writes a directive, are they SSH configuration -- otherwise
    # every cryptography library in the world configures SSH.
    r"^\s*(?:Ciphers|MACs)\s+\S")

# An SSH public key line names the algorithm and the transport both: `ssh-rsa`
# in an authorized_keys is RSA, and it is RSA reached over SSH.
_SSH_KEY_LINE = re.compile(
    # authorized_keys starts with the type; known_hosts starts with the host, so
    # the type may be the second field; and source code keeps the same line inside
    # a string literal, where the opening quote sits exactly where the type must
    # be. Anchoring at the start of the line missed 8 such lines in OpenSSH and
    # Vault, and matched one only because the host field absorbed the quote.
    r"(?:^|[\s\"'`(\[{,=:])(?:ssh-(?:rsa|dss|ed25519|mldsa\w*)|ecdsa-sha2-nistp\d+|sk-\S+)"
    r"(?:-cert-v01@openssh\.com)?(?:@openssh\.com)?\s+[A-Za-z0-9+/]{20,}")

# OpenSSL's version macros are unambiguous identifiers: nothing but a protocol
# version is spelled SSL3_VERSION, so they carry their own context. The oldest
# two have no minor digit, which is why a pattern requiring one read TLS 1.1
# through 1.3 in that tree and neither of the deprecated ones.
_VERSION_MACRO = re.compile(r"(?<![A-Za-z0-9_])(SSL[23]|TLS1(?:_[0-3])?)_VERSION(?![A-Za-z0-9_])")

_DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}

# Rows 405, 407, 410: a method function pins one version -- OpenSSL's `TLSv1_method()` (and
# `_client`/`_server`), Node's `secureProtocol: 'TLSv1_method'`, wolfSSL's
# `wolfTLSv1_client_method()`. The version-flexible TLS_method and SSLv23_method do not.
_METHOD_FUNCTION = re.compile(
    r"(?<![A-Za-z0-9_])(?:wolf)?(SSLv3|TLSv1(?:_[123])?)_(?:client_|server_)?method(?![A-Za-z0-9_])")

# `SSLProtocol all` or `+all`, but not `-all`, as Apache writes the directive.
_SSL_PROTOCOL_ALL = re.compile(r"^\s*SSLProtocol\s+(?:.*\s)?\+?all(?:\s|$)",
                               re.IGNORECASE)
_ALL_VERSIONS = ("SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")


# -- OpenSSL's FIPS provider, activated in openssl.cnf -----------------------------------
#
# ZA-OPRAVYANE row 35 (Paul J. Lilly, 22.10.2026): an openssl.cnf that activates the FIPS
# provider was read and said nothing, and the ML-KEM line read "OpenSSL 3" either way --
# the difference a certificate-number check turns on. The settings are OpenSSL's own
# (config(5), fips_module(7)): `.include .../fipsmodule.cnf`, `fips = <section>` in the
# section `providers =` names, with `activate` there yes/on/true/1 or the section in the
# included file, and `default_properties = fips=yes` (or the deprecated `fips_mode = yes`).
# Activated in configuration is all a file can say. Whether the process that runs the
# code loads this file, and whether that module is CMVP-validated, it cannot.
_CNF_SECTION = re.compile(r"^\s*\[\s*([^\]\s]+)\s*\]")
_CNF_SETTING = re.compile(r"^\s*([A-Za-z0-9_.]+)\s*=\s*\"?([^\"#]*?)\"?\s*(?:#.*)?$")
_CNF_INCLUDE_FIPS = re.compile(r"^\s*\.include\s*=?\s*\S*fipsmodule\.cnf\b")
_FIPS_YES = re.compile(r"(?:^|,)\s*fips\s*=\s*yes\b", re.IGNORECASE)
_ON = {"yes", "on", "true", "1"}


def scan_openssl_fips(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Lines of an OpenSSL configuration that bring the FIPS provider in."""
    sections: dict[str, list[tuple[int, str, str]]] = {}
    current = ""
    for number, text in enumerate(lines, 1):
        head = _CNF_SECTION.match(text)
        if head:
            current = head.group(1)
            continue
        setting = _CNF_SETTING.match(text)
        if setting:
            sections.setdefault(current, []).append(
                (number, setting.group(1), setting.group(2).strip()))
    includes = [n for n, text in enumerate(lines, 1) if _CNF_INCLUDE_FIPS.match(text)]
    provider_sections = {value for entries in sections.values()
                         for _, name, value in entries if name == "providers"}
    out: list[dict[str, Any]] = []

    def add(number: int, activation: str, said: str) -> None:
        out.append({"path": rel_path, "line": number, "activation": activation,
                    "excerpt": lines[number - 1].strip()[:200],
                    "basis": "configured_provider",
                    "description": said + " Activated in configuration, not validated: "
                                          "whether the process that runs the code loads "
                                          "this file is not in the files, and CMVP status "
                                          "is checked against the CMVP list."})

    for number in includes:
        add(number, "includes_fips_module_config",
            f"FIPS module configuration included in {rel_path}:{number}.")
    for section in sorted(provider_sections):
        for number, name, value in sections.get(section, []):
            if name != "fips":
                continue
            activate = [v.lower() for _, n, v in sections.get(value, []) if n == "activate"]
            if activate and activate[-1] not in _ON:
                continue
            if not activate and not includes:
                continue
            add(number, "loads_fips_provider",
                f"FIPS provider activated in {rel_path}:{number} ({name} = {value}).")
    for entries in sections.values():
        for number, name, value in entries:
            if ((name == "default_properties" and _FIPS_YES.search(value))
                    or (name == "fips_mode" and value.lower() == "yes")):
                add(number, "fips_default_property",
                    f"FIPS provider activated in {rel_path}:{number} ({name} = {value}): "
                    f"algorithm fetches default to the FIPS provider.")
    return sorted(out, key=lambda item: item["line"])


# Row 464 (QCI CBOM-Benchmark 2.6.6): an openssl.cnf was read and said nothing about the keys
# and protocol it sets. From OpenSSL's own manuals: req(1) `default_bits` "Specifies the default
# key size in bits" (the RSA key `openssl req -newkey` makes when no size is given, req section
# only), req(1) and ca(1) `default_md` the digest used to sign, and SSL_CONF_cmd(3)
# `MinProtocol` / `MaxProtocol` "the minimum / maximum supported protocol" (`None` sets no
# limit). Only digests this scanner reports anywhere else are named (sha256 is not).
_CNF_DIGESTS = {"sha1": "SHA1", "md5": "MD5", "md4": "MD4", "md2": "MD2", "sha224": "SHA224"}
_CNF_PROTOCOL = re.compile(r"^(?:D?TLSv1(?:\.([0-3]))?|SSLv3)$")


def scan_openssl_cnf_keys(rel_path: str, lines: list[str]
                          ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(source rows, protocol assets) for default_bits, default_md and Min/MaxProtocol."""
    rows: list[dict[str, Any]] = []
    protocols: list[dict[str, Any]] = []
    current = ""
    for number, text in enumerate(lines, 1):
        head = _CNF_SECTION.match(text)
        if head:
            current = head.group(1).lower()
            continue
        setting = _CNF_SETTING.match(text)
        if not setting:
            continue
        name, value = setting.group(1), setting.group(2).strip()
        base = {"path": rel_path, "line": number, "excerpt": text.strip()[:200],
                "evidence_kind": "declaration"}
        if name == "default_bits" and current == "req" and value.isdecimal() and len(value) < 10:
            rows.append({**base, "algorithm": "RSA", "key_size": int(value),
                         "description": "RSA key size `openssl req` uses when none is given "
                                        "(req(1) default_bits)"})
        elif name == "default_md" and value.lower() in _CNF_DIGESTS:
            rows.append({**base, "algorithm": _CNF_DIGESTS[value.lower()],
                         "description": f"{value} as the signing digest of `openssl "
                                        f"{'req' if current == 'req' else 'ca'}` "
                                        f"(default_md, req(1) and ca(1))"})
        elif name in ("MinProtocol", "MaxProtocol") and _CNF_PROTOCOL.match(value):
            m = _CNF_PROTOCOL.match(value)
            version = ("SSLv3" if value == "SSLv3" else
                       f"{'DTLS' if value.startswith('D') else 'TLS'}v1.{m.group(1) or 0}")
            bound = "lowest" if name == "MinProtocol" else "highest"
            protocols.append({
                "path": rel_path, "line": number, "excerpt": text.strip()[:200],
                "protocol": "tls", "version": version, "banned": False,
                "basis": "configured_protocol", "deprecated": version in _DEPRECATED_TLS,
                "description": (f"{version} is the {bound} version allowed here ({name}, "
                                f"SSL_CONF_cmd(3)). Which algorithms it negotiates is not "
                                f"stated by the version.")})
    return rows, protocols


# -- An HAProxy listener that terminates TLS, and peer verification switched off ----------
#
# `bind :8443 ssl crt edge.pem` terminates TLS and was not a TLS place: with no
# ssl-min-ver and no cipher list in the file, the scan said nothing, while on the wire
# that listener took TLS 1.2 with 13 suites, 6 of them static RSA (ZA-OPRAVYANE row 42,
# the network-vs-code probe of 22.10.2026). A setting that is absent is still a fact
# about the file: the defaults apply. What they are depends on the HAProxy and the TLS
# library that run, which the file does not say, so it is not said here either -- except
# what HAProxy's own manual documents (3.2: "ssl-min-ver ... The default value is
# TLSv1.2"), named as that.
#
# And `server app1 app:443 ssl verify none` turns off the check of the backend's
# certificate (HAProxy 3.2 manual, `verify`: "If set to 'none', server certificate is not
# verified"; `ssl-server-verify none` does it for every server). nginx's
# `proxy_ssl_verify off` does the same, and is also nginx's default (ngx_http_proxy_module:
# "Default: proxy_ssl_verify off"), which a file without the line does not show and this
# scan does not infer. The hop behind a proxy is the one thing the wire outside cannot
# see (ZA-OPRAVYANE row 44). `verify` on a `bind` line is the client-certificate check,
# not this, and is left alone.
# HAProxy's `bind` takes an address first; NetScaler's `bind ssl profile|vserver|service` is
# not an HAProxy listener and read as one five times in one ns.conf (ZA-OPRAVYANE row 206).
_HAPROXY_BIND = re.compile(r"^\s*bind\s+(?!ssl\s)")
_HAPROXY_SERVER = re.compile(r"^\s*(?:server|default-server)\s")
_HAPROXY_VERSION_OPTION = re.compile(
    r"(?<!\S)(?:ssl-min-ver|ssl-max-ver|force-(?:sslv3|tlsv1\d?)|no-(?:sslv3|tlsv1\d?))(?!\S)",
    re.IGNORECASE)
# nginx's three upstream modules verify the proxied server alike: `proxy_ssl_verify`,
# `grpc_ssl_verify`, `uwsgi_ssl_verify` ("Enables or disables verification of the proxied ...
# server certificate"), each "Default: ... off". An upstream that speaks TLS -- proxy_pass
# https://, grpc_pass grpcs://, uwsgi_pass suwsgi://, stream `proxy_ssl on` -- with its
# module's directive nowhere in the file is off by that default. Caddy's reverse_proxy:
# "tls_insecure_skip_verify turns off TLS handshake verification".
_NGINX_VERIFY_OFF = re.compile(r"^\s*((?:proxy|grpc|uwsgi)_ssl_verify)\s+off\s*;")
_NGINX_VERIFY_SET = re.compile(r"^\s*(proxy|grpc|uwsgi)_ssl_verify\s", re.M)
_NGINX_TLS_UPSTREAM = re.compile(r"^\s*(?:(proxy)_pass\s+https://|(grpc)_pass\s+grpcs://|"
                                 r"(uwsgi)_pass\s+suwsgi://|(proxy)_ssl\s+on\s*;)")
_CADDY_SKIP_VERIFY = re.compile(r"^\s*tls_insecure_skip_verify\s*$")
# The other direction: nginx's check of the client's certificate, `ssl_verify_client`
# (ngx_http_ssl_module, "Syntax: ssl_verify_client on | off | optional | optional_no_ca"),
# reported as written (stage 3b, KANDIDATI-119 row 102). Its absence is nginx's default off and is
# not inferred: that would be every listener without client certificates.
_NGINX_VERIFY_CLIENT = re.compile(r"^\s*ssl_verify_client\s+(on|off|optional|optional_no_ca)\s*;")
_CLIENT_VERIFICATION = {
    "on": ("on", "nginx verifies the client's certificate (\"Enables verification of client "
                 "certificates\") against ssl_client_certificate: the client authenticates with "
                 "a certificate, by that certificate's signature algorithm."),
    "optional": ("optional", "nginx requests the client's certificate and verifies it if the client "
                             "presents one (\"verifies it if the certificate is present\"); a client "
                             "without one is let through unauthenticated."),
    "optional_no_ca": ("off", "nginx requests the client's certificate but does not verify it against "
                              "a trusted CA (\"does not require it to be signed by a trusted CA "
                              "certificate\"): any check happens outside nginx, which this file does "
                              "not show."),
    "off": ("off", "nginx does not ask the client for a certificate (also nginx's default): "
                   "clients are not authenticated by TLS here."),
}
_HAPROXY_GLOBAL_VERIFY_NONE = re.compile(r"^\s*ssl-server-verify\s+none(?:\s|$)")


def _tokens(line: str) -> list[str]:
    return line.split("#", 1)[0].split()


# Row 558 (25.11.2026): nginx ends a directive at its `;` and a block at its braces, not at a line
# ("A simple directive consists of the name and parameters separated by spaces and ends with a
# semicolon (;). A block directive has the same structure as a simple directive, but instead of the
# semicolon it ends with a set of additional instructions surrounded by braces", nginx.org,
# beginners_guide.html). `server { listen 443 ssl; ... ssl_certificate ...; }` on one line was one
# line starting with `server`, and every directive after the brace was lost.
# Cut at each delimiter in one pass: a regex whose alternatives rescan a long segment that ends at
# `}` was quadratic, and a 2.2 MB GeoJSON line (rust-bakery/nom, canada.json) did not finish in 15
# minutes in the corpus regression of 25.11.2026.
_NGINX_DELIMITER = re.compile(r"[;{}]")


def nginx_statements(line: str) -> list[str]:
    """The statements one line of an nginx configuration holds, each ending with its `;` or `{`
    and a `}` on its own, the comment cut first; the line itself where it holds one."""
    text = line.split("#", 1)[0]
    if text.count(";") + text.count("{") + text.count("}") <= 1:
        return [text]
    out: list[str] = []
    start = 0
    for m in _NGINX_DELIMITER.finditer(text):
        if m.group(0) == "}":
            out.extend((text[start:m.start()], "}"))
        else:
            out.append(text[start:m.end()])
        start = m.end()
    out.append(text[start:])
    return [s for s in out if s.strip()]


def scan_tls_listeners(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """HAProxy listeners that terminate TLS, with the settings left to the defaults, and
    backend connections whose certificate is not verified (HAProxy, nginx)."""
    defaults = {"versions": False, "ciphers": False, "ciphersuites": False, "curves": False}
    for text in lines:
        words = _tokens(text)
        if not words:
            continue
        if words[0] == "ssl-default-bind-options" and _HAPROXY_VERSION_OPTION.search(text):
            defaults["versions"] = True
        for key in ("ciphers", "ciphersuites", "curves"):
            if words[0] == f"ssl-default-bind-{key}":
                defaults[key] = True
    out: list[dict[str, Any]] = []
    # Row 558: the nginx directives are read as statements, wherever on a line they start.
    statements = [nginx_statements(text) if "ssl" in text or "_pass" in text else [text]
                  for text in lines]
    verify_set = set(_NGINX_VERIFY_SET.findall("\n".join(s for each in statements for s in each)))
    said = {"versions": "protocol versions", "ciphers": "TLS 1.2 cipher list",
            "ciphersuites": "TLS 1.3 cipher suites", "curves": "groups"}
    for number, text in enumerate(lines, 1):
        words = _tokens(text)
        if _HAPROXY_BIND.match(text) and "ssl" in words:
            here = {"versions": bool(_HAPROXY_VERSION_OPTION.search(" ".join(words))),
                    "ciphers": "ciphers" in words, "ciphersuites": "ciphersuites" in words,
                    "curves": "curves" in words}
            absent = [said[k] for k in said if not (here[k] or defaults[k])]
            description = "TLS is terminated here (HAProxy `bind ... ssl`)."
            if absent:
                description += (
                    f" Not set for this listener, on its line or in this file's "
                    f"ssl-default-bind-*: {', '.join(absent)}. There HAProxy's and the TLS "
                    f"library's defaults apply, and which they are depends on the versions "
                    f"that run, which the file does not say.")
                if "protocol versions" in absent:
                    description += (" HAProxy 3.2's manual gives TLSv1.2 as the "
                                    "ssl-min-ver default.")
            out.append({"path": rel_path, "line": number, "protocol": "tls", "version": None,
                        "basis": "configured_listener", "listener": "HAProxy bind",
                        "library_defaults": absent, "deprecated": False,
                        "excerpt": text.strip()[:200], "description": description})
        offs: list[tuple[str, str]] = []
        # An nginx `server { ... }` on one line is not an HAProxy server line (row 558).
        if _HAPROXY_SERVER.match(text) and "ssl" in words and "{" not in text:
            at = [i for i, w in enumerate(words) if w == "verify"]
            if at and at[-1] + 1 < len(words) and words[at[-1] + 1] == "none":
                offs.append(("verify none", f"HAProxy, on a {words[0]} line"))
        elif _HAPROXY_GLOBAL_VERIFY_NONE.match(text):
            offs.append(("ssl-server-verify none",
                         "HAProxy, for every server line that does not say verify required"))
        elif _CADDY_SKIP_VERIFY.match(text):
            offs.append(("tls_insecure_skip_verify", "Caddy, a reverse_proxy transport"))
        else:
            for statement in statements[number - 1]:
                if _NGINX_VERIFY_OFF.match(statement):
                    offs.append((f"{_NGINX_VERIFY_OFF.match(statement).group(1)} off",
                                 "nginx; off is also nginx's default"))
                elif _NGINX_TLS_UPSTREAM.match(statement):
                    module = next(g for g in _NGINX_TLS_UPSTREAM.match(statement).groups() if g)
                    if module not in verify_set:
                        offs.append((f"{module}_ssl_verify not set",
                                     f"nginx's default is off, and the file does not set "
                                     f"{module}_ssl_verify"))
        for client in filter(None, map(_NGINX_VERIFY_CLIENT.match, statements[number - 1])):
            verified, what = _CLIENT_VERIFICATION[client.group(1)]
            out.append({
                "path": rel_path, "line": number, "protocol": "tls", "version": None,
                "basis": "configured_verification", "peer_verification": verified,
                "verification_setting": f"ssl_verify_client {client.group(1)}", "deprecated": False,
                "excerpt": text.strip()[:200],
                "description": f"The client's certificate (ssl_verify_client {client.group(1)}): {what}",
            })
        for setting, where in dict(offs).items():
            out.append({
                "path": rel_path, "line": number, "protocol": "tls", "version": None,
                "basis": "configured_verification", "peer_verification": "off",
                "verification_setting": setting, "deprecated": False,
                "excerpt": text.strip()[:200],
                "description": (f"The backend's certificate is not verified ({setting}; "
                                f"{where}): this TLS hop is encrypted but not "
                                f"authenticated, so whoever sits on the path can stand in "
                                f"for the server. It is not visible from outside."),
            })
    return out


# -- An Android app's network security configuration (row 556) ---------------------------
#
# `res/xml/network_security_config.xml` with `<pin-set><pin digest="SHA-256">` was an unread
# `.xml`. The file is the app's choice of name (the manifest's `android:networkSecurityConfig`), so
# it is known by its root element (developer.android.com/privacy-and-security/security-config, read
# 25.11.2026): `<pin-set expiration=...>` with `<pin digest="SHA-256">`, "a set of certificates by
# hash of the public key (SubjectPublicKeyInfo of the X.509 certificate)", "Currently, only
# "SHA-256" is supported"; and `<trust-anchors><certificates src="system" | "user" | raw
# resource>`. A pin is a hash of a key, so it names no family: the key is not in this file.
ANDROID_NSC_MARKER = b"<network-security-config"
_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_NSC_PIN_SET = re.compile(r"<pin-set\b([^>]*)>(.*?)</pin-set\s*>", re.S)
_NSC_PIN_SET_END = re.compile(r"</pin-set\s*>")
_NSC_PIN = re.compile(r"<pin\b[^>]*?\bdigest\s*=\s*[\"']([^\"']+)[\"']")
_NSC_EXPIRATION = re.compile(r"\bexpiration\s*=\s*[\"']([^\"']+)[\"']")
NSC_CERTIFICATES = re.compile(r"<certificates\b[^>]*?\bsrc\s*=\s*[\"']([^\"']+)[\"']")


def _without_xml_comments(lines: list[str]) -> str:
    text = "\n".join(lines)
    # Up to the last `-->`: a comment that never closes is looked for once, not once per `<!--`.
    end = text.rfind("-->") + 3 if "-->" in text else 0
    return _XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text[:end]) + text[end:]


def android_pins(lines: list[str]) -> list[dict[str, Any]]:
    """A protocols row for each <pin-set> of a network security configuration."""
    text = _without_xml_comments(lines)
    out: list[dict[str, Any]] = []
    # Up to the last </pin-set>, for the same reason (row 1037).
    end = max((m.end() for m in _NSC_PIN_SET_END.finditer(text)), default=0)
    line_of = blocks.line_finder(text)
    for m in _NSC_PIN_SET.finditer(text, 0, end):
        line = line_of(m.start())
        digests = _NSC_PIN.findall(m.group(2))
        expiration = _NSC_EXPIRATION.search(m.group(1))
        digest = ", ".join(sorted(set(digests))) or None
        out.append({
            "line": line, "protocol": "tls", "version": None, "basis": "configured_pin",
            "pinning": "public key", "pins": len(digests), "pin_digest": digest,
            **({"pin_expiration": expiration.group(1)} if expiration else {}),
            "deprecated": False, "excerpt": lines[line - 1].strip()[:200],
            "description": (
                f"TLS here accepts only a chain that holds one of {len(digests)} public key(s) "
                f"pinned by their {digest or 'unnamed'} digest (Android network security "
                f"configuration, <pin-set>). The pinned keys and their algorithm are not in this "
                f"file; a key replaced, by a post-quantum one too, needs these pins replaced "
                f"with it." + (f" After {expiration.group(1)} the pins are not checked."
                               if expiration else ""))})
    return out


def android_trust_anchors(lines: list[str]) -> list[tuple[int, str]]:
    """(line, src) for each <certificates src> of a network security configuration."""
    text = _without_xml_comments(lines)
    line_of = blocks.line_finder(text)
    return [(line_of(m.start()), m.group(1))
            for m in NSC_CERTIFICATES.finditer(text)]


def _tls_version_name(match: re.Match) -> str:
    minor = next((g for g in match.groups() if g), None)
    text = match.group(0)
    if text.upper().startswith("SSLV") and not text.startswith("SslVersion::"):
        return f"SSLv{minor}"
    if minor in ("Ssl3", "SSL3"):  # .NET SecurityProtocolType.Ssl3, Rust SslVersion::SSL3
        return "SSLv3"
    if minor is None:
        return "TLSv1.0"
    if len(minor) == 2:            # VersionTLS12, TLS1_2_VERSION spelled 12/13
        return f"TLSv1.{minor[1]}"
    return f"TLSv1.{minor}"


# FreeRADIUS writes the version bare: `tls_min_version = "1.0"` in raddb/mods-available/eap
# ("Allowed values are "1.0", "1.1", "1.2", and "1.3"", v3.2.x, read 23.10.2026). The
# spellings above need `TLSv1`/`TLS1.x`, so the EAP-TLS minimum gave nothing
# (ZA-OPRAVYANE row 103).
# OpenVPN 2.6 writes it bare too: "tls-version-min version ['or-highest'] Sets the minimum
# TLS version we will accept" (reference manual; ZA-OPRAVYANE row 332).
# Vault's listener, the whole value only: tls_min_version "Accepted values are "tls10",
# "tls11", "tls12" or "tls13"" (row 305). Vault's own error messages list the same words.
_BARE_TLS_VERSION_SETTING = re.compile(
    r"^\s*(?:tls_(?:min|max)_version\s*=\s*[\"']?(?:1\.|tls1)([0-3])[\"']?|"
    r"tls-version-(?:min|max)\s+1\.([0-3])(?:\s+or-highest)?)\s*(?:#.*)?$")


_LOWERED: list[Any] = [None, ""]
# The characters outside ASCII that `re` takes for an ASCII letter (i, s, k) in another case.
_FOLDS_TO_ASCII = re.compile("[\u0130\u0131\u017f\u212a]")


def names_none_of(line: str, words: tuple[str, ...]) -> bool:
    """True when the line holds none of the words in any case, so a rule every match of
    which contains one of them cannot match it. Asked before the rule's regex, which costs
    more (release D). A line with one of the four characters outside ASCII that are an ASCII
    letter in another case is never ruled out here: that is the regex's to decide."""
    # Asked ~70k times a scan, a dozen times of each line (release 3c): the line's
    # lower-case form is kept for the line it was made from (the object itself, held here).
    if _LOWERED[0] is line:
        low = _LOWERED[1]
    else:
        if not line.isascii() and _FOLDS_TO_ASCII.search(line):
            return False
        low = line.lower()
        _LOWERED[0], _LOWERED[1] = line, low
    for word in words:
        if word in low:
            return False
    return True


# Every match of a rule in scan_protocols contains one of these: _BARE_TLS_VERSION_SETTING
# and _VERSION_MACRO `_version`; the _TLS_CONTEXT branch reports only through _TLS_VERSION
# (each alternative has `tls` or `sslv`) or _SSL_PROTOCOL_ALL (`protocol`); _SSH_KEY_LINE
# `ssh-`, `ecdsa-sha2-` or `sk-`; _SSH_PROTOCOL `protocol`, `algorithms`, `pubkeyaccepted`,
# `ciphers` or `macs`.
_PROTOCOL_WORDS = ("_version", "tls", "sslv", "protocol", "ssh-", "ecdsa-sha2-", "sk-",
                   "algorithms", "pubkeyaccepted", "ciphers", "macs")


_HOST_PATTERN_START = re.compile(r"\*[^\s/*]")


# Row 633: OpenSSL's security level, set in a cipher string (openssl-ciphers(1), 3.0: "@SECLEVEL=n
# can be used at any point to set the security level to n, which should be a number between zero
# and five, inclusive") or by SSL_CTX_set_security_level / SSL_set_security_level. What each level
# prohibits, from SSL_CTX_set_security_level(3) (OpenSSL 3.0, read 30.11.2026).
SECLEVEL_SETTING = re.compile(r"@SECLEVEL\s*=\s*([0-5])(?!\d)|"
                       r"\bSSL(?:_CTX)?_set_security_level\s*\(\s*[\w>.-]+\s*,\s*([0-5])\s*\)")
_SECLEVEL_SAYS = {
    0: "Everything is permitted",
    1: ("a minimum of 80 bits of security: RSA, DSA and DH keys shorter than 1024 bits and ECC keys "
        "shorter than 160 bits are prohibited"),
    2: ("112 bits of security: RSA, DSA and DH keys shorter than 2048 bits and ECC keys shorter "
        "than 224 bits are prohibited"),
    3: ("128 bits of security: RSA, DSA and DH keys shorter than 3072 bits and ECC keys shorter "
        "than 256 bits are prohibited"),
    4: ("192 bits of security: RSA, DSA and DH keys shorter than 7680 bits and ECC keys shorter "
        "than 384 bits are prohibited"),
    5: ("256 bits of security: RSA, DSA and DH keys shorter than 15360 bits and ECC keys shorter "
        "than 512 bits are prohibited"),
}


def scan_security_level(line: str) -> list[dict[str, Any]]:
    """An OpenSSL security level set on this line, as a protocols row with no algorithm claim."""
    stripped = line.lstrip()
    if "SECLEVEL" not in line and "security_level" not in line:
        return []
    if stripped.startswith(_COMMENT_START) and not _HOST_PATTERN_START.match(stripped):
        return []
    out = []
    for m in SECLEVEL_SETTING.finditer(line):
        level = int(m.group(1) or m.group(2))
        # Row 789: the smallest RSA key the level accepts (0: no floor).
        floor = {0: 0, 1: 1024, 2: 2048, 3: 3072, 4: 7680, 5: 15360}[level]
        out.append({"protocol": "tls", "version": None, "basis": "security_level",
                    "security_level": level, "deprecated": False,
                    "key_size_floor": floor, "weak_floor": floor < 2048,
                    "description": (f"OpenSSL security level {level} is set here "
                                    f"(SSL_CTX_set_security_level(3), OpenSSL 3.0: "
                                    f"{_SECLEVEL_SAYS[level]}). It bounds the key sizes the "
                                    f"library accepts; it names no algorithm.")})
    return out


# Row 159: a TLS setting of the connection a proxy makes onward, not of the one it accepts. nginx
# proxy_ssl_* / grpc_ssl_* / uwsgi_ssl_* ("Enables the specified protocols for requests to a
# proxied HTTPS server", ngx_http_proxy_module); Apache SSLProxy* ("Configure usable SSL protocol
# flavors for proxy usage", mod_ssl 2.4); HAProxy options on a server / default-server line and
# the global ssl-default-server-* ("when SSL is used to communicate with the server", 3.0).
_UPSTREAM_NGINX = re.compile(r"^\s*(?:proxy|grpc|uwsgi)_ssl_\w+")
_UPSTREAM_LINE = re.compile(r"^\s*(?:SSLProxy\w+\s|ssl-default-server-\w+\s|"
                            r"server\s+[^\s={;]+\s+[^\s={;]+\s[^{=]*$|default-server\s[^{=]*$)")
_TLS_WORDS = re.compile(r"tls|ssl|cipher", re.I)
UPSTREAM_HOP_BASIS = {
    "nginx": ("nginx {d}: set for the connection nginx makes to the proxied server (proxy_pass, "
              "grpc_pass, uwsgi_pass), not for the clients that connect to it"),
    "apache": ("Apache {d}: set for the connection mod_ssl makes to the backend when it proxies, "
               "not for the clients that connect to it"),
    "haproxy": ("HAProxy {d}: set for the connection HAProxy makes to the server, not for the "
                "clients that connect to it"),
}


def upstream_hop(line: str) -> dict[str, str] | None:
    """Whether this line's TLS settings are those of the onward connection to a proxied server."""
    if "ssl" not in line.lower() and "SSLProxy" not in line:
        return None
    m = _UPSTREAM_LINE.match(line)
    if m:
        word = line.split()[0]
        kind = "apache" if word.startswith("SSLProxy") else "haproxy"
        return {"hop": "to_proxied_server",
                "hop_basis": UPSTREAM_HOP_BASIS[kind].format(d=word if kind == "apache"
                                                             or word.startswith("ssl-default")
                                                             else f"`{word}` line options")}
    statements = [st for st in nginx_statements(line) if _TLS_WORDS.search(st)]
    upstream = [st for st in statements if _UPSTREAM_NGINX.match(st)]
    if upstream and len(upstream) == len(statements):
        return {"hop": "to_proxied_server",
                "hop_basis": UPSTREAM_HOP_BASIS["nginx"].format(d=upstream[0].split()[0])}
    return None


def version_spans(line: str) -> list[tuple[int, int]]:
    """Where scan_protocols finds a TLS version on the line (versionrole.py asks what each does there)."""
    return sorted({m.span() for rule in (_VERSION_MACRO, _METHOD_FUNCTION, _TLS_VERSION) for m in rule.finditer(line)})


def scan_protocols(line: str) -> list[dict[str, Any]]:
    """Protocol versions pinned on this line, as assets with no algorithm claim."""
    # A commented setting configures nothing (ZA-OPRAVYANE row 107). A `*` that a host
    # pattern starts (`*.example.com ssh-rsa ...` in known_hosts) is not a comment.
    stripped = line.lstrip()
    if names_none_of(line, _PROTOCOL_WORDS) or (
            stripped.startswith(_COMMENT_START) and not _HOST_PATTERN_START.match(stripped)):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, bool]] = set()
    bare = _BARE_TLS_VERSION_SETTING.match(line)
    if bare:
        name = f"TLSv1.{bare.group(1) or bare.group(2)}"
        seen.add((name, False))
        out.append({
            "protocol": "tls",
            "version": name,
            "banned": False,
            "basis": "configured_protocol",
            "deprecated": name in _DEPRECATED_TLS,
            "description": (f"{name} is configured here. Which algorithms it negotiates "
                            f"is not stated by the version."),
        })
    for macro in _VERSION_MACRO.finditer(line):
        raw = macro.group(1)
        name = (f"SSLv{raw[3]}" if raw.startswith("SSL")
                else f"TLSv1.{raw[5]}" if len(raw) > 4 else "TLSv1.0")
        seen.add((name, False))
        out.append({
            "protocol": "tls",
            "version": name,
            "banned": False,
            "basis": "configured_protocol",
            "deprecated": name in _DEPRECATED_TLS,
            "description": (f"{name} is named here. Which algorithms it negotiates "
                            f"is not stated by the version."),
        })
    for method in _METHOD_FUNCTION.finditer(line):
        raw = method.group(1)
        name = "SSLv3" if raw == "SSLv3" else f"TLSv1.{raw[6] if len(raw) > 5 else 0}"
        if (name, False) in seen:
            continue
        seen.add((name, False))
        out.append({
            "protocol": "tls",
            "version": name,
            "banned": False,
            "basis": "configured_protocol",
            "deprecated": name in _DEPRECATED_TLS,
            "description": (f"{name} only, by the method {method.group(0)}. Which algorithms "
                            f"it negotiates is not stated by the version."),
        })
    if _TLS_CONTEXT.search(line):
        for match in _TLS_VERSION.finditer(line):
            name = _tls_version_name(match)
            # `SSLProtocol all -SSLv2 -SSLv3` forbids SSL 2 and SSL 3. A ban is
            # not a use -- the same rule this scanner applies to `!MD5` in a
            # cipher list, and certbot carries 27 lines that depend on it.
            banned = match.start() > 0 and line[match.start() - 1] in "-!"
            # Row 915: OpenSSL's `SSL_OP_NO_SSLv2` / `SSL_OP_NO_TLSv1_1` (and Python's
            # `ssl.OP_NO_TLSv1`) set in SSL_CTX_set_options switch the version off;
            # SSL_CTX_clear_options takes the switch away again, so the version stays named.
            if (not banned and line[:match.start()].endswith("OP_NO_")
                    and "clear_options" not in line):
                banned = True
            key = (name, banned)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "protocol": "tls",
                "version": name,
                "banned": banned,
                "basis": "configured_protocol",
                # Deprecation is a fact about the version. Quantum vulnerability
                # is a fact about the key exchange, which a version does not fix:
                # TLS 1.3 over X25519MLKEM768 is not vulnerable and over X25519 is.
                "deprecated": name in _DEPRECATED_TLS,
                "description": (f"{name} is forbidden here." if banned else
                                f"{name} is configured here. Which algorithms it "
                                f"negotiates is not stated by the version."),
            })
        # Apache's `SSLProtocol all` names no version and enables them all: mod_ssl's
        # manual (2.4, read 22.10.2026) says `all` is "+SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2
        # +TLSv1.3" with OpenSSL 1.0.1 and later, without SSLv3 where OpenSSL was built
        # with no-ssl3. So `SSLProtocol all -SSLv3` enables TLS 1.0 and 1.1, and was
        # reported only as "SSLv3 is forbidden here" (ZA-OPRAVYANE row 43).
        enabled = _SSL_PROTOCOL_ALL.match(line)
        if enabled:
            removed = {name for name, banned in seen if banned}
            for name in _ALL_VERSIONS:
                if name in removed or (name, False) in seen:
                    continue
                seen.add((name, False))
                out.append({
                    "protocol": "tls",
                    "version": name,
                    "banned": False,
                    "basis": "configured_protocol",
                    "included_by": "all",
                    "deprecated": name in _DEPRECATED_TLS,
                    "description": (
                        f"{name} is enabled by `all` on this line (mod_ssl: all is +SSLv3 "
                        f"+TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3 with OpenSSL 1.0.1 and later; "
                        f"TLSv1.3 needs OpenSSL 1.1.1, and SSLv3 is absent from an OpenSSL "
                        f"built with no-ssl3). Whether the TLS library still allows it at "
                        f"run time is not stated by this line."),
                })
    if _SSH_KEY_LINE.search(line):
        out.append({
            "protocol": "ssh",
            "version": None,
            "basis": "configured_protocol",
            "deprecated": False,
            "description": ("an SSH public key entry: the algorithm is named on the "
                            "line, and SSH is how it is reached."),
        })
        return out
    match = _SSH_PROTOCOL.search(line)
    if match:
        version = match.group(1)
        out.append({
            "protocol": "ssh",
            "version": f"SSHv{version}" if version else None,
            "basis": "configured_protocol",
            "deprecated": version in {"1", "1,2", "2,1"},
            "description": ("SSH transport is configured here"
                            + (f" with protocol {version}" if version else "")
                            + "; the algorithms it offers are the lines it names."),
        })
    return out


# -- Where TLS terminates is not in the files ------------------------------------------
#
# A line that configures TLS is what this server asks for, not what a connection got.
# The group is settled where TLS terminates -- here, or at a proxy, load balancer or CDN
# in front -- together with the client. A CDN that upgrades origins on its own makes a
# domain show X25519MLKEM768 that nobody in the organisation configured; a classical
# terminator in front of a post-quantum origin does the reverse. This scanner reads
# files, so on the first case it reports the origin as classical: right about the file,
# silent about the wire. Raised in public on 2026-10-01 (G. Ivanov) and promised there.
#
# Said only where TLS configuration was read. Said everywhere, it is boilerplate.

# A setting that chooses TLS key-exchange groups. Matched only on a line where an
# algorithm was already found, so `groups = admin` in an .ini configures nothing.
_TLS_GROUP_SETTING = re.compile(
    # Batch 0.61.0: `ecdhCurve` as a whole word -- `iso20_ecdhCurveType_X448 = 1` (EVerest) is an
    # enum member, not Node's option.
    # PostgreSQL 18 renamed ssl_ecdh_curve to ssl_groups (release notes of 18; row 1173).
    r"ssl_ecdh_curve|(?<![A-Za-z0-9_])ssl_groups(?![A-Za-z0-9_])|set_ecdh_curve|ecdhCurve(?![A-Za-z0-9_])|ecdh_curves|"
    # nginx's upstream directives, proxy_/grpc_/uwsgi_ssl_conf_command, set the groups of the
    # connection to the upstream, not of the listener: the setting is named as written.
    r"(?:(?:proxy_|grpc_|uwsgi_)?ssl_conf_command|SSLOpenSSLConfCmd)\s+(?:groups|curves)|"
    r"^\s*(?:groups|curves)\s*=|CurvePreferences|namedGroups|"
    r"set1_(?:groups|curves)|supported_groups|"
    # HAProxy's global defaults (Configuration Manual 3.5; ZA-OPRAVYANE row 30). Its
    # `curves` keyword on a bind or server line is matched below, by the line's shape.
    r"ssl-default-(?:bind|server)-curves|"
    # Ingress-NGINX `ssl-ecdh-curve:`, Dovecot `ssl_curve_list =` (row 343).
    r"ssl-ecdh-curve\s*:|^\s*ssl_curve_list\s*=|"
    # OpenVPN `tls-groups list`, `ecdh-curve name` (tls-options.rst; row 680).
    r"^\s*(?:--)?(?:tls-groups|ecdh-curve)[ \t]+|"
    # Caddy's `tls` block: `curves x25519 secp256r1`, the names alone on the line
    # (caddyserver.com/docs/caddyfile/directives/tls; ZA-OPRAVYANE row 111).
    # Each of Caddy's names holds a digit, so `curves P-256 are fine` stays prose.
    r"^\s*curves(?=(?:\s+[a-z][a-z0-9]*\d[a-z0-9]*)+\s*$)|"
    # Postfix (postconf(5), read 22.12.2026; row 773): `tls_eecdh_auto_curves` (and from 3.10
    # KEMs) and `tls_ffdhe_auto_groups`.
    r"^\s*tls_(?:eecdh_auto_curves|ffdhe_auto_groups)\s*=",
    re.IGNORECASE)

# `curves X25519:P-256` as a keyword of an HAProxy `bind` or `server` line. The word on
# its own is prose; only on such a line is it a setting. Not `ecdhe <curve>`: ECDHE is
# in nearly every cipher suite, and every cipher line would become a group setting.
_HAPROXY_LINE = re.compile(r"^\s*(?:bind|server|default-server)\s")
_HAPROXY_CURVES = re.compile(r"(?<=\s)curves(?=\s)")
# NTPsec's `nts [enable|disable] ... [tlsecdhcurves name] ...`, options of one line in any order, in ntp.conf or a file it
# includes (docs.ntpsec.org/latest/ntp_conf.html, read 01.01.2027; row 1172).
_NTS_LINE = re.compile(r"^\s*nts\s[^#]*")
_NTS_CURVES = re.compile(r"(?<=\s)tlsecdhcurves(?=\s)")
_NTS_VALUE = re.compile(r'\s+(?:"[^"]*"|[^\s#]+)')


def _group_setting(line: str) -> re.Match | None:
    """The group setting on this line, if it has one."""
    # Every alternative of the two regexes contains one of these words (release D).
    if names_none_of(line, ("ecdh_curve", "ecdhcurve", "groups", "curves", "curvepreferences",
                            "ecdh-curve", "curve_list")):
        return None
    setting = _TLS_GROUP_SETTING.search(line)
    if setting is None and _HAPROXY_LINE.match(line):
        setting = _HAPROXY_CURVES.search(line)
    if setting is None and (nts := _NTS_LINE.match(line)):
        setting = _NTS_CURVES.search(line, 0, nts.end())
    return setting

_COMMENT_START = ("#", ";", "//", "--", "/*", "*")

# A setting that chooses TLS cipher suites. A suite is negotiated where TLS terminates,
# like a group, so the line is a TLS place (ZA-OPRAVYANE row 31, 22.10.2026: 0.31.0
# said "beside every TLS setting" and left these out). The setting, not the suite: an
# OpenSSL header defines every suite as a C constant, and those configure nothing.
# nginx (`*ssl_ciphers`), Apache (`SSL[Proxy]CipherSuite`), HAProxy (global defaults,
# and `ciphers`/`ciphersuites` on a bind or server line, below), OpenSSL's SSL_CONF
# (`CipherString`, `Ciphersuites`), the OpenSSL and Python calls, Envoy, Go and Java.
_TLS_CIPHER_SETTING = re.compile(
    r"ssl_ciphers\b|SSL(?:Proxy)?CipherSuite\b|ssl-default-(?:bind|server)-ciphers(?:uites)?\b|"
    r"(?:ssl_conf_command|SSLOpenSSLConfCmd)\s+(?:CipherString|Ciphersuites)\b|"
    r"^\s*(?:CipherString|Ciphersuites)\s*=|"
    r"\bset_cipher_list\b|\bset_ciphersuites\b|\bset_ciphers\b|"
    r"\bcipher_suites\s*[:=]|\bCipherSuites\s*[:=]|\bsetEnabledCipherSuites\b|"
    # Rows 403, 404: OpenSSL's and wolfSSL's C calls (`SSL_CTX_set_cipher_list`: the `_`
    # before `set_` is a word character), Java's SSLParameters.setCipherSuites, Node's
    # `ciphers:` option and Ruby's `ctx.ciphers =`.
    r"_set_(?:strict_)?cipher_list\b|\bsetCipherSuites\b|\bciphers\s*:\s*[\"'`]|"
    r"\.ciphers\s*=(?!=)|"
    # Row 339: Ingress-NGINX `ssl-ciphers:`, Dovecot `ssl_cipher_list =`, MySQL
    # `ssl_cipher =`, Kafka `ssl.cipher.suites =`.
    r"ssl-ciphers\s*:|^\s*ssl_cipher(?:_list)?\s*=|ssl\.cipher\.suites\s*=|"
    # Row 1015: the string as OpenSSL's command, SSL_CONF_cmd(3) (`-cipher`, `CipherString`).
    r"\bSSL_CONF_cmd\s*\([^,\n]*,\s*\"(?:-cipher|-ciphersuites|CipherString|Ciphersuites)\"",
    re.IGNORECASE)
_HAPROXY_CIPHERS = re.compile(r"(?<=\s)ciphers(?:uites)?(?=\s)")


def _cipher_setting(line: str) -> bool:
    """Whether this line sets TLS cipher suites."""
    # Every alternative of both regexes contains `cipher` (release D).
    if names_none_of(line, ("cipher",)):
        return False
    return bool(_TLS_CIPHER_SETTING.search(line)
                or (_HAPROXY_LINE.match(line) and _HAPROXY_CIPHERS.search(line)))


# -- RSA key exchange in a cipher-suite setting ------------------------------------------
#
# OpenSSL names a suite with RSA key exchange by its cipher alone: AES256-SHA is
# TLS_RSA_WITH_AES_256_CBC_SHA, and no word in the name says RSA. So `SSLCipherSuite
# HIGH:!aNULL:AES256-SHA:DES-CBC3-SHA` gave 3DES and nothing else, and an nginx line with
# ECDHE-RSA-... gave RSA from the authentication half only (ZA-OPRAVYANE row 43, the
# network-vs-code probe of 22.10.2026). The session key of such a suite travels encrypted
# to the server's RSA key: no forward secrecy, and a recorded session opens to whoever
# later has that key -- a quantum computer that can factor it included.
#
# The names are every TLS_RSA_WITH_* suite in openssl-ciphers(1) (OpenSSL 3.5, section
# "CIPHER SUITE NAMES", read 22.10.2026), with OpenSSL's `kRSA` keyword ("cipher suites
# using RSA key exchange") and the IANA spelling. Case matters: OpenSSL writes them in
# capitals, and `aes128-sha256-modp2048` is a strongSwan proposal, not a TLS suite.
# Matched only on a cipher-suite setting: OpenSSL's headers define every name as a
# C constant, and those configure nothing. `RSA` and `aRSA` are left alone: they select
# by authentication too.
STATIC_RSA_SUITES = (
    "AES128-CCM", "AES128-CCM8", "AES128-GCM-SHA256", "AES128-SHA", "AES128-SHA256",
    "AES256-CCM", "AES256-CCM8", "AES256-GCM-SHA384", "AES256-SHA", "AES256-SHA256",
    "ARIA128-CBC-SHA256", "ARIA128-GCM-SHA256", "ARIA256-CBC-SHA384", "ARIA256-GCM-SHA384",
    "CAMELLIA128-GCM-SHA256", "CAMELLIA128-SHA", "CAMELLIA128-SHA256",
    "CAMELLIA256-GCM-SHA384", "CAMELLIA256-SHA", "CAMELLIA256-SHA256",
    "DES-CBC3-SHA", "IDEA-CBC-SHA", "NULL-MD5", "NULL-SHA", "NULL-SHA256",
    "RC4-MD5", "RC4-SHA", "SEED-SHA", "SM4-CCM-SM3", "SM4-GCM-SM3",
    # The single-DES and export suites, removed from openssl-ciphers(1) but still named in
    # include/openssl/{ssl3,tls1}.h (OpenSSL 3.6.5), ZA-OPRAVYANE row 136.
    "DES-CBC-SHA", "EXP-DES-CBC-SHA", "EXP-RC2-CBC-MD5", "EXP-RC4-MD5",
)
_STATIC_RSA = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + "|".join(re.escape(s) for s in sorted(STATIC_RSA_SUITES, key=len, reverse=True))
    + r"|kRSA|RSA|TLS_RSA_WITH_[A-Z0-9_]+)(?![A-Za-z0-9_-])")
# Row 647: `RSA` alone is OpenSSL's alias for suites with RSA key exchange and RSA authentication
# (openssl-ciphers(1): "kRSA, aRSA, RSA -- Cipher suites using RSA key exchange, RSA
# authentication, or both of them respectively"), so every suite it selects is static RSA.


# A YAML block list under a key that has no value of its own: Envoy's `cipher_suites:` and
# `ecdh_curves:`, Istio's and Traefik's `cipherSuites:`, Traefik's `curvePreferences:` put one
# suite or curve per line below the key (rows 339, 343).
_YAML_LIST_KEY = re.compile(r"^(\s*)([A-Za-z_][\w.-]*)\s*:\s*(?:#.*)?$")
_YAML_LIST_ITEM = re.compile(r"^(\s*)-\s+[\"']?([A-Za-z0-9_+.-]+)[\"']?\s*(?:#.*)?$")


def yaml_list_settings(lines: list[str]) -> list[tuple[int, str]]:
    """(line, `key: item`) for each item of a YAML block list, so that the setting rules,
    which read one line, see the key beside the item."""
    out: list[tuple[int, str]] = []
    key: str | None = None
    indent = 0
    for number, text in enumerate(lines, 1):
        item = _YAML_LIST_ITEM.match(text)
        if key is not None and item and len(item.group(1)) >= indent:
            out.append((number, f"{key}: {item.group(2)}"))
            continue
        head = _YAML_LIST_KEY.match(text)
        if head:
            key, indent = head.group(2), len(head.group(1))
        elif text.strip() and not text.lstrip().startswith("#"):
            key = None
    return out


def _cipher_setting_name(line: str) -> str:
    setting = _TLS_CIPHER_SETTING.search(line) or _HAPROXY_CIPHERS.search(line)
    return " ".join(setting.group(0).replace("=", " ").split()) if setting else ""


def static_rsa_positions(line: str) -> list[tuple[str, int]]:
    """(suite, position) for each RSA-key-exchange suite this cipher-suite setting
    enables. A suite struck out with `!` or `-` is not enabled."""
    if line.lstrip().startswith(_COMMENT_START) or not _cipher_setting(line):
        return []
    # The bare alias (row 647) only as a list entry, never in a trailing `# ...` comment.
    comment = re.search(r"\s#", line)
    return [(m.group(1), m.start()) for m in _STATIC_RSA.finditer(line)
            if not (m.start() > 0 and line[m.start() - 1] in "!-")
            and not (m.group(1) == "RSA" and comment and m.start() > comment.start())
            and not (m.group(1) == "RSA" and _with_other_kex(line, m.start()))]


# `+` intersects (openssl-ciphers(1)): `ECDHE+RSA` is ECDHE suites with RSA key exchange -- none
# (`openssl ciphers -v ECDHE+RSA`: "no cipher match", OpenSSL 3.0.13, 30.11.2026), unlike
# `RSA+AESGCM` or `RC4+RSA`. So the bare alias joined by `+` to another key exchange is no row.
_OTHER_KEX = {"ECDHE", "EECDH", "KEECDH", "ECDH", "EDH", "DHE", "KDHE", "KEDH", "DH", "ADH",
              "AECDH", "PSK", "KPSK", "SRP", "KSRP", "ECDHEPSK", "DHEPSK", "RSAPSK"}


def _with_other_kex(line: str, at: int) -> bool:
    start = max(line.rfind(c, 0, at) for c in ":, '\"") + 1
    ends = [i for i in (line.find(c, at) for c in ":, '\";") if i >= 0]
    combo = line[start:min(ends) if ends else len(line)]
    return any(part.upper() in _OTHER_KEX for part in combo.split("+"))


def scan_static_rsa_kex(line: str) -> list[dict[str, Any]]:
    """RSA key exchange enabled by this cipher-suite setting, as one finding per line."""
    suites: list[str] = []
    for suite, _ in static_rsa_positions(line):
        if suite not in suites:
            suites.append(suite)
    if not suites:
        return []
    return [{
        "family": "RSA",
        "key_exchange": "RSA",
        "suites": suites,
        "setting": _cipher_setting_name(line),
        "basis": "configured_cipher_suite",
        "description": (f"{', '.join(suites)}: RSA key exchange (static RSA). The session "
                        f"key is sent encrypted to the server's RSA key, so there is no "
                        f"forward secrecy and a recorded session opens to whoever later "
                        f"recovers that key, by a quantum computer included. Which suite "
                        f"a connection uses is chosen with the client and is not stated "
                        f"by this line."),
    }]

# -- A classical group offered on its own ------------------------------------------------
#
# `ssl_ecdh_curve X25519MLKEM768:X25519` and `ssl_ecdh_curve X25519MLKEM768` scanned the
# same: the X25519 inside the hybrid's name is the same family as X25519 offered alone,
# so removing the classical fallback -- the step that ends a hybrid migration -- was
# invisible, and `closure` called it "3 closed, 3 new" on one line. Raised in public on
# 2026-10-03 (Addie LaMarr). So a classical group named as a group of its own in a group
# setting is a finding of its own, and it carries no excerpt: its identity is the file,
# the setting and the group, so editing the line around it neither closes nor reopens it.
#
# Said about the file only. Whether a connection ever uses the fallback is settled where
# TLS terminates; TLS_TERMINATION below still says so.

# Group names as configuration spells them, lower-cased with '-' and '_' removed, to the
# family the classifier already uses. A hybrid's name (X25519MLKEM768, SecP256r1MLKEM768)
# is one token and is not in this table, which is the whole point. A name not here
# (`auto`, `admin`) yields nothing.
CLASSICAL_GROUPS = {
    "x25519": "X25519", "x448": "X448",
    "p256": "ECDH", "p384": "ECDH", "p521": "ECDH",
    "curvep256": "ECDH", "curvep384": "ECDH", "curvep521": "ECDH",      # Go
    "secp256r1": "ECDH", "secp384r1": "ECDH", "secp521r1": "ECDH",
    "prime256v1": "ECDH",
    "brainpoolp256r1": "ECDH", "brainpoolp384r1": "ECDH", "brainpoolp512r1": "ECDH",
    "brainpoolp256r1tls13": "ECDH", "brainpoolp384r1tls13": "ECDH",
    "brainpoolp512r1tls13": "ECDH",
    "ffdhe2048": "DH", "ffdhe3072": "DH", "ffdhe4096": "DH", "ffdhe6144": "DH",
    "ffdhe8192": "DH",
}
# The rest of IANA's TLS Supported Groups an OpenSSL `Groups =` accepts: the deprecated
# binary and small prime curves, secp256k1, the GOST curves (RFC 9189) and SM2 (RFC 8998),
# ZA-OPRAVYANE row 141.
CLASSICAL_GROUPS.update({
    **{f"sect{n}": "ECDH" for n in ("163k1", "163r1", "163r2", "193r1", "193r2", "233k1",
                                     "233r1", "239k1", "283k1", "283r1", "409k1", "409r1",
                                     "571k1", "571r1")},
    **{f"secp{n}": "ECDH" for n in ("160k1", "160r1", "160r2", "192k1", "192r1", "224k1",
                                     "224r1", "256k1")},
    **{f"gc{n}": "GOST R 34.10" for n in ("256a", "256b", "256c", "256d", "512a", "512b", "512c")},
    "curvesm2": "SM2",
})

_GROUP_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")


# TLS group IDs as library constants (row 419), each the library's own name for an IANA TLS
# Supported Group: mbedTLS `MBEDTLS_SSL_IANA_TLS_GROUP_X25519` ("TLS 1.3 NamedGroup values"),
# wolfSSL `WOLFSSL_ECC_SECP256R1` (its "Named Groups" enum), BoringSSL `SSL_GROUP_X25519`
# ("SSL_GROUP_* define TLS group IDs"), rustls `kx_group::SECP256R1` ("Ephemeral ECDH on
# secp256r1"). A hybrid's constant (`SSL_GROUP_X25519_MLKEM768`) is not in CLASSICAL_GROUPS.
# A `#define` or enum entry defines the name and configures nothing.
GROUP_CONSTANT = re.compile(
    r"(?<![A-Za-z0-9_])(?:MBEDTLS_SSL_IANA_TLS_GROUP_|WOLFSSL_ECC_|SSL_GROUP_|kx_group::)"
    r"([A-Z][A-Z0-9_]*)(?![A-Za-z0-9_])")
_CONSTANT_DEFINITION = re.compile(r"^\s*#\s*define\b|^\s*[A-Z][A-Z0-9_]*\s*=\s*(?:0x)?\d")


def _group_constants(line: str) -> list[dict[str, Any]]:
    if _CONSTANT_DEFINITION.match(line):
        return []
    out: list[dict[str, Any]] = []
    for match in GROUP_CONSTANT.finditer(line):
        family = CLASSICAL_GROUPS.get(match.group(1).lower().replace("_", ""))
        if family is None or any(g["group"] == match.group(0) for g in out):
            continue
        out.append({
            "group": match.group(0),
            "family": family,
            "setting": "group constant",
            "offered": "alone",
            "basis": "configured_group",
            "description": (f"{match.group(0)} is named here as a TLS group of its own, "
                            f"without a post-quantum half. What a connection negotiates is "
                            f"not stated by this line."),
        })
    return out


# PostgreSQL's setting by its two names, the first also nginx's, HAProxy's two and OpenVPN's two: `#` begins a comment
# there, as the files of all four document it. `#{` is Ruby's interpolation.
_HASH_COMMENT = ("ssl_ecdh_curve", "ssl_groups", "ssl-default-bind-curves", "ssl-default-server-curves", "tls-groups", "ecdh-curve")
_BEFORE_A_HASH = re.compile(r"\"[^\"]*\"|'[^']*'|[ \t'\"]")


def _before_its_comment(line: str, setting: re.Match) -> str:
    """nginx ends a directive with `;`: what a `#` begins after it is a comment (nginx.org, Beginner's Guide).
    PostgreSQL ends it at the `#` (row 1173), and NTPsec with the word: another option may follow (row 1172). A `#` inside quotes
    begins none."""
    at = setting.end()
    if setting.group(0) == "tlsecdhcurves":
        value = _NTS_VALUE.match(line, at)
        return line[:value.end()] if value else line[:at]
    if setting.group(0).strip(" \t-").lower() in _HASH_COMMENT:
        for before in _BEFORE_A_HASH.finditer(line, at):
            if line.startswith("#", before.end()) and not line.startswith("#{", before.end()):
                return line[:before.end()]
    end = line.find(";", at)
    return line[:end] if end >= 0 and line[end + 1:].lstrip(" \t").startswith("#") else line


def scan_tls_groups(line: str) -> list[dict[str, Any]]:
    """Classical groups this line offers as groups of their own in a TLS group setting."""
    if line.lstrip().startswith(_COMMENT_START):
        return []
    setting = _group_setting(line)
    if not setting:
        return _group_constants(line) if "_" in line or "::" in line else []
    name = " ".join(setting.group(0).replace("=", " ").split())
    line = _before_its_comment(line, setting)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for token in _GROUP_TOKEN.finditer(line, setting.end()):
        # OpenSSL 3.5 removes a group with a leading '-'; a removal is not an offer, and it
        # takes out the group "from the list of groups specified up to that point"
        # (SSL_CTX_set1_groups_list(3)), so one listed before it is not offered either.
        if token.start() > 0 and line[token.start() - 1] in "-!":
            if line[token.start() - 1] == "-":
                gone = token.group(0).lower().replace("-", "").replace("_", "")
                out = [o for o in out if o["group"].lower().replace("-", "").replace("_", "") != gone]
                seen.discard(gone)
            continue
        group = token.group(0)
        key = group.lower().replace("-", "").replace("_", "")
        family = CLASSICAL_GROUPS.get(key)
        # Row 703: Go's `ecdh.P256()` / `elliptic.P256()` is a curve object, not a group a TLS
        # setting offers (Go's setting is CurvePreferences with tls.CurveP256).
        if line[max(0, token.start() - 9):token.start()].endswith(("ecdh.", "elliptic.")):
            continue
        if family is None or key in seen:
            continue
        seen.add(key)
        out.append({
            "group": group,
            "family": family,
            "setting": name,
            "offered": "alone",
            "basis": "configured_group",
            "description": (f"{group} is offered here as a group of its own, without a "
                            f"post-quantum half. What a connection negotiates is not "
                            f"stated by this line."),
        })
    return out


# -- A classical SSH key exchange offered on its own -------------------------------------
#
# The same defect as above, in OpenSSH (ZA-OPRAVYANE row 22, 2026-10-21): `KexAlgorithms
# mlkem768x25519-sha256,curve25519-sha256` and `KexAlgorithms mlkem768x25519-sha256`
# scanned the same, so removing the classical fallback from sshd closed nothing. Kept
# apart from the TLS groups: an sshd_config is not a TLS configuration, and the TLS
# statement below must not be said about it.
#
# The names and their families are OpenSSH's own: every algorithm sshd_config(5) lists
# under KexAlgorithms that kex-names.c marks KEX_NOT_PQ (OpenSSH at 7fe3b24, 2026-09-04).
# The hybrids (mlkem768x25519-sha256, mlkem768nistp256-sha256, sntrup761x25519-sha512)
# are not in this table, which is the whole point.
CLASSICAL_SSH_KEX = {
    "curve25519-sha256": "X25519", "curve25519-sha256@libssh.org": "X25519",
    "ecdh-sha2-nistp256": "ECDH", "ecdh-sha2-nistp384": "ECDH", "ecdh-sha2-nistp521": "ECDH",
    "diffie-hellman-group1-sha1": "DH", "diffie-hellman-group14-sha1": "DH",
    "diffie-hellman-group14-sha256": "DH", "diffie-hellman-group16-sha512": "DH",
    "diffie-hellman-group18-sha512": "DH", "diffie-hellman-group-exchange-sha1": "DH",
    "diffie-hellman-group-exchange-sha256": "DH",
}

# The keyword, then the value: `KexAlgorithms list`, `KexAlgorithms=list` (ssh_config and
# `ssh -o`). The keyword is case-insensitive in both config files.
_SSH_KEX_SETTING = re.compile(r"\bKexAlgorithms\b\s*(?:=\s*|\s+)([^\s\"']+)", re.IGNORECASE)


def scan_ssh_kex(line: str) -> list[dict[str, Any]]:
    """Classical key exchange algorithms this line offers in an SSH KexAlgorithms list."""
    if line.lstrip().startswith(_COMMENT_START) or names_none_of(line, ("kexalgorithms",)):
        return []
    setting = _SSH_KEX_SETTING.search(line)
    if not setting:
        return []
    value = setting.group(1)
    # sshd_config(5): a list beginning with '-' removes what it names from the default;
    # '+' appends to the default and '^' places it at the head -- both still offer it.
    # The prefix applies to the whole list, not to one name.
    if value.startswith("-"):
        return []
    relative = value[:1] in "+^"
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name in value.lstrip("+^").split(","):
        key = name.strip().lower()
        family = CLASSICAL_SSH_KEX.get(key)
        if family is None or key in seen:
            continue
        seen.add(key)
        out.append({
            "group": name.strip(),
            "family": family,
            "setting": "KexAlgorithms",
            "offered": "alone",
            "basis": "configured_kex",
            "description": (f"{name.strip()} is offered here as a key exchange of its own, "
                            f"without a post-quantum half"
                            + (", added to the default set this line does not name"
                               if relative else "")
                            + ". Which one a connection uses is chosen with the client "
                              "and is not stated by this line."),
        })
    return out

# -- A classical IKE key exchange offered on its own ----------------------------------------
#
# The same defect again, in strongSwan (ZA-OPRAVYANE row 522, 2026-11-17): `proposals =
# aes256gcm16-prfsha384-ecp256-ke1_mlkem768, aes256gcm16-prfsha384-ecp256` and the first
# proposal alone scanned the same. A proposal is the keywords between dashes, proposals are
# separated by commas (docs.strongswan.org, config/proposals). Its key exchange is classical
# when it names a classical group and no additional exchange (RFC 9370, `keN_<method>`), or one
# made optional by `keN_none` ("none" is accepted as an additional key exchange method, so the
# peer may negotiate without it). The groups are strongSwan's keywords: ecpNNN (IANA 19-21,
# 26), the brainpool ecpNNNbp, modpNNNN, x25519/curve25519, x448/curve448.
CLASSICAL_IKE_GROUPS = {
    **{f"ecp{n}": "ECDH" for n in (192, 224, 256, 384, 521)},
    **{f"ecp{n}bp": "ECDH" for n in (224, 256, 384, 512)},
    **{f"modp{n}": "DH" for n in (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192)},
    "modp1024s160": "DH", "modp2048s224": "DH", "modp2048s256": "DH",
    "x25519": "X25519", "curve25519": "X25519", "x448": "X448", "curve448": "X448",
}
# Row 692: also after the section names a swanctl line opens first, `net { esp_proposals = ... }`;
# the value ends at the brace that closes them.
_IKE_PROPOSAL_SETTING = re.compile(r"^\s*(?:[\w.-]+\s*\{\s*)*((?:esp_|ah_)?proposals|ike|esp|ah)"
                                   r"\s*=\s*([^#\n}]+)", re.IGNORECASE)
_IKE_ADDITIONAL = re.compile(r"^ke([1-7])_(\w+)$", re.IGNORECASE)


def scan_ike_proposals(line: str) -> list[dict[str, Any]]:
    """Classical key exchanges a strongSwan proposal line can negotiate with no post-quantum
    one. In a proposal the methods of one kind are alternatives, so `ecp256-mlkem768` can be
    ecp256 alone, and each additional exchange `keN_` is classical-capable when one of its
    alternatives is `none` or a classical group."""
    setting = _IKE_PROPOSAL_SETTING.match(line)
    if not setting:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for proposal in setting.group(2).split(","):
        proposal = proposal.strip().rstrip("!")
        words = [w.lower() for w in proposal.split("-")]
        groups = [w for w in words if w in CLASSICAL_IKE_GROUPS]
        additional: dict[str, list[str]] = {}
        for m in map(_IKE_ADDITIONAL.match, words):
            if m:
                additional.setdefault(m.group(1), []).append(m.group(2).lower())
        if not groups or not all("none" in methods or any(x in CLASSICAL_IKE_GROUPS
                                                          for x in methods)
                                 for methods in additional.values()):
            continue
        why = ("it names no additional key exchange" if not additional else
               "each additional key exchange it names can be none or classical (" + ", ".join(
                   f"ke{n}_{x}" for n, methods in sorted(additional.items()) for x in methods
                   if x == "none" or x in CLASSICAL_IKE_GROUPS) + ")")
        for group in groups:
            if group in seen:
                continue
            seen.add(group)
            out.append({
                "group": group,
                "family": CLASSICAL_IKE_GROUPS[group],
                "setting": setting.group(1),
                "proposal": proposal,
                "offered": "alone",
                "basis": "configured_ike",
                "description": (f"{group} is offered here as a key exchange of its own, without "
                                f"a post-quantum one: the proposal {proposal} can be negotiated "
                                f"classical, since {why}. Which proposal an SA uses is chosen "
                                f"with the peer and is not stated by this line."),
            })
    return out


TLS_TERMINATION = (
    "These files configure TLS. This scan reads files, not connections. The key "
    "exchange a connection negotiates is settled where TLS terminates -- this server, "
    "or a proxy, load balancer or CDN in front of it -- together with the client, and "
    "a terminator outside the files read can negotiate a different group from the one "
    "configured here, in either direction. A post-quantum group seen on the wire does "
    "not show that these files changed; a classical group configured here does not "
    "show that the wire is classical. The same holds for authentication: a Merkle Tree "
    "Certificate is issued by the CA and verified by the browser, often served from an "
    "edge, and an origin whose files name an ECDSA key can be served with one -- its own "
    "key is still ECDSA, and reported as such.")


# Beside every evidence item at a TLS place, so the caveat is next to each setting and
# not only once per scan (ZA-OPRAVYANE row 25, 21.10.2026). Short, and pointing at the
# statement, which is still printed once.
TLS_SETTING_NOTE = (
    "Configured, not negotiated: a terminator outside the files can negotiate otherwise. "
    "See tls_termination.statement.")


# -- A hybrid group and the library version that has to negotiate it ---------------------
#
# The probe of 22.10.2026 (ZA-OPRAVYANE row 41): the repository configures
# X25519MLKEM768, and ops keeps the service on nginx:1.24.0, whose OpenSSL is 1.1.1. That
# OpenSSL does not know the group, nginx refused the repository's configuration, and the
# host runs a classical hotfix. The pin was in a compose file the scanner reads; nothing
# joined it to the group.
#
# Said only from facts read at the source, and otherwise "not established":
# * the group names are the IANA TLS Supported Groups registry's (read 22.10.2026);
# * OpenSSL added X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 in 3.5.0
#   (CHANGES.md, "Changes between 3.4 and 3.5.0"), so an OpenSSL older than 3.5 cannot
#   negotiate them;
# * which OpenSSL an image carries: only nginx:1.24.0, the Debian image of docker-nginx
#   1.24.0 (stable/debian/Dockerfile: FROM debian:bullseye-slim), whose OpenSSL is 1.1.1
#   (packages.debian.org, bullseye: openssl 1.1.1w). Every other tag, an -alpine one
#   included, is "not established".
# Pins are read from `image:` lines (compose, Kubernetes) and from a Dockerfile's `FROM`
# line (ZA-OPRAVYANE row 110; it names no mount, so it is joined to nothing); a package pin
# is not read for this. A compose service is
# joined to the configuration file it mounts (short volume syntax, inside the tree);
# without such a mount the pin and the group are named side by side, not joined.
HYBRID_TLS_GROUPS = {
    name.lower(): name for name in (
        "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
        "SecP256r1MLKEM512", "MLKEM512X25519", "curveSM2MLKEM768", "MLKEM1024X448",
        "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00")}
_OPENSSL_35_HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
# image name, tag -> (TLS library, whether it is older than OpenSSL 3.5, the source)
_IMAGE_TLS_LIBRARY = {
    ("nginx", "1.24.0"): ("OpenSSL 1.1.1 (Debian bullseye)", True,
                          "docker-nginx 1.24.0 stable/debian/Dockerfile is FROM "
                          "debian:bullseye-slim; bullseye's openssl is 1.1.1w"),
}
# Images whose job is to terminate TLS with the configuration they are given.
_TLS_SERVER_IMAGES = {"nginx", "haproxy", "httpd", "traefik", "caddy", "envoy", "openresty"}
_IMAGE_LINE = re.compile(
    r"^(\s*)(?:-\s+)?image:\s*[\"']?([A-Za-z0-9][\w./-]*?):([A-Za-z0-9_][\w.-]*)[\"']?\s*(?:#.*)?$")
# `FROM [--platform=…] name:tag [AS stage]` (Dockerfile reference); a digest after the tag
# is allowed, an image without a tag is not a pin.
_FROM_LINE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9][\w./-]*?):([A-Za-z0-9_][\w.-]*)"
    r"(?:@\S+)?(?:\s+AS\s+\S+)?\s*$", re.IGNORECASE)
_VOLUME_ITEM = re.compile(r"^\s*-\s+[\"']?([^\s\"':]+):(/[^\s\"':]*)(?::\w+)?[\"']?\s*$")


def scan_hybrid_groups(line: str) -> list[str]:
    """Hybrid groups named in this line's TLS group setting."""
    if line.lstrip().startswith(_COMMENT_START):
        return []
    setting = _group_setting(line)
    if not setting:
        return []
    line = _before_its_comment(line, setting)
    out: list[str] = []
    for token in _GROUP_TOKEN.finditer(line, setting.end()):
        if token.start() > 0 and line[token.start() - 1] in "-!":
            continue
        name = HYBRID_TLS_GROUPS.get(token.group(0).lower())
        if name and name not in out:
            out.append(name)
    return out


def image_pins(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """`image: name:tag` lines naming a TLS-terminating server, with the configuration
    files the same compose service mounts from inside the tree (short volume syntax)."""
    def indent(text: str) -> int:
        return len(text) - len(text.lstrip())

    def meaningful(text: str) -> bool:
        return bool(text.strip()) and not text.lstrip().startswith("#")

    pins: list[dict[str, Any]] = []
    base = posixpath.dirname(rel_path)
    for number, text in enumerate(lines, 1):
        image = _IMAGE_LINE.match(text)
        if not image or image.group(2).rsplit("/", 1)[-1] not in _TLS_SERVER_IMAGES:
            continue
        name, tag = image.group(2), image.group(3)
        level = len(image.group(1))
        # The service block: back to the line that opens it, forward to the next line
        # at a lower indent. `image:` and `volumes:` are its keys, in either order.
        first = number - 1
        while first > 0 and not (meaningful(lines[first - 1]) and indent(lines[first - 1]) < level):
            first -= 1
        last = number
        while last < len(lines) and not (meaningful(lines[last]) and indent(lines[last]) < level):
            last += 1
        mounts: list[str] = []
        in_volumes = False
        for inner in lines[first:last]:
            if not meaningful(inner):
                continue
            if indent(inner) == level:
                in_volumes = inner.strip().startswith("volumes:")
                continue
            volume = _VOLUME_ITEM.match(inner) if in_volumes else None
            # A path inside the tree; a named volume and an absolute host path are not.
            if volume and not volume.group(1).startswith("/") and (
                    volume.group(1).startswith(".") or "/" in volume.group(1)):
                mounts.append(posixpath.normpath(posixpath.join(base, volume.group(1))))
        pins.append({"path": rel_path, "line": number, "image": f"{name}:{tag}",
                     "name": name.rsplit("/", 1)[-1], "tag": tag, "mounts": mounts})
    return pins


def dockerfile_pins(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """`FROM name:tag` lines naming a TLS-terminating server; no mounts (row 110)."""
    pins: list[dict[str, Any]] = []
    for number, text in enumerate(lines, 1):
        image = _FROM_LINE.match(text)
        if image and image.group(1).rsplit("/", 1)[-1] in _TLS_SERVER_IMAGES:
            name, tag = image.group(1), image.group(2)
            pins.append({"path": rel_path, "line": number, "image": f"{name}:{tag}",
                         "name": name.rsplit("/", 1)[-1], "tag": tag, "mounts": []})
    return pins


def library_support(pins: list[dict[str, Any]], hybrids: list[tuple[str, int, str]],
                    files_read: list[str]) -> list[dict[str, Any]]:
    """For each pinned TLS server image, whether it can negotiate the hybrid groups this
    tree configures: not, where that is established at the source, else not established.
    Nothing when the tree configures no hybrid group."""
    if not hybrids:
        return []
    groups = sorted({g for _, _, g in hybrids})
    read = set(files_read)
    out: list[dict[str, Any]] = []
    for pin in pins:
        library = _IMAGE_TLS_LIBRARY.get((pin["name"], pin["tag"]))
        served = sorted({m for m in pin["mounts"] if m in read}
                        | {f for f in read for m in pin["mounts"] if f.startswith(m + "/")})
        serving = [f"{p}:{n}" for p, n, _ in sorted(set(hybrids)) if p in served]
        item = {"path": pin["path"], "line": pin["line"], "image": pin["image"],
                "basis": "pinned_image", "groups": groups,
                "group_places": [f"{p}:{n}" for p, n, _ in sorted(set(hybrids))],
                "serves": served, "serves_group_places": serving}
        if library and library[1]:
            unknown = [g for g in groups if g in _OPENSSL_35_HYBRIDS]
            item.update(tls_library=library[0], support="not_supported",
                        not_negotiable=unknown, source=library[2])
            said = (f"{pin['image']} is pinned here, and its TLS library is {library[0]} "
                    f"({library[2]}). OpenSSL added {', '.join(_OPENSSL_35_HYBRIDS)} in "
                    f"3.5.0, so a server on this image cannot negotiate "
                    f"{', '.join(unknown) or 'them'}, which this tree configures; it may "
                    f"refuse the setting or run with a classical group instead.")
            rest = [g for g in groups if g not in _OPENSSL_35_HYBRIDS]
            if rest:
                said += (f" For {', '.join(rest)} support in that library is not "
                         f"established here.")
        else:
            item.update(tls_library=None, support="not_established")
            said = (f"{pin['image']} is pinned here. Which TLS library and version that "
                    f"image carries is not established by this scan, so whether it can "
                    f"negotiate {', '.join(groups)}, which this tree configures, is not "
                    f"established either.")
        if not pin["mounts"]:
            said += " Which configuration this image serves is not joined here."
        elif serving:
            said += " Its compose service mounts a configuration that names the group."
        elif served:
            said += (" Its compose service mounts configuration from this tree that names "
                     "no hybrid group.")
        else:
            said += " What its compose service mounts was not read in this scan."
        item["description"] = said
        out.append(item)
    return out


def tls_termination(scan_result: dict[str, Any]) -> dict[str, Any] | None:
    """Where this tree configures TLS, and what that does not establish. None when it
    configures none.

    Every evidence item at one of those places -- and every classical group offered
    alone, which sits on such a line -- gets `tls_termination: TLS_SETTING_NOTE`."""
    from . import detectors
    places: set[tuple[str, int, str]] = set()
    marked: list[dict[str, Any]] = []
    for asset in scan_result.get("protocol_findings") or []:
        # A backend whose certificate is not checked is TLS configuration, but of the
        # client side of a hop: not where a connection from outside terminates.
        if asset.get("basis") == "configured_verification":
            continue
        if (asset.get("protocol") == "tls"
                and not detectors._excerpt_is_comment(asset["path"], asset.get("excerpt", ""))):
            places.add((asset["path"], asset["line"],
                        "configured_listener" if asset.get("basis") == "configured_listener"
                        else "configured_protocol"))
            marked.append(asset)
    for key in ("source_code_findings", "ci_pipeline_findings", "iac_findings"):
        for item in scan_result.get(key) or []:
            if item.get("evidence_kind") == "comment":
                continue
            excerpt = item.get("excerpt", "")
            if _group_setting(excerpt):
                places.add((item["path"], item["line"], "configured_group"))
                marked.append(item)
            elif _cipher_setting(excerpt):
                places.add((item["path"], item["line"], "configured_cipher_suite"))
                marked.append(item)
    for group in scan_result.get("tls_group_findings") or []:
        places.add((group["path"], group["line"], "configured_group"))
        marked.append(group)
    for item in scan_result.get("static_rsa_kex_findings") or []:
        places.add((item["path"], item["line"], "configured_cipher_suite"))
        marked.append(item)
    if not places:
        return None
    for item in marked:
        item["tls_termination"] = TLS_SETTING_NOTE
    return {
        "statement": TLS_TERMINATION,
        "configured_in": [{"path": p, "line": n, "basis": b} for p, n, b in sorted(places)],
    }
