"""Detection patterns for classical crypto usage and CI signing commands."""

from __future__ import annotations

import bisect
import fnmatch
import functools
import hashlib
import json
import os
import posixpath
import re
import subprocess
import stat
import sys
from itertools import accumulate
from pathlib import Path
from typing import Any

from . import _warm

# The rules' regexes compile through the cache of _warm until the end of this module.
_warm.start_regex()

from . import energy, framework_keys, tlspolicy
from . import (aws_tls, components, config_values, dnssec, filecalls, fortios, ike, indirection, jcachoice, k8ssecret, keycalls, keydetails, keyuse, libcalls,
               jskeys, linegate, mqsc, noise, oids, oldtls, openpgp, opcua, plist, protover, registry, rubypkey, secsettings, serverxml, snk, statements, suppression, versionrole,
               switches,
               wireguard)
from . import grammar, handed, narrowed, nesting, notuse, plain, rust_tests
from .classifier import _PQC_SCHEMES
from .assets import is_lockfile
from .assets import ANDROID_NSC_MARKER, android_pins
from .assets import _HAPROXY_CIPHERS, _HAPROXY_CURVES, _NTS_CURVES, _TLS_CIPHER_SETTING, _TLS_GROUP_SETTING
from .assets import _DEPRECATED_TLS, _FOLDS_TO_ASCII, _TLS_VERSION, _tls_version_name, GROUP_CONSTANT
from .assets import (_COMMENT_START, _before_its_comment, _cipher_setting, _group_setting, image_pins, is_manifest,
                     os_packages,
                     dockerfile_pins, library_support, names_none_of, pinned_versions,
                     scan_encrypted_at_rest, scan_hybrid_groups, scan_manifest, scan_openssl_fips, scan_openssl_cnf_keys,
                     scan_ike_proposals, scan_protocols, scan_security_level, SECLEVEL_SETTING, upstream_hop, scan_ssh_kex, scan_static_rsa_kex,
                     scan_tls_groups,
                     scan_tls_listeners, static_rsa_positions, yaml_list_settings)
from .certificates import (BASE64_PEM_MARK, byte_array_public_keys, c_array_private_keys, vboot_private_key, decode_text, embedded_material, is_certificate_file, is_undecoded, key_in_source, key_body_follows, not_text, KEY_BLOCK_NOT_WHOLE,
                           looks_like_key_file, scan_certificate_file, small_scalar_keys,
                           unparsed_material, SMALL_SCALAR_BOUND)
from . import pathname
from .declared import JS as _JS, _C_LIKE, _File
from .literals import quiet as _told, take_gave_up as literals_gave_up, without_comments

SOURCE_EXTENSIONS = {
    ".py", ".go", ".js", ".ts", ".java", ".rb", ".rake", ".php", ".c", ".cpp", ".cs", ".sh",
    # C and C++ headers. Declarations live here, and in a C codebase they are
    # roughly half the tree -- reading .c but not .h reports a fraction of the
    # file count as if it were the whole language.
    ".h", ".hpp", ".hh", ".cc", ".cxx",
    # Measured on five real trees: these carried 1,600 findings the scan never saw.
    # `.inc` holds the assembly and C fragments of implementations (OpenSSL's ML-DSA
    # among them), `.t` is a Perl test recipe -- tests are code, and skipping them
    # silently is the practice this scanner argues against -- and `.in`/`.cmake`
    # are build files that enumerate which algorithms the tree implements at all.
    ".inc", ".t", ".in", ".cmake",
    # PowerShell and Perl. .sh was already here, so leaving these out was an
    # oversight rather than a scope decision: a Windows estate keeps its
    # certificate handling in .ps1, and OpenSSL's build is Perl.
    ".ps1", ".psm1", ".pl", ".pm",
    # Smart contracts and chain tooling
    ".sol", ".rs", ".move", ".cairo",
    ".vy",  # row 567: Vyper contracts
    ".circom",  # row 590: circom circuits (circomlib's EdDSA verifiers over Baby Jubjub)
    # JVM languages other than Java, and the ES-module spellings of JavaScript.
    # Measured on a rival's labelled corpus: eight of its 176 labels sit in .kt and
    # .mjs files, and this scanner opened none of them -- the single largest hole in
    # its recall, and a reading gap rather than a detection one. Its own
    # files_skipped_by_type named them all along.
    ".kt", ".kts", ".scala", ".sc", ".groovy",
    ".mjs", ".cjs", ".mts", ".cts",
    # React's JSX and TSX: a WebCrypto call in a component was "type not claimed"
    # (ZA-OPRAVYANE row 96), though the comment rules already knew both.
    ".jsx", ".tsx",
    # Row 483: an iOS app's Swift was "type not claimed" (mobile-proba), though the comment
    # rules already knew it.
    ".swift",
    # Batch 0.42.0 (ZA-OPRAVYANE rows 308, 387, 388), measured on real trees where each was
    # "type not claimed": the other shells' spellings and Windows batch files carry the
    # same `openssl genrsa` and `signtool` lines as .sh; Visual Basic and F# call the same
    # System.Security.Cryptography APIs as C#; a PowerShell data file (.psd1) is
    # PowerShell syntax. Limits: VB's `'` comment and batch `::` are not told from code
    # (`REM` is, by _COMMENT_LINE).
    ".bash", ".zsh", ".ksh", ".bat", ".cmd", ".vb", ".fs", ".fsx", ".psd1",
}

EXCLUDED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "vendor", "dist", "build", ".tox", "target",
    # Test caches are generated, like the rest of this set. Counting them pads the
    # denominator with files no reader cares about, which weakens the one number
    # this scanner exists to state honestly.
    ".pytest_cache", ".mypy_cache", ".ruff_cache",
}

# Row 507: how `vendor` is excluded, as the coverage block declares it (iter_repo_files).
VENDOR_RULE = "vendor (at the root, or beside a package manifest)"

CI_CONFIG_FILENAMES = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml"}

IAC_EXTENSIONS = {".tf", ".tfvars"}

# Where cryptographic choices are configured rather than written. A TLS or SSH
# hybrid group -- X25519MLKEM768, mlkem768x25519-sha256 -- is almost never a
# string in code; it is a line in nginx.conf or sshd_config. Scanning only source
# meant the whole RFC 10024 vocabulary could be deployed and stay invisible.
CONFIG_EXTENSIONS = {".conf", ".cnf", ".ini", ".toml", ".properties", ".cfg",
                     # HCL configures Vault and Terraform; JSON carries cipher-suite
                     # lists and algorithm names in service configuration.
                     ".hcl", ".json",
                     # A DNS zone file: its DNSKEY, DS and RRSIG records name the
                     # algorithm the zone is signed with by number (see dnssec.py).
                     ".zone",
                     # IBM MQ's command scripts: a channel's SSLCIPH names its CipherSpec,
                     # an IANA suite name (ZA-OPRAVYANE row 202).
                     ".mqsc",
                     # Batch 0.42.0: make fragments (`.mk`, row 308), the registry exports
                     # that carry SCHANNEL and cipher-order policy (`.reg`, row 386), and
                     # Windows build and request files whose lines name algorithms and
                     # signing steps: certreq `.inf`, MSBuild `.vcxproj`/`.props`/
                     # `.targets`, WiX `.wxs` (row 387).
                     ".mk", ".reg", ".inf", ".vcxproj", ".props", ".targets", ".wxs",
                     # Helm's template partials: "_helpers.tpl" is "the default location
                     # for template partials" (helm.sh named templates; row 309). Read as
                     # the configuration they render into, as Jinja templates are.
                     ".tpl", ".gotmpl",
                     # Row 498: see DEVICE_TREE_EXTENSIONS.
                     ".its", ".dts", ".dtsi", ".dtso"}

# Row 498: U-Boot's FIT image sources and device trees, where a signature node names its
# algorithm (`algo = "sha256,rsa3072"`; doc/usage/fit/signature.rst) and the key it is checked
# with (`key-name-hint`), and a board's `configs/<board>_defconfig` (`CONFIG_RSA=y`). Claimed
# as configuration and read by the algorithm rules only (see _read_one): U-Boot holds 11,500
# of them, and the TLS, IKE and IaC readers of a configuration file found nothing in them.
DEVICE_TREE_EXTENSIONS = {".its", ".dts", ".dtsi", ".dtso"}
# Row 913 (a): also the exact name `defconfig` (hostap's hostapd/defconfig, wpa_supplicant/defconfig)
# and `.config`, the Kconfig output (`make menuconfig`, hostap's copy of its defconfig), with the
# same `=y` / `=n` / `# CONFIG_X is not set` lines. Not every `*.config`: web.config is .NET's.
DEFCONFIG_NAME = re.compile(r"^(?:[\w.-]+_)?defconfig$|^\.config$")

# Row 507: key files of two formats. Chromium vboot's keys (U-Boot doc/chromium/files/devkeys/):
# a .vbprivk is read from its DER; a .vbpubk or .keyblock (vboot's packed-key layout) is claimed
# and named as not decoded. And a public key as a byte array, MCUboot's `*_pub_key-rs.txt`.
VBOOT_KEY_EXTENSIONS = {".vbprivk", ".vbpubk", ".keyblock"}
BYTE_ARRAY_KEY_NAME = re.compile(r"^[\w.-]+-rs\.txt$")

# .NET's configuration files, by name: web.config, app.config, machine.config, IIS's
# applicationHost.config, and their transforms (Web.Release.config). Not every `.config`:
# packages.config and nuget.config are manifests (row 386).
DOTNET_CONFIG_NAME = re.compile(r"^(?:web|app|machine|applicationhost)(?:\.[\w-]+)?\.config$",
                                re.IGNORECASE)

# Scripts and build files read for signing commands as a pipeline is (ZA-OPRAVYANE rows 34,
# 308, 387).
SIGNING_SCRIPT_EXTENSIONS = {".sh", ".bash", ".zsh", ".ksh", ".bat", ".cmd",
                             ".csproj", ".vcxproj", ".props", ".targets", ".mk",
                             # sign/NET closure (zatv-a): a VB.NET project signs as a C# one does.
                             ".vbproj"}

# Row 912: read for signing steps as a .mk file is.
MAKEFILE_NAMES = {"Makefile", "makefile", "GNUmakefile"}

# The same files that carry no extension at all.
CONFIG_FILENAMES = {"sshd_config", "ssh_config", "ssl.conf", "krb5.conf",
                    # The JDK's own policy file: it names algorithms, and
                    # jdk.tls.disabledAlgorithms is where a Java estate records
                    # what it has switched off.
                    "java.security", "java.policy",
                    # Build files list the algorithm sources a tree compiles.
                    "Makefile", "makefile", "GNUmakefile", "CMakeLists.txt",
                    # SSH key inventories: the key type is named on every line.
                    "known_hosts", "authorized_keys",
                    # Container builds pass the algorithms as build arguments
                    # (`ARG SIG_ALG="mldsa65"`; oqs-demos keeps 17 such files), Kconfig
                    # selects a bootloader's signature type, and a Caddyfile is a TLS
                    # server's whole configuration (ZA-OPRAVYANE rows 79 and 52).
                    "Dockerfile", "Containerfile", "Kconfig", "Caddyfile",
                    # A Go workspace: its godebug lines set the programs' GODEBUG
                    # (go.dev/doc/godebug; external/Go, 24.11.2026).
                    "go.work",
                    # Postfix's main.cf and master.cf: its TLS protocols, ciphers and curves
                    # (postconf(5); ZA-OPRAVYANE row 336).
                    "main.cf", "master.cf",
                    # OpenID Connect Discovery 1.0, 4: "a JSON document ... at the path formed
                    # by concatenating the string /.well-known/openid-configuration"; it lists
                    # the JWS algorithms (id_token_signing_alg_values_supported; row 352).
                    "openid-configuration",
                    # RabbitMQ's Erlang-term configuration (row 1020).
                    "rabbitmq.config", "advanced.config"}

# The same names with a variant after them (Dockerfile-QUIC, Dockerfile.alpine,
# Kconfig.defconfig) or before them (nginx.Dockerfile).
CONFIG_FILENAME_PATTERN = re.compile(
    r"^(?:Dockerfile|Containerfile|Kconfig)[-.][\w.-]+$|^[\w.-]+\.(?:Dockerfile|Containerfile)$|"
    # ESP-IDF's project configuration: sdkconfig, sdkconfig.defaults and
    # sdkconfig.defaults.TARGET_NAME (ESP-IDF build system guide; ZA-OPRAVYANE row 304).
    r"^sdkconfig(?:\.[\w.-]+)?$|"
    # Row 498: a U-Boot or Linux board configuration, `configs/<board>_defconfig`; row 913 (a):
    # the exact name `defconfig` and the Kconfig output `.config` (DEFCONFIG_NAME).
    r"^(?:[\w.-]+_)?defconfig$|^\.config$|"
    # An alternate java.security, as `-Djava.security.properties=<URL>` applies one
    # (`java.security.override`; ZA-OPRAVYANE row 222).
    r"^java\.security\.[\w.-]+$|"
    # Row 468 (QCI CBOM-Benchmark 2.6.6): `sshd_config_pq` was type_not_claimed and its
    # mlkem768x25519 and sntrup761x25519 lines unread. A variant after the name
    # (sshd_config_pq, sshd_config.bastion, ssh_config-prod) or before it (bastion.sshd_config).
    # Not OpenSSH's own manual pages, sshd_config.5 / ssh_config.0, which describe every
    # algorithm and configure none; not documentation (sshd_config.md, ssh_config.5.html); and
    # not a file whose extension another type claims (ssh_config.py is source, and stays so).
    r"^(?!.*\.(?i:[0-9]|" + "|".join(sorted(
        re.escape(e.lstrip(".")) for e in SOURCE_EXTENSIONS | CONFIG_EXTENSIONS | {
            ".md", ".markdown", ".txt", ".rst", ".pod", ".html", ".htm", ".adoc", ".pdf",
            ".gz", ".xz", ".bz2", ".zip"})) + r")$)"
    r"(?:sshd|ssh)_config[-_.][\w.-]+$|^[\w.-]+\.(?:sshd|ssh)_config$")

# Directories whose files are configuration without an extension: FreeRADIUS keeps its
# EAP-TLS settings in raddb/mods-available/eap (ZA-OPRAVYANE row 103), and Debian's nginx
# and Apache keep their sites as sites-available/default.
CONFIG_DIRECTORIES = {"mods-available", "mods-enabled", "sites-available", "sites-enabled"}

# Ansible's and Salt's Jinja templates are the configuration a host will run:
# `sites-default.conf.j2` becomes nginx's site, `sshd_config.j2` the daemon's. All were "type
# not claimed" -- 357 of kolla-ansible's files, every nginx and sshd template of the round-3
# DEV corpus (qrp-pokazateli kragg-3). A template is read as the file it renders; one whose
# rendered name no type claims is read as configuration, unless it renders documentation.
TEMPLATE_SUFFIXES = (".j2", ".jinja2", ".jinja")
TEMPLATE_DOCUMENTS = {".md", ".rst", ".txt", ".html", ".htm", ".adoc"}


def rendered_path(path: Path) -> Path:
    """The file a Jinja template renders (`nginx.conf.j2` -> `nginx.conf`); else `path`."""
    lower = path.name.lower()
    for suffix in TEMPLATE_SUFFIXES:
        if lower.endswith(suffix) and len(lower) > len(suffix):
            return path.with_name(path.name[:-len(suffix)])
    return path


# Row 816: a file written to be copied and edited -- Asterisk's `make samples` installs
# `configs/samples/pjsip.conf.sample` as `/etc/asterisk/pjsip.conf` (Makefile, `samples`), a
# dotenv `.env.example`, PHPUnit's `phpunit.xml.dist`, gomplate's and Terraform's `*.tmpl` and
# `*.template`. It is read as the file it is a template of and never counted as what runs.
SAMPLE_SUFFIXES = (".sample", ".example", ".dist", ".template", ".tmpl")
SAMPLE_RULE = "template"
SAMPLES_MEANING = (
    "files read as the file they are a template of (*.sample, *.example, *.dist, *.template, *.tmpl "
    "over a type this scan claims): what they name is what the file made from them would set, not "
    "what runs. Their algorithms are in evidence with not_a_use_rule `template` and count in no "
    "finding; every other line that would have been a row is listed here by its kind; a private key "
    "that parsed is key material wherever it lies and stays in evidence.embedded_keys")


def _sample_of(path: Path, repo_path: Path) -> Path | None:
    """The file this one is a template of, where its name or extension is one the scan claims."""
    lower = path.name.lower()
    for suffix in SAMPLE_SUFFIXES:
        if lower.endswith(suffix) and len(lower) > len(suffix):
            of = path.with_name(path.name[:-len(suffix)])
            # tests/test_readiness_not_established.py pins `Caddyfile.tmpl` as a file not read.
            if suffix == ".tmpl" and "." not in of.name and not _claimed_by_type(path, repo_path):
                return None
            return of if _claimed_by_type(of, repo_path) else None
    return None


def _claimed_by_type(path: Path, repo_path: Path) -> bool:
    """Whether the file's name or extension is one this scan reads."""
    suffix = pathname.suffix(path).lower()
    return (is_ci_config_file(path, repo_path)
            or suffix in IAC_EXTENSIONS or suffix in SOURCE_EXTENSIONS
            or suffix in {".yaml", ".yml"} or is_config_file(path)
            or is_certificate_file(path) or is_manifest(path)
            or suffix == ".snk" or suffix in openpgp.KEY_EXTENSIONS
            or path.name == "KEYS" or suffix == ".plist"
            or suffix in VBOOT_KEY_EXTENSIONS
            or bool(BYTE_ARRAY_KEY_NAME.match(path.name)))

# (algorithm, description, compiled regex matched against a single source line)
# Test code, named rather than judged. Measured 2026-09-26: comparing this scanner
# against a calibrated classifier on certbot gave 42 disagreements and **33 sat in test
# code**. Neither reference corpus can settle whether a fixture is an asset -- qscan's
# recall benchmark and the cryben corpus of Näther & Hirsch are both 100% synthetic
# fixtures with no test/production distinction -- so there is no convention to follow
# and the scanner does not invent one.
#
# A fixture's RSA key is real RSA and stays in the inventory. Whether it belongs in a
# particular migration plan is the reader's call, and they can only make it if the
# document says which is which. Same answer as coverage: name it, do not drop it.
#
# ⚠️ The rule is path shape, which is a convention and not a fact. It is reported with
# the counts, so a number can be read together with what produced it.
TEST_PATH_RULE = ("a path component named test/tests/testing/spec/specs/fixtures/"
                  "testdata/unittest/unittests/regress/regression, or a file named test_*, conftest, *_test, *.test.*, "
                  "*Test, *Tests, *_spec, *.spec, or as test vectors (*_test_vectors, "
                  "*-test-vectors, *testvectors, *TestVectors)" + rust_tests.RULE)
# Row 726 (07.12.2026): OpenSSH keeps its tests under regress/ and regress/unittests/, and the
# signing commands of regress/unittests/sshsig/mktestdata.sh counted outside test code.
_TEST_DIRS = {"test", "tests", "testing", "spec", "specs", "fixtures", "testdata",
              "unittest", "unittests", "regress", "regression"}
# Row 657 (30.11.2026): bitcoin's bip352_send_and_receive_test_vectors.json held 119 private keys in
# hex that counted as findings outside test code. A file named as test vectors is test material.
_TEST_FILE = re.compile(r"^(?:test_|conftest$)|(?:_test|\.test|Test|Tests|_spec|\.spec)$"
                        r"|(?:^|[_-])test[_-]?vectors?$|TestVectors?$")


@functools.lru_cache(maxsize=4096)
def in_test_code(rel_path: str) -> bool:
    """Whether a path is test code by `TEST_PATH_RULE`. Declared, not guessed silently.
    Asked once per finding of a file, so its answer is kept per path (release 3c)."""
    parts = rel_path.replace("\\", "/").split("/")
    # A directory is judged by the same shape as a file, so .NET's `App.Tests/` and
    # Go's `pkg/testdata/` both land, and `src/latest/` does not.
    if any(part.lower() in _TEST_DIRS or _TEST_FILE.search(part) for part in parts[:-1]):
        return True
    name = parts[-1]
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return bool(_TEST_FILE.search(stem))


def text_reader(root: Path) -> Any:
    """The core's reader for a module: the text of a path the scan read, or None. A module opens
    no file itself."""
    def read(rel: str) -> str | None:
        try:
            return decode_text((root / rel).read_bytes())
        except OSError:
            return None
    return read


# Description of the rule for "kyber" with no identifier around it.
EXPERIMENTAL_SSH_MLDSA = ("OpenSSH 10.4 experimental ML-DSA-44-Ed25519 key type "
                          "(@openssh.com), not the one 10.6 enabled")
_CREATE_ECDH = re.compile(r"\bcreateECDH\(\s*[\"'`]$")
# Rows 415, 416: the round-3 submissions under their own library names. ML-DSA and SLH-DSA skip
# the matches inside these, as they do inside the experimental SSH key type.
PRE_STANDARD_DILITHIUM = ("round-3 CRYSTALS-Dilithium by a Bouncy Castle class or package "
                          "(crystals.dilithium), not FIPS 204 ML-DSA")
PRE_STANDARD_SPHINCS = "round-3 SPHINCS+ by a liboqs or Bouncy Castle name, not FIPS 205 SLH-DSA"
# Found on the corpus (25.11.2026): `...KzgHVZhepA==` in a certificate bundle and a JWS in a test
# fixture read as KZG. A match inside a run of base64 (or base64url) characters of 20 or more, with a digit and
# both cases in it, is no name.
_BASE64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")


def _in_base64_run(text: str, m: "re.Match") -> bool:
    a, b = m.start(), m.end()
    while a > 0 and text[a - 1] in _BASE64_CHARS:
        a -= 1
    while b < len(text) and text[b] in _BASE64_CHARS:
        b += 1
    run = text[a:b]
    return (len(run) >= 20 and any(c.isdigit() for c in run)
            and any(c.isupper() for c in run) and any(c.islower() for c in run))


# Rows 562, 563: the pairing curve a Pairing rule's name gives.
PAIRING_BN254 = "Pairing: the pairing-friendly curve BN254 (alt_bn128)"
ACME_KEY_TYPE = "named as the key type of the certificates an ACME client requests"
PAIRING_EIP4844_KZG = "Pairing: KZG commitments of EIP-4844 (c-kzg-4844, over BLS12-381)"
PAIRING_CURVES = {PAIRING_BN254: "BN254", PAIRING_EIP4844_KZG: "BLS12-381"}
# Row 1044: a pairing-friendly curve named is a curve -- commitments, SNARKs, BBS+, IBE and BLS
# signatures are all built on it -- and a signature only where a signing or verifying call stands.
# The curves and their spellings, from the libraries' own lists (read 29.12.2026): gnark-crypto
# ecc/ (bls12-377, bls12-381, bls24-315, bls24-317, bw6-633, bw6-761), arkworks algebra curves/
# (bls12_377, bls12_381, bw6_761, bw6_767, cp6_782, mnt4_298, mnt4_753, mnt6_298, mnt6_753), mcl
# curve_type.h (MCL_BN382, MCL_BN462, MCL_BLS12_461, MCL_BLS12_377), relic_ep.h (BN_P254, B12_P381,
# B24_P315 ...), Apache Milagro AMCL (FP256BN, BLS381). blst is BLS12-381 only ("Multilingual
# BLS12-381 signature library", README): its name alone is the curve, its sign and verify calls
# are the signature.
_PAIRING_FRIENDLY = (
    ("BLS12-381", r"bls12[-_]?381|\bB12[-_]P381\b|\bBLS381\b|\bblst\b"),
    ("BLS12-377", r"bls12[-_]?377|\bB12[-_]P377\b"),
    ("BLS12-461", r"bls12[-_]?461|\bBLS461\b"),
    ("BLS24-315", r"bls24[-_]?315|\bB24[-_]P315\b"),
    ("BLS24-317", r"bls24[-_]?317|\bB24[-_]P317\b"),
    ("BLS48-581", r"bls48[-_]?581"),
    ("BW6-633", r"(?<![a-z0-9])bw6[-_]?633"),
    ("BW6-761", r"(?<![a-z0-9])bw6[-_]?761"),
    ("BW6-767", r"(?<![a-z0-9])bw6[-_]?767"),
    ("CP6-782", r"(?<![a-z0-9])cp6[-_]?782"),
    ("MNT4-298", r"(?<![a-z0-9])mnt4[-_]?298"),
    ("MNT4-753", r"(?<![a-z0-9])mnt4[-_]?753"),
    ("MNT6-298", r"(?<![a-z0-9])mnt6[-_]?298"),
    ("MNT6-753", r"(?<![a-z0-9])mnt6[-_]?753"),
    ("BN382", r"(?<![a-z0-9])bn_?382(?![0-9])|\bBN[-_]P382\b"),
    ("BN462", r"(?<![a-z0-9])bn_?462(?![0-9])"),
    ("FP256BN", r"(?<![a-z0-9])fp256bn(?![a-z0-9])"),
)
PAIRING_CURVE_RULE = "Pairing: the pairing-friendly curve %s"
PAIRING_CURVES.update({PAIRING_CURVE_RULE % curve: curve for curve, _ in _PAIRING_FRIENDLY})
# The curve with a signing word in the same name or call (`bls12381.Aggregate(parts)`,
# `bls12381_min_sig_verify`, `Bls12381Signature`), not a proof system's verifier over it
# (`groth16_bls12381.Verify`, `bls12_381_verify_proof`).
_BLS12_SIGNS = (r"(?<!groth16[-_/])(?<!plonk[-_/])(?<!fflonk[-_/])(?<!kzg[-_/])bls12[-_]?381"
                r"(?:\w|\.|::|->){0,40}?(?:sign(?!ed|um|if)|sig(?!(?-i:[a-z]))|aggregat|"
                r"verif(?:y|ied|ication)(?![_.]?(?:ing|proof|kzg|groth|plonk|opening|pairing)))|"
                r"(?<!(?-i:[a-z]))(?:sign|verify|aggregate)_?bls12[-_]?381"
                r"(?!\w*(?:proof|kzg|groth|plonk|opening|pairing))")
PAIRING_KZG_WORD = "Pairing: a KZG polynomial commitment (pairing-checked)"

GENERALIZED_XMSS = ("Generalized XMSS (leanSig / hash-sig, ePrint 2025/055), not RFC 8391 / "
                    "SP 800-208 XMSS")
KYBER_BY_NAME_ONLY = "Kyber named without an identifier (round-3 Kyber, or an old name for ML-KEM)"
# Read in .rs files only (scan_source_file): elsewhere `rsa_` and `_dsa_` are too often a
# variable's word for a value it does not hold.
RUST_RSA_WORD = "RSA named by a Rust name, module or feature (rsa_to_pkcs8, mod rsa)"
RUST_DSA_WORD = "DSA named by a Rust name, module or feature (decode_dsa, mod dsa)"
RUST_ONLY = frozenset({RUST_RSA_WORD, RUST_DSA_WORD})
# Read in configuration only (scan_source_file with cipher_exclusions): a key file named in
# sshd_config or an Ansible var is the key the host serves; in code, a name in a list.
SSH_RSA_KEY_FILE = "RSA named by an SSH key file name (ssh_host_rsa_key, id_rsa)"
SSH_DSA_KEY_FILE = "DSA named by an SSH key file name (ssh_host_dsa_key, id_dsa)"
CONFIG_ONLY = frozenset({SSH_RSA_KEY_FILE, SSH_DSA_KEY_FILE})

SHA1_COMPOUND_NAME = "SHA-1 named in a compound name"
SECP256K1_RULE = "secp256k1 (ECDSA) usage"
# The description of the CNG macro rule below (`BCRYPT_RSA_ALGORITHM`), read by _cng_key_pair_size.
CNG_MACRO_RULE = "%s named by its CNG algorithm identifier macro"

# Row 1049: what may follow `3DES` with no boundary between -- a cipher mode or an API word
# (`3desede`, `3DESEDECBC`, `3deskey`) or a camelCase word (`3DESCipher`); any other lower-case
# letter or run of capitals goes on an English word (3Destination, 3DESIGN).
_GLUED_AFTER_DES = (r"(?:(?=ede|cbc|cfb|ofb|ecb|ctr|cmac|hmac|mac|enc|dec(?!e)|crypt|key|wrap|cipher|with|and|kek|"
                    r"iv|lib|aes|md5|sha|rsa|x(?-i:[^a-z]))|(?!(?-i:[a-z]|[A-Z]{2}|K(?![a-z]))))")

ALGORITHM_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    # Row 708 (06.12.2026): the key of the certificate an ACME client requests. Traefik's
    # `keyType` (EC256, EC384, RSA2048, RSA4096, RSA8192) in its file (YAML/TOML), as a CLI flag
    # (`--certificatesresolvers.<x>.acme.keytype=EC256`) and in the environment
    # (`TRAEFIK_CERTIFICATESRESOLVERS_<X>_ACME_KEYTYPE`); lego's `--key-type` (ec256, ec384,
    # rsa2048 ... rsa8192); certbot's `--key-type rsa|ecdsa`, `--elliptic-curve`, `--rsa-key-size`
    # (and the same keys in cli.ini). Names as each client documents them (pages not re-read for
    # this row, И). The size or curve is read from the value (_acme_key_sizes). Caddy's
    # `key_type` was already read (_key_type_values). A Traefik resolver without keyType
    # requests RSA4096 by default; that default is not reported here.
    ("ECDSA", "ECDSA " + ACME_KEY_TYPE, re.compile(
        r"(?<![A-Za-z])(?i:keytype)[\"']?\s*[:=]\s*[\"']?EC(?:256|384)\b|"
        r"--key-type[= ]+[\"']?ec(?:256|384)\b|"
        r"(?:--|^\s*)key-type\s*[= ]\s*[\"']?ecdsa\b|(?:--|^\s*)elliptic-curve\s*[= ]\s*[\"']?secp(?:256|384|521)r1\b",
        re.MULTILINE)),
    ("RSA", "RSA " + ACME_KEY_TYPE, re.compile(
        r"(?<![A-Za-z])(?i:keytype)[\"']?\s*[:=]\s*[\"']?RSA(?:2048|4096|8192)\b|"
        r"--key-type[= ]+[\"']?rsa(?:2048|3072|4096|8192)\b|"
        r"(?:--|^\s*)key-type\s*[= ]\s*[\"']?rsa\b|(?:--|^\s*)rsa-key-size\s*[= ]\s*\d{4}\b",
        re.MULTILINE)),
    # Row 718 (06.12.2026): mail signing (DKIM), whose public key is published in DNS -- a zone's
    # TXT record, the same record in Terraform/CloudFormation/Pulumi, and the signer's
    # configuration (OpenDKIM `SignatureAlgorithm`, rspamd `algorithm`... as RFC 6376 / RFC 8463
    # name them). A key record (RFC 6376 section 3.6.1) is `v=DKIM1` with a `p=` key; its `k=` is
    # rsa (the default when it is absent) or ed25519 (RFC 8463). An empty `p=` is a revoked key
    # (the key's base64 itself is blanked before the rules read the line: _BLOB).
    # The RSA key's size is read from the base64 SubjectPublicKeyInfo in `p=` (key_size_on_line).
    # Before "RSA usage", which would take the line first.
    ("Ed25519", "Ed25519 named by a DKIM key record (k=ed25519)", re.compile(
        r"\bv=DKIM1\b(?![^\n]*\bp=\s*[;\"'])[^\n]*?\bk=ed25519\b", re.IGNORECASE)),
    ("RSA", "RSA named by a DKIM key record (k=rsa, or no k=)", re.compile(
        r"\bv=DKIM1\b(?![^\n]*\bk=ed25519)(?![^\n]*\bp=\s*[;\"'])", re.IGNORECASE)),
    ("RSA", "RSA named as a DKIM signing algorithm", re.compile(
        r"^\s*(?:SignatureAlgorithm\s+|sign_algorithm\s*[=:]\s*[\"']?|"
        r"dkim[\w.-]*algorithm\s*[=:]\s*[\"']?)rsa-sha(?:1|256)\b", re.IGNORECASE | re.MULTILINE)),
    ("Ed25519", "Ed25519 named as a DKIM signing algorithm", re.compile(
        r"^\s*(?:SignatureAlgorithm\s+|sign_algorithm\s*[=:]\s*[\"']?|"
        r"dkim[\w.-]*algorithm\s*[=:]\s*[\"']?)ed25519-sha256\b", re.IGNORECASE | re.MULTILINE)),
    ("RSA", "RSA usage", re.compile(
        r"Crypto\.PublicKey\.RSA|Crypto\.PublicKey\s+import\s+RSA|"
        r"hazmat\.primitives\.asymmetric\.rsa|crypto/rsa|"
        # The same library imported the way Python actually writes it. The dotted
        # form above only reaches `asymmetric.rsa`; the common import is
        # `from ... asymmetric import rsa`, with the module name after a space
        # and often in a comma list. Measured on certbot: 5 lines used the
        # import form and 6 called the module, and every one of them was
        # invisible to this rule.
        r"asymmetric\s+import\s+[^\n#]*\brsa\b|"
        r"\brsa\.generate_private_key\b|"
        # Where the algorithm is actually used. Measured against Cryben: RSA
        # scored 0 of 11 on the exact line, because only the import was read.
        # Go's standard library, and the x509 helpers named after PKCS#1.
        r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|DecryptOAEP|"
        r"EncryptPKCS1v15|DecryptPKCS1v15|SignPSS|VerifyPSS|SignPKCS1v15|VerifyPKCS1v15)\b|"
        r"\bx509\.(?:Parse|Marshal)PKCS1(?:Private|Public)Key\b|"
        # Ruby, Java, Node, Rust, PKCS#11.
        r"OpenSSL::PKey::RSA\b|"
        r"\w*withRSA(?:andMGF1)?\b|Cipher\.getInstance\(\s*[\"']RSA[/\"']|"
        r"\bgenerateKeyPair(?:Sync)?\(\s*[\"']rsa(?:-pss)?[\"']|"
        # Node's RSA-only calls (doc/api/crypto.md) and node-forge's rsa namespace
        # (lib/rsa.js: forge.pki.rsa), ZA-OPRAVYANE row 69.
        r"\bcrypto\.(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\b|"
        r"\bforge\.pki\.rsa\b|\bpki\.rsa\.|"
        r"\bcreate(?:Sign|Verify)\(\s*[\"']RSA[-\w]*[\"']|"
        r"\bRsaPrivateKey\b|\bRsaPublicKey\b|"
        # josepy's RSA key classes, and the signature OIDs of Python's `cryptography`.
        # certbot loads its account keys as `jose.JWKRSA.load(...)` in 19 files and none
        # was a finding.
        r"\bJWKRSA\b|\bComparableRSAKey\b|\bRSA_WITH_(?:MD5|SHA)\w*|"
        # pycryptodome's RSA schemes (Crypto.Signature.pkcs1_15/pss/PKCS1_v1_5,
        # Crypto.Cipher.PKCS1_OAEP/PKCS1_v1_5; also packaged as Cryptodome) and
        # python-rsa's newkeys (rsa/key.py), ZA-OPRAVYANE row 71.
        r"Crypto(?:dome)?\.(?:Signature|Cipher)\s+import\s+[^\n#]*\b(?:pkcs1_15|pss|PKCS1_OAEP|PKCS1_v1_5)\b|"
        r"Crypto(?:dome)?\.(?:Signature\.(?:pkcs1_15|pss)|Cipher\.PKCS1_OAEP|(?:Signature|Cipher)\.PKCS1_v1_5)\b|"
        r"\bpkcs1_15\.new\b|\bPKCS1_OAEP\.new\b|\brsa\.newkeys\b|"
        r"\bCKM_RSA_\w+|"
        # The names protocols and APIs use for the key type itself. OpenSSH's default
        # algorithm list, sshd_config, Vault's key types and AWS key specs name RSA
        # this way and nothing else here reached them: every other family on those
        # lines was reported and RSA was not.
        r"(?<![A-Za-z])ssh-rsa(?![A-Za-z])|(?<![A-Za-z])rsa-sha2-(?:256|512)(?![0-9])|"
        r"(?<![A-Za-z])rsa[-_](?:1024|2048|3072|4096|7680|8192|15360)(?![0-9])|"
        r"\bRSA_(?:1024|2048|3072|4096|8192)\b|"
        # .NET / PowerShell factory: RSA.Create() and [System.Security.Cryptography.RSA]::Create()
        r"\bRSA\]?(?:::|\.)Create\s*\(|"
        # OpenSSL's low-level accessors, which a C tree uses far more than the
        # constructors: RSA_get0_key, RSA_set0_crt_params, EVP_PKEY_get1_RSA.
        r"\bRSA_(?:get|set)[01]_\w+|\bEVP_PKEY_get[01]_RSA\b|"
        r"KeyPairGenerator\.getInstance\(\s*[\"']RSA[\"']|openssl\s+genrsa|-newkey\s+rsa|"
        # C / OpenSSL: the library's own API, which is what a C tree actually contains.
        r"\bRSA_new\b|\bRSA_generate_key\w*|\bRSA_public_encrypt\b|\bRSA_private_decrypt\b|"
        # The signature pair and RSA without padding -- the raw oracle the 2026 forgery
        # needs (ePrint 2026/2131). 0.25 gave these a role, but a role is put only on a
        # finding, and none of the four was one: a line of its own was invisible.
        r"\bRSA_private_encrypt\b|\bRSA_public_decrypt\b|\bRSA_padding_add_none\b|\bRSA_NO_PADDING\b|"
        # The signing calls themselves, which a secure-boot verifier is made of: one
        # RSA_verify against a key fused at manufacture scanned as nothing (ZA-OPRAVYANE
        # row 34, 22.10.2026). Names from OpenSSL's include/openssl/rsa.h.
        r"\bRSA_(?:sign|verify)(?:_ASN1_OCTET_STRING)?\b|\bRSA_verify_PKCS1_PSS(?:_mgf1)?\b|"
        r"\bRSA_padding_(?:add|check)_(?:PKCS1_PSS(?:_mgf1)?|PKCS1_type_1|X931)\b|\bRSA_PKCS1_PSS_PADDING\b|"
        r"\bEVP_PKEY_RSA\b|\bEVP_RSA_gen\b|\bPEM_read_\w*RSA\w*|\bd2i_RSA\w*|"
        # The EVP control calls and the size accessor (include/openssl/rsa.h), and the
        # header itself (ZA-OPRAVYANE row 65).
        r"\bEVP_PKEY_CTX_set_rsa_\w+|\bRSA_size\s*\(|[<\"]openssl/rsa\.h[>\"]|"
        # Row 499: U-Boot's own RSA header (include/u-boot/rsa.h), and its FIT signature
        # algorithm names, `<hash>,rsa<bits>` (doc/usage/fit/sign-images.rst: "sha256,rsa2048";
        # tools/fdt_add_pubkey.c, `binman sign -a sha256,rsa4096`).
        r"[<\"]u-boot/rsa\.h[>\"]|(?<![A-Za-z0-9])sha(?:1|256|384|512),rsa(?:1024|2048|3072|4096)(?![0-9])|"
        # Row 498: U-Boot's RSA switched on in a defconfig, `CONFIG_RSA=y`, `CONFIG_SPL_RSA=y`
        # (lib/rsa/Kconfig); `# CONFIG_RSA is not set` is a switch off. Not the options under it
        # (`CONFIG_RSA_VERIFY=y` stays an identifier, row 203).
        r"^\s*CONFIG_(?:SPL_|TPL_|VPL_)?RSA=y\s*$|"
        # .NET / PowerShell: a Windows estate keeps its certificate handling here.
        r"\bRSACryptoServiceProvider\b|\bRSACng\b|\bRSAOpenSsl\b|\bRSA\.Create\b|"
        r"\bRSACertificateExtensions\b|\bGetRSAPublicKey\b|\bGetRSAPrivateKey\b|"
        r"\bCngAlgorithm\.Rsa\b|"                       # CngAlgorithm.cs, row 70
        # CryptoAPI's CryptGenKey with an RSA algorithm id (Learn, CryptGenKey; row 373).
        r"\bCryptGenKey\s*\([^,]*,\s*CALG_RSA_(?:KEYX|SIGN)\b|"
        r"-KeyAlgorithm\s+[\"']?RSA|"
        # The same parameter as a key of a splatted hashtable, as Learn's own examples of
        # New-SelfSignedCertificate write it: `KeyAlgorithm = 'RSA'`.
        r"^\s*KeyAlgorithm\s*=\s*[\"']RSA[\"']",
        re.IGNORECASE,
    )),
    ("DSA", "DSA usage", re.compile(
        r"Crypto\.PublicKey\s+import\s+DSA|"
        r"hazmat\.primitives\.asymmetric\.dsa|crypto/dsa|"
        r"asymmetric\s+import\s+[^\n#]*\bdsa\b|\bdsa\.generate_private_key\b|"
        # The call sites, as for RSA above. "withDSA" cannot reach withECDSA:
        # that text has no "withDSA" in it.
        # Not ML-DSA.Sign() or SLH-DSA.Sign(): those are the post-quantum
        # replacements, and naming them DSA is the worst way to be wrong.
        # Nor ml_dsa.sign / slh_dsa.sign, the same names with an underscore (row 78).
        r"(?<![A-Za-z_-])dsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\b|"
        r"OpenSSL::PKey::DSA\b|\w*withDSA\b|\bDsa::generate\b|\bDSA\.generate\b|"
        r"\bCKM_DSA_\w+|"
        r"KeyPairGenerator\.getInstance\(\s*[\"']DSA[\"']|openssl\s+dsaparam|"
        r"\bDSA_new\b|\bDSA_generate_key\w*|\bEVP_PKEY_DSA\b|"
        r"\bgenerateKeyPair(?:Sync)?\(\s*[\"']dsa[\"']|"     # Node, row 69
        r"\bDSSKey\b|"                                    # paramiko dsskey.py, row 71
        # include/openssl/dsa.h: the signing calls and the header (row 65).
        r"\bDSA_(?:do_)?(?:sign|verify)\b|[<\"]openssl/dsa\.h[>\"]|"
        r"\bDSACryptoServiceProvider\b|\bDSACng\b|\bDSA\.Create\b|"     # DSA.cs, row 70
        # PowerShell's [System.Security.Cryptography.DSA]::Create() (apiname/NET closure, zatv-a)
        r"\bDSA\]::Create\b|"
        r"(?<![A-Za-z])ssh-dss(?![A-Za-z])",
        re.IGNORECASE,
    )),
    # DNSSEC algorithm mnemonics (IANA DNSSEC Algorithm Numbers), as BIND's
    # dnssec-policy and dnssec-keygen -a, Knot's `algorithm:` and PowerDNS write them.
    # Before "ECDSA usage", so the curve the mnemonic names is kept (DNSSEC_CURVES).
    # ED25519, ED448 and MLDSA44 are already reached by their own rules below, and so is
    # PowerDNS's `ecdsa256`/`ecdsa384` -- by "ECDSA usage", without a curve: the same
    # word is an ordinary variable name in OpenSSH, where it means no DNSSEC algorithm.
    ("ECDSA", "ECDSA P-256 named by a DNSSEC algorithm (13, ECDSAP256SHA256)", re.compile(
        r"(?<![A-Za-z0-9])ECDSAP256SHA256(?![A-Za-z0-9])", re.IGNORECASE)),
    ("ECDSA", "ECDSA P-384 named by a DNSSEC algorithm (14, ECDSAP384SHA384)", re.compile(
        r"(?<![A-Za-z0-9])ECDSAP384SHA384(?![A-Za-z0-9])", re.IGNORECASE)),
    # Row 501: MCUboot's names. `SIGN_EC256` is its ECDSA P-256 signature, and `SIGN_EC384` P-384
    # (boot/bootutil/src/image_validate.c: either expects IMAGE_TLV_ECDSA_SIG); `MCUBOOT_SIGN_EC256`,
    # `BOOTUTIL_SIGN_EC256`, `CONFIG_ESP_SIGN_EC256`, mbed's `SIGNATURE_TYPE_EC256`. Its signing
    # key is `root-ec-p256.pem`, read only as the value of a signing-key file setting
    # (`CONFIG_ESP_SIGN_KEY_FILE`, `CONFIG_BOOT_SIGNATURE_KEY_FILE`), as `root-rsa-2048.pem`
    # already was by "RSA usage".
    ("ECDSA", "ECDSA P-256 named by MCUboot (SIGN_EC256, a root-ec-p256 signing key)", re.compile(
        r"(?<![A-Za-z0-9])SIGN(?:ATURE_TYPE)?_EC256(?![A-Za-z0-9])|"
        r"(?<![A-Za-z0-9])SIGN(?:ATURE)?_KEY_FILE\s*[=:]\s*[\"']?[\w./-]*(?<![A-Za-z0-9])ec-p256(?![0-9])")),
    ("ECDSA", "ECDSA P-384 named by MCUboot (SIGN_EC384)", re.compile(
        r"(?<![A-Za-z0-9])SIGN_EC384(?![A-Za-z0-9])")),
    # `ENC_EC256`: "The implemenation of ECIES-P256 is named ENC_EC256 in the source code"
    # (docs/encrypted_images.md); `MCUBOOT_ENCRYPT_EC256`, `CONFIG_BOOT_ENCRYPT_EC256`, and the
    # TLV `ENCEC256` (docs/design.md: IMAGE_TLV_ENC_EC256 0x32).
    ("ECDH", "ECDH P-256 named by MCUboot (ENC_EC256, ECIES-P256 key encryption)", re.compile(
        r"(?<![A-Za-z0-9])ENC(?:RYPT)?_?EC256(?![A-Za-z0-9])")),
    # Row 344: OpenSSL's signature-algorithm pairs, "algorithm+hash"
    # (https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/, SignatureAlgorithms); mod_ssl's own
    # example is `SSLOpenSSLConfCmd SignatureAlgorithms RSA+SHA384:ECDSA+SHA256`
    # (https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd).
    ("RSA", "RSA named in a signature-algorithm pair (RSA+SHA...)", re.compile(
        r"(?<![A-Za-z0-9])RSA(?:-PSS)?\+SHA(?:1|224|256|384|512)(?![A-Za-z0-9])")),
    ("DSA", "DSA named in a signature-algorithm pair (DSA+SHA...)", re.compile(
        r"(?<![A-Za-z0-9])DSA\+SHA(?:1|224|256|384|512)(?![A-Za-z0-9])")),
    # Row 1015 (930): the TLS 1.2 schemes of the IANA registry's names, as OpenSSL's sigalgs lists
    # spell them (`SSL_CTX_set1_sigalgs_list(ctx, "dsa_sha256")`).
    ("DSA", "DSA named as a TLS signature scheme (dsa_sha...)", re.compile(
        r"(?<![A-Za-z0-9_-])dsa_sha(?:256|384|512)(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("SHA1", "SHA-1 named in a signature-algorithm pair (...+SHA1)", re.compile(
        r"(?<![A-Za-z0-9])(?:RSA|RSA-PSS|DSA|ECDSA)\+SHA1(?![A-Za-z0-9])")),
    # Row 307: the mnemonic in upper case (IANA) or lower case (BIND's `algorithm rsasha256`),
    # never camelCase: `SecurityAlgorithms.RsaSha256` is the JOSE RS256 constant and `struct
    # RsaSha256` a type, neither DNSSEC.
    ("RSA", "RSA named by a DNSSEC algorithm (1, 5, 7, 8 or 10)", re.compile(
        r"(?<![A-Za-z0-9])(?:RSAMD5|RSASHA1(?:-NSEC3-SHA1)?|RSASHA256|RSASHA512|"
        r"rsamd5|rsasha1(?:-nsec3-sha1)?|rsasha256|rsasha512)(?![A-Za-z0-9])")),
    ("DSA", "DSA named by a DNSSEC algorithm (6, DSA-NSEC3-SHA1)", re.compile(
        r"(?<![A-Za-z0-9])DSA-NSEC3-SHA1(?![A-Za-z0-9])", re.IGNORECASE)),
    ("ECDSA", "ECDSA usage", re.compile(
        r"crypto/ecdsa|(?<![A-Za-z])ECDSA|"
        # C / OpenSSL.
        r"\bECDSA_do_sign\b|\bECDSA_sign\b|\bECDSA_verify\b|\bECDSA_SIG_\w+|"
        r"\w*withECDSA\b|"
        # .NET spells it ECDsa, so \bECDSA\b does not reach ECDsaCng or
        # ECDsaCertificateExtensions -- the exact call our own Windows agent makes.
        r"\bECDsaCng\b|\bECDsaOpenSsl\b|\bECDsa\.Create\b|"
        r"\bECDsaCertificateExtensions\b|\bGetECDsaPublicKey\b|\bGetECDsaPrivateKey\b",
        re.IGNORECASE,
    )),
    ("EC", "Elliptic curve usage", re.compile(
        r"hazmat\.primitives\.asymmetric\.ec\b|crypto/elliptic|"
        # The same library imported the way Python actually writes it. The dotted
        # form above only reaches `asymmetric.ec`; the common import is
        # `from ... asymmetric import ec`, with the module name after a space
        # and often in a comma list. Measured on certbot: 10 lines used the
        # import form and 16 called the module, and every one of them was
        # invisible to this rule.
        r"asymmetric\s+import\s+[^\n#]*\bec\b|"
        r"\bec\.(?:generate_private_key|derive_private_key|SECP\w+|SECT\w+)\b|"
        # The curve as an identifier: RustCrypto's p256/p384/p521 crates (`p256::SecretKey`)
        # and @noble/curves' NIST exports (src/nist.ts: `export const p256`), row 75.
        r"\bp(?:224|256|384|521)::|@noble/curves/(?:nist|p256|p384|p521)\b|"
        r"\bimport\s*\{[^}]*\bp(?:256|384|521)\b[^}]*\}\s*from\s*[\"']@noble/curves|"
        # pycryptodome's ECC module (Crypto/PublicKey/ECC.py), row 71.
        r"Crypto(?:dome)?\.PublicKey\s+import\s+[^\n#]*\bECC\b|Crypto(?:dome)?\.PublicKey\.ECC\b|"
        r"\bECC\.(?:generate|import_key|construct)\b|"
        r"KeyPairGenerator\.getInstance\(\s*[\"']EC[\"']|openssl\s+ecparam|"
        # OpenSSL spells its C API in capitals (row 984): under IGNORECASE `EC_POINT_\w+` read
        # SQIsign's isogeny arithmetic (`ec_point_t`, `ec_dbl`) as classical EC.
        # Its EC_POINT_ functions are lower-case after the prefix (EC_POINT_mul); a constant such
        # as SQIsign's `EC_POINT_ENCODED_BYTES` is not one.
        r"(?-i:\bEC_KEY_new\w*|\bEC_KEY_generate_key\b|\bEC_GROUP_new\w*|\bEVP_PKEY_EC\b|\bEC_POINT_[a-z]\w*)|"
        r"OpenSSL::PKey::EC\b|\bgenerateKeyPair(?:Sync)?\(\s*[\"']ec[\"']|"
        r"\bx509\.(?:Parse|Marshal)ECPrivateKey\b|"
        # Go names its NIST curves in crypto/elliptic; the curve is the algorithm.
        r"\belliptic\.P(?:224|256|384|521)\b|\becdh\.P(?:256|384|521)\b|"
        r"\bECCurve\.|\bECParameters\b|"
        # IKE proposal syntax: ecp384 is NIST P-384 and lives in swanctl.conf,
        # where a scanner reading only library calls never meets it.
        r"(?<![A-Za-z])ecp(?:192|224|256|384|521)(?![0-9])|"
        # The same NIST curve under the name TLS configuration actually writes.
        # `ec.SECP256R1` is seen, but `prime256v1` in an nginx `ssl_ecdh_curve`
        # or an OpenSSL `Groups =` line is a different spelling of P-256 and was
        # invisible -- found missing against the Olewinski et al. (ARES 2026)
        # ground truth. `secp256r1` also reaches Java `ECGenParameterSpec`. The
        # explicit r1/v1 suffix is what keeps secp256k1 routed to ECDSA below.
        r"(?<![A-Za-z])(?:prime(?:192|256)v1|secp(?:192|224|256|384|521)r1)(?![0-9])|"
        # The bare names OpenSSH and Java write for the same curves.
        r"(?<![A-Za-z])nistp(?:256|384|521)(?![0-9])",
        re.IGNORECASE,
    )),
    ("DH", "Diffie-Hellman usage", re.compile(
        # Not the tail of ECDiffieHellman, which is elliptic-curve and handled there.
        r"hazmat\.primitives\.asymmetric\.dh\b|crypto/dh\b|(?<!EC)Diffie[- ]?Hellman|"
        r"asymmetric\s+import\s+[^\n#]*\bdh\b|\bdh\.generate_parameters\b|"
        r"\bDH_new\b|\bDH_generate_key\b|\bEVP_PKEY_DH\b|"
        r"\bgenerateKeyPair(?:Sync)?\(\s*[\"']dh[\"']|"      # Node, row 69
        # include/openssl/dh.h and the RFC 7919 group NIDs (crypto/objects/objects.txt).
        # And the RFC 3526 ones DH_new_by_nid(3) lists, NID_modp_1536 ... NID_modp_8192
        # (keysize/C closure, zatv-a).
        r"\bDH_compute_key(?:_padded)?\b|\bNID_ffdhe\d+\b|\bNID_modp_\d{4}\b|[<\"]openssl/dh\.h[>\"]|"
        # Ruby, the Rust openssl crate, and BouncyCastle -- the vocabulary a rival
        # reads and this scanner did not. Fix #9 of the September comparison.
        r"\bdh\.compute_key\b|\bDh::generate_params\b|\bDh::from_params\b|"
        r"OpenSSL::PKey::DH\b|"                                # Ruby, row 412
        r"\bDHBasicAgreement\b|\bDHKeyPairGenerator\b|\bDHParametersGenerator\b|"
        # IKE modp groups: modp2048 is group 14, and Shor breaks it like any
        # finite-field Diffie-Hellman.
        r"(?<![A-Za-z])modp(?:768|1024|1536|2048|3072|4096|6144|8192)(?![0-9])|"   # 768: row 141
        # CryptoAPI's CryptGenKey with a Diffie-Hellman ALG_ID (Learn, CryptGenKey: CALG_DH_EPHEM
        # "Ephemeral", CALG_DH_SF "Store and Forward"), as for RSA (row 373; stage 3b).
        r"\bCryptGenKey\s*\([^,]*,\s*CALG_DH_(?:EPHEM|SF)\b",
        re.IGNORECASE,
    )),
    ("MD5", "MD5 usage", re.compile(
        r"hashlib\.md5|crypto/md5|MessageDigest\.getInstance\(\s*[\"']MD5[\"']|"
        r"createHash\(\s*[\"']md5[\"']|openssl\s+dgst\s+-md5|"
        r"\bMD5_Init\b|\bMD5_Update\b|\bEVP_md5\b|"
        r"\bMD5CryptoServiceProvider\b|\bMD5\.Create\b|"
        # PowerShell's [...MD5]::Create() and the CNG class MD5Cng (apiname/NET closure, zatv-a)
        r"\bMD5\]::Create\b|\bMD5Cng\b|"
        # The idioms the comparison found in the wild: pyca objects, hashlib.new,
        # the BSD-style C calls and headers, and Go used without its import line.
        r"hashes\.MD5\s*\(|hashlib\.new\(\s*[\"']md5[\"']|"
        r"\bMD5(?:Init|Update|Final|Transform)\b|<md5\.h>|\bmd5\.(?:New|Sum)\b|"
        # OpenSSL's one-shot MD5() (include/openssl/md5.h) and its header (row 65).
        r"\bMD5\(|[<\"]openssl/md5\.h[>\"]|"
        # .NET 5+ one-shots and the hash name a signature call takes (MD5.cs,
        # HashAlgorithmName.cs; row 70).
        r"\bMD5\.HashData(?:Async)?\b|\bHashAlgorithmName\.MD5\b|"
        r"\b[Mm]d5::|"                                   # Rust md-5 / md5 crates, row 75
        # pycryptodome (Crypto/Hash/MD5.py), row 71.
        r"Crypto(?:dome)?\.Hash\s+import\s+[^\n#]*\bMD5\b|Crypto(?:dome)?\.Hash\.MD5\b|\bMD5\.new\b",
        re.IGNORECASE,
    )),
    ("SHA1", "SHA-1 usage", re.compile(
        r"hashlib\.sha1|crypto/sha1|MessageDigest\.getInstance\(\s*[\"']SHA-?1[\"']|"
        r"createHash\(\s*[\"']sha1[\"']|openssl\s+dgst\s+-sha1|"
        r"\bSHA1_Init\b|\bSHA1_Update\b|\bEVP_sha1\b|"
        r"\bSHA1CryptoServiceProvider\b|\bSHA1Managed\b|\bSHA1\.Create\b|"
        r"hashes\.SHA1\s*\(|hashlib\.new\(\s*[\"']sha-?1[\"']|"
        r"\bSHA1(?:Init|Update|Final|Transform)\b|<sha1\.h>|\bsha1\.(?:New|Sum)\b|"
        # OpenSSL's one-shot SHA1() (include/openssl/sha.h), row 65. Not the header:
        # sha.h declares SHA-256 and SHA-512 as well.
        r"\bSHA1\(|"
        r"\bSHA1\.HashData(?:Async)?\b|\bHashAlgorithmName\.SHA1\b|"     # .NET, row 70
        r"\b[Ss]ha1::|"                                  # RustCrypto sha1 (src/lib.rs), row 75
        # pycryptodome (Crypto/Hash/SHA1.py, and SHA.py, its old alias), row 71.
        r"Crypto(?:dome)?\.Hash\s+import\s+[^\n#]*\bSHA1?\b|Crypto(?:dome)?\.Hash\.SHA1?\b|\bSHA1\.new\b",
        re.IGNORECASE,
    )),
    # SHA-224, SHA3-224 and AES in ECB mode, which NIST retires (row 104; by its page Transition
    # Timelines from row 1171, by a draft of SP 800-131A Rev. 3 before): none was seen at all. The calls are
    # the libraries' own (pyca hashes.SHA224/SHA3_224 and modes.ECB, hashlib, JCA names,
    # Node createHash, OpenSSL EVP_sha224/EVP_sha3_224/EVP_aes_*_ecb, Go sha256.Sum224,
    # PyCryptodome AES.MODE_ECB). ECB only next to AES: `modes.ECB()` under TripleDES is 3DES.
    ("SHA224", "SHA-224 usage", re.compile(
        r"hashes\.SHA224\s*\(|hashlib\.sha224\b|hashlib\.new\(\s*[\"']sha224[\"']|"
        r"MessageDigest\.getInstance\(\s*[\"']SHA-?224[\"']|createHash\(\s*[\"']sha224[\"']|"
        r"\bEVP_sha224\b|\bsha256\.(?:New224|Sum224)\b", re.IGNORECASE)),
    ("SHA3-224", "SHA3-224 usage", re.compile(
        r"hashes\.SHA3_224\s*\(|hashlib\.sha3_224\b|hashlib\.new\(\s*[\"']sha3[-_]224[\"']|"
        r"MessageDigest\.getInstance\(\s*[\"']SHA3-224[\"']|createHash\(\s*[\"']sha3-224[\"']|"
        r"\bEVP_sha3_224\b|\bsha3\.(?:New224|Sum224)\b", re.IGNORECASE)),
    ("AES-ECB", "AES in ECB mode", re.compile(
        r"algorithms\.AES\w*\([^\n]*modes\.ECB\s*\(|getInstance\(\s*[\"']AES(?:_\d+)?/ECB|"
        r"\bAES\.MODE_ECB\b|[\"']aes-?(?:128|192|256)-ecb[\"']|\bEVP_aes_(?:128|192|256)_ecb\b",
        re.IGNORECASE)),
    ("RC4", "RC4 usage", re.compile(
        # Not a release suffix: "1.0.0-rc4" is a version. A cipher suite such as
        # "EXP-RC4-MD5" also has a dash before it, so only a digit then a dash or dot
        # marks a version (an earlier, wider exclusion dropped 13 OpenSSL suites).
        # `ARC4` is PyCryptodome's spelling and has no word boundary before RC4,
        # so `\bRC4\b` never matched the one call an application actually writes.
        # A test pinned `cipher = ARC4.new(key)  # RC4` as found, and it was --
        # by reading the comment. Labelling evidence by position took the comment
        # away and left the gap visible, which is what it was there to hide.
        r"crypto/rc4|(?<!\d[-.])\bRC4\b|\bARC4\b|\bRC4_set_key\b|\bEVP_rc4\b",
        re.IGNORECASE,
    )),
    # JOSE / JWT. The algorithm is named nowhere else: a service that signs its
    # tokens with RS256 has RSA in it, and the only trace is a four-character
    # string in a quoted argument. Measured: 35 such lines in Vault, 1 in certbot,
    # 9 in the qscan corpus. Quoted or as a library constant, so that the word in
    # a sentence stays what it is -- a word in a sentence.
    # Library API vocabularies, from the corpus of 2026-09-28: Jev labels over 140 public
    # repositories compared with 0.26 (the 45 held out for measurement were not read). Each
    # branch is a whole vocabulary, not the one member the labeller happened to hit.
    # Case-SENSITIVE, unlike "RSA usage": `RSAKey` and `DSAParams` are types, `rsaKey` and
    # `dsaparams` are variable names -- a name without an operation, like `ssl_dhparams`.
    ("RSA", "RSA named by a library API", re.compile(
        r"\bRSA(?:Public|Private|PrivateCrt)?KeySpec\b|\bRSAKey(?:Provider)?\b|"   # JCA, auth0
        r"\bAlgorithm\.RSA(?:256|384|512)\b|"                                       # auth0 java-jwt
        r"[\"'](?:RSASSA-PKCS1-v1_5|RSASSA-PSS|RSA-PSS)[\"']|"                      # WebCrypto, JOSE
        r"\bmbedtls_rsa_\w+|\bMBEDTLS_PK_RSA\w*|\bMBEDTLS_RSA_\w+|"                 # Mbed TLS
        r"\bOPENSSL_KEYTYPE_RSA\b|\bTPM_ALG_RSA\w*|\bKeyType\.RSA\b|"             # enum families
        r"\*?\brsa\.(?:PublicKey|PrivateKey)\b|\bParseRSA(?:Private|Public)KeyFromPEM\b|"  # Go
        r"\bRSA(?:Signature|Encryption)Padding\.\w+|"                               # .NET
        # ring / aws-lc-rs (src/rsa/keypair.rs, verification.rs) and rustls's
        # SignatureScheme (src/crypto/enums.rs), ZA-OPRAVYANE row 75.
        r"\bRsaKeyPair\b|\bRSA_PKCS1_\w+|\bRSA_PSS_\w+|"
        # A JWK names its key type in `kty`; the value in any other field is a label.
        r"\bkty[\"']?\s*(?::|==|!=|=)\s*[\"']RSA[\"']|[\"']kty[\"']\)\s*(?:==|!=)\s*[\"']RSA[\"']",
    )),
    # The JCA's elliptic-curve types (java.security.spec, java.security.interfaces). Where
    # the curve comes from a constant or a resource, they are the only trace of EC key
    # generation (ZA-OPRAVYANE row 86, identity-samples). Case-sensitive, as above.
    ("EC", "EC named by a JCA type", re.compile(
        r"\bEC(?:GenParameterSpec|ParameterSpec|PublicKeySpec|PrivateKeySpec|PublicKey|"
        r"PrivateKey|Point)\b",
    )),
    ("DSA", "DSA named by a library API", re.compile(
        r"\bDSA(?:Public|Private)Key(?:Spec)?\b|\bDSAParams\b|"                     # JCA
        r"\bDsa(?:KeyPair|Parameters)Generator\b|"                                  # Bouncy Castle
        r"\bOPENSSL_KEYTYPE_DSA\b|\bx509\.DSAWithSHA\d+\b|\bKeyType\.DSA\b",
    )),
    # TPM 2.0 (ZA-OPRAVYANE row 115): only TPM 1.2's TPM_ALG_RSA was read. tpm2-tss
    # (include/tss2/tss2_tpm2_types.h), tpm2-pytss (`TPM2_ALG.RSA`, `TPM2_ECC.NIST_P256`,
    # constants.py) and tpm2-tools' `-G`/`--key-algorithm` specifiers on a tpm2_ command
    # (man/common/alg.md), read 2 Nov 2026. ECDSA and ECDH were already read as components.
    ("RSA", "RSA named by a TPM 2.0 API", re.compile(
        r"\bTPM2_ALG(?:_ID)?[._](?:RSA|RSASSA|RSAPSS|RSAES)\b|"
        r"\btpm2_\w+\b[^\n]*\s(?:-G\s*|--key-algorithm[=\s]\s*)rsa\d*\b")),
    ("EC", "EC named by a TPM 2.0 API", re.compile(
        r"\bTPM2_ALG(?:_ID)?[._]ECC\b|\bTPM2_ECC(?:_CURVE)?[._](?:NIST|BN)_P\d+\b|"
        r"\btpm2_\w+\b[^\n]*\s(?:-G\s*|--key-algorithm[=\s]\s*)ecc(?:\d+|_nist_p\d+)?\b")),
    # Apple (row 483): CryptoKit's key types by curve and purpose -- `P256.Signing` is ECDSA,
    # `P256.KeyAgreement` ECDH, `Curve25519.Signing` Ed25519 (`Curve25519.KeyAgreement` is the
    # X25519 rule's), also under `SecureEnclave.` -- and the Security framework's EC key type
    # (`kSecAttrKeyTypeECSECPrimeRandom`, the older `kSecAttrKeyTypeEC`). The curve of a
    # CryptoKit name is its P-number; a Security-framework key's size, set by
    # kSecAttrKeySizeInBits on another line, is not read. Case-sensitive, as Apple writes them.
    ("ECDSA", "ECDSA named by Apple CryptoKit", re.compile(r"\bP(?:256|384|521)\.Signing\b")),
    ("ECDH", "ECDH named by Apple CryptoKit", re.compile(r"\bP(?:256|384|521)\.KeyAgreement\b")),
    ("Ed25519", "Ed25519 named by Apple CryptoKit", re.compile(r"\bCurve25519\.Signing\b")),
    # Row 912: OpenWrt's usign signs, verifies and makes keys with Ed25519 only (usign c4c72b1
    # main.c usage `-V: verify`, `-S: sign`, `-G: generate a new keypair`; edsign_sign,
    # edsign_verify), and ucert appends (`-A`) and issues (`-I`) through it (ucert.c usign_s,
    # usign_v). The name of the algorithm is on none of these lines.
    ("Ed25519", "Ed25519 by OpenWrt's usign, which signs, verifies and makes keys only with Ed25519",
     re.compile(r"\busign\b[^|;&\n]*\s-[SGV](?=\s|$)")),
    ("Ed25519", "Ed25519 by OpenWrt's ucert, which signs and verifies through usign (Ed25519)",
     re.compile(r"\bucert\b[^|;&\n]*\s-[AI](?=\s|$)")),
    # OpenBSD's signify the same: `#define PKALG "Ed"`, crypto_sign_ed25519 (signify.c 1.137;
    # usage `-G` generate, `-S` sign, `-V` verify).
    ("Ed25519", "Ed25519 by OpenBSD's signify, which signs, verifies and makes keys only with Ed25519",
     re.compile(r"\bsignify(?:-openbsd)?\b[^|;&\n]*\s-[SGV][enqz]*(?=\s|$)")),
    ("EC", "EC named by the Apple Security framework", re.compile(
        r"\bkSecAttrKeyType(?:ECSECPrimeRandom|EC)\b")),
    # Row 528 (audit #39): its RSA key type, which read as an identifier, "named but not used".
    ("RSA", "RSA named by the Apple Security framework", re.compile(r"\bkSecAttrKeyTypeRSA\b")),
    # Row 710: Android Keystore's key algorithm constants (KeyProperties: KEY_ALGORITHM_EC = "EC",
    # KEY_ALGORITHM_RSA = "RSA"), passed to KeyPairGenerator.getInstance(..., "AndroidKeyStore").
    ("EC", "EC named by Android KeyProperties", re.compile(r"\bKeyProperties\.KEY_ALGORITHM_EC\b")),
    ("RSA", "RSA named by Android KeyProperties", re.compile(r"\bKeyProperties\.KEY_ALGORITHM_RSA\b")),
    # wolfCrypt, wolfSSL's crypto library: its classical API names the family only inside
    # a wc_ identifier, and a whole wolfSSL program scanned as empty (ZA-OPRAVYANE row 72).
    # Every prefix checked against wolfssl/wolfcrypt/{rsa,ecc,dh,md5,sha,hash,des3,falcon}.h
    # in the corpus copy. Case-sensitive: wolfCrypt writes them exactly so.
    ("RSA", "RSA named by the wolfCrypt API", re.compile(
        r"\bwc_\w*Rsa\w*|\bWC_RSA_\w+|\bRsaKey\b|[<\"]wolfssl/wolfcrypt/rsa\.h[>\"]")),
    ("ECDSA", "ECDSA named by the wolfCrypt API", re.compile(r"\bwc_ecc_(?:sign|verify)\w*")),
    ("ECDH", "ECDH named by the wolfCrypt API", re.compile(r"\bwc_ecc_shared_secret\w*")),
    ("EC", "EC named by the wolfCrypt API", re.compile(
        r"\bwc_ecc_\w+|\bwc_Ecc\w+|\becc_key\b|[<\"]wolfssl/wolfcrypt/ecc\.h[>\"]")),
    ("DH", "DH named by the wolfCrypt API", re.compile(
        r"\bwc_(?:Dh|InitDhKey|FreeDhKey)\w*|\bDhKey\b|[<\"]wolfssl/wolfcrypt/dh\.h[>\"]")),
    ("MD5", "MD5 named by the wolfCrypt API", re.compile(
        r"\bwc_(?:InitMd5|Md5)\w*|[<\"]wolfssl/wolfcrypt/md5\.h[>\"]")),
    # SHA-1 only: wc_Sha256*, wc_Sha3_* and wc_Shake* are other functions.
    ("SHA1", "SHA-1 named by the wolfCrypt API", re.compile(
        r"\bwc_(?:InitSha(?:_ex)?|Sha(?:Copy|Final(?:Raw)?|Free|GetFlags|GetHash|SetFlags|"
        r"SizeSet|Transform|Update|Hash))\b|[<\"]wolfssl/wolfcrypt/sha\.h[>\"]")),
    ("3DES", "3DES named by the wolfCrypt API", re.compile(
        r"\bwc_Des3_\w+|[<\"]wolfssl/wolfcrypt/des3\.h[>\"]")),
    ("DES", "DES named by the wolfCrypt API", re.compile(r"\bwc_Des_\w+")),
    # strongSwan's credential API names RSA and the IKE DH groups by constant: 87 of 109
    # C files using them had no RSA finding, while KEY_ECDSA was seen in all 68 (ZA-OPRAVYANE
    # row 80, swarm C). From credentials/keys/{public_key,private_key}.h and
    # crypto/key_exchange.h in strongSwan; the plugins' own prefixes (gmp_rsa_*,
    # openssl_rsa_*, botan_rsa_*, wolfssl_rsa_*) from src/libstrongswan/plugins. OpenSSH's
    # sshkey.h has the same KEY_RSA, so the description names neither project.
    ("RSA", "RSA named by a key-type or scheme constant (KEY_RSA, SIGN_RSA_*, ...)", re.compile(
        r"\bKEY_RSA\b|\bSIGN_RSA_\w+|\bENCRYPT_RSA_\w+|\b(?:gmp|openssl|botan|wolfssl)_rsa_\w+")),
    ("DH", "DH named by an IKE MODP group constant (strongSwan)", re.compile(
        r"\bMODP_(?:\d+_(?:BIT|\d+)|CUSTOM)\b")),
    # Mbed TLS beyond mbedtls_rsa_/ecdsa/ecdh, and its PSA key types and algorithms
    # (ZA-OPRAVYANE row 73). Checked against mbedtls-3.6 include/mbedtls/{dhm,ecp,md5,sha1,
    # des,md}.h and include/psa/crypto_values.h (read 23.10.2026).
    ("DH", "DH named by the Mbed TLS API", re.compile(
        r"\bmbedtls_dhm_\w+|\bMBEDTLS_DHM_\w+|\bPSA_ALG_FFDH\b|\bPSA_KEY_TYPE_DH_\w+")),
    ("RSA", "RSA named by the PSA Crypto API", re.compile(
        r"\bPSA_KEY_TYPE_RSA_\w+|\bPSA_ALG_RSA_\w+")),
    # phpseclib, the pure-PHP library (row 303): its classes by namespace (`\phpseclib3`,
    # `\phpseclib4`, 2.x `\phpseclib`; README) and v3's static key generators. phpseclib
    # 3.0 phpseclib/Crypt/RSA.php: `namespace phpseclib3\Crypt;`, `public static function
    # createKey($bits = 2048)`. Laravel Passport makes its OAuth key with `RSA::createKey`.
    ("RSA", "RSA named by phpseclib", re.compile(
        r"\bphpseclib\d?\\+Crypt\\+RSA\b|(?<![\w\\])RSA::createKey\s*\(")),
    ("DSA", "DSA named by phpseclib", re.compile(
        r"\bphpseclib\d?\\+Crypt\\+DSA\b|(?<![\w\\])DSA::createKey\s*\(")),
    ("DH", "DH named by phpseclib", re.compile(
        r"\bphpseclib\d?\\+Crypt\\+DH\b|(?<![\w\\])DH::createKey\s*\(")),
    ("EC", "EC named by phpseclib", re.compile(
        r"\bphpseclib\d?\\+Crypt\\+EC\b|"
        # `EC::createKey('Ed25519')` is the Ed25519 rule's, not a second family.
        r"(?<![\w\\])EC::createKey\s*\((?!\s*['\"](?:Ed|Curve|X)(?:25519|448))")),
    ("EC", "EC named by the Mbed TLS API", re.compile(
        r"\bmbedtls_ecp_\w+|\bMBEDTLS_ECP_DP_\w+|\bPSA_KEY_TYPE_ECC_\w+")),
    # EC J-PAKE (row 304): RFC 8236, "a Password-Authenticated Key Exchange by Juggling
    # (J-PAKE) protocol", which "works basically the same in the elliptic curve (EC)
    # setting". Mbed TLS's ecjpake module and ESP-IDF's CONFIG_MBEDTLS_ECJPAKE_C ("Elliptic
    # curve J-PAKE") / CONFIG_MBEDTLS_KEY_EXCHANGE_ECJPAKE ("ciphersuites with prefix
    # TLS-ECJPAKE-WITH-"); Thread commissioning runs on it.
    ("EC", "EC J-PAKE (RFC 8236), a password-authenticated key exchange over an elliptic "
           "curve", re.compile(
        r"\bmbedtls_ecjpake_\w+|(?<![A-Za-z0-9])MBEDTLS_(?:KEY_EXCHANGE_)?ECJPAKE\w*|"
        r"\bTLS[-_]ECJPAKE[-_]WITH\w*|(?<![A-Za-z0-9])EC[-_]?JPAKE\b")),
    ("MD5", "MD5 named by the Mbed TLS API", re.compile(
        r"\bmbedtls_md5\w*|\bMBEDTLS_MD_MD5\b|\bPSA_ALG_MD5\b")),
    ("SHA1", "SHA-1 named by the Mbed TLS API", re.compile(
        r"\bmbedtls_sha1\w*|\bMBEDTLS_MD_SHA1\b|\bPSA_ALG_SHA_1\b")),
    ("3DES", "3DES named by the Mbed TLS API", re.compile(r"\bmbedtls_des3_\w+")),
    ("DES", "DES named by the Mbed TLS API", re.compile(r"\bmbedtls_des_\w+")),
    # Bouncy Castle's lightweight API names the algorithm in a class name glued to
    # Engine/Digest/Signer/KeyPairGenerator (ZA-OPRAVYANE row 74). Each class checked in
    # bc-java core/src/main/java/org/bouncycastle (read 23.10.2026). DESedeEngine is already
    # 3DES by its own rule.
    ("RSA", "RSA named by the Bouncy Castle API", re.compile(
        r"\bRSA(?:Blinded)?Engine\b|\bRSAKeyPairGenerator\b")),
    ("DES", "DES named by the Bouncy Castle API", re.compile(r"\bDESEngine\b")),
    ("RC4", "RC4 named by the Bouncy Castle API", re.compile(r"\bRC4Engine\b")),
    ("MD5", "MD5 named by the Bouncy Castle API", re.compile(r"\bMD5Digest\b")),
    ("SHA1", "SHA-1 named by the Bouncy Castle API", re.compile(r"\bSHA1Digest\b")),
    ("Falcon", "Falcon named by the Bouncy Castle API", re.compile(
        r"\bFalcon(?:Signer|KeyPairGenerator)\b")),
    ("RSA", "RSA named as a JOSE/JWT algorithm", re.compile(
        r"[\"'](?:RS|PS)(?:256|384|512)[\"']|"
        r"\bSigningMethod(?:RS|PS)(?:256|384|512)\b|\bAlgorithm::(?:RS|PS)(?:256|384|512)\b|"
        # Reached as an attribute rather than a string: `jose.RS256`, `Algorithms.PS512`.
        # certbot's own default (`alg: jose.JWASignature = jose.RS256`) in acme/client.py
        # and acme/challenges.py was missed because the rule required quotes. qscan's
        # recall corpus labels this shape under `aliased`, so an external reference
        # counts it -- and `RS256` is not an English word, which is why a bare token is
        # safe here and a bare `RSA` is not.
        r"(?<![A-Za-z0-9_])(?:RS|PS)(?:256|384|512)(?![0-9A-Za-z_])|"
        r"[\"']?RSA-OAEP(?:-(?:256|384|512))?[\"']?|[\"']RSA1_5[\"']|"
        # Row 519: azure-keyvault-keys' Python members are lower-case (`SignatureAlgorithm.rs256`).
        r"\bSignatureAlgorithm\.(?:rs|ps)(?:256|384|512)\b",
    )),
    # A configuration value that names the algorithm is an occurrence: qscan's recall
    # corpus has a whole `config` difficulty class for exactly this
    # (`diffie-hellman-group14-sha256 kex`). certbot sets its project-wide default in
    # one assignment -- `rsa_key_size=2048` in constants.py -- and exposes
    # `--rsa-key-size` on the CLI; neither was a finding, and "this tool defaults to
    # RSA 2048" is the most actionable thing an inventory can say about it.
    ("RSA", "RSA key size named as a setting", re.compile(
        r"\brsa[_-]?(?:key[_-]?(?:size|bits|length)|modulus[_-]?(?:size|bits|length))\b",
        re.IGNORECASE,
    )),
    ("ECDSA", "ECDSA named as a JOSE/JWT algorithm", re.compile(
        r"[\"']ES(?:256|384|512)K?[\"']|"
        r"\bSigningMethodES(?:256|384|512)\b|\bAlgorithm::ES(?:256|384|512)\b|"
        # Same shape, same reason: `jose.ES384` is how certbot's own tests reach it.
        r"(?<![A-Za-z0-9_])ES(?:256|384|512)K?(?![0-9A-Za-z_])|"
        # Row 519: azure-keyvault-keys, `SignatureAlgorithm.es256` / `.es256_k`.
        r"\bSignatureAlgorithm\.es(?:256|384|512)(?:_k)?\b",
    )),
    ("3DES", "3DES (triple DES) usage", re.compile(
        # No word boundaries: the real spellings are glued into identifiers
        # (OPT_3DES_WRAP, OIDEncryptionAlgorithmDESEDE3CBC, NewTripleDESCipher).
        # But a name ends where a word begins: `group3DestinationCreated`, `step3Description`,
        # `GROUP3DESIGN` and `nodesEden` name no cipher (row 1049; see _GLUED_AFTER_DES).
        r"3DES" + _GLUED_AFTER_DES + r"|DES[-_]?EDE3?" + _GLUED_AFTER_DES + r"|TripleDES|EVP_des_ede3\w*|"
        # include/openssl/des.h: three-key DES in ECB, by its own name (row 65).
        r"\bDES_ecb3_encrypt\b|"
        # pycryptodome (Crypto/Cipher/DES3.py), row 71.
        r"Crypto(?:dome)?\.Cipher\s+import\s+[^\n#]*\bDES3\b|Crypto(?:dome)?\.Cipher\.DES3\b|\bDES3\.new\b",
        re.IGNORECASE,
    )),
    ("DES", "DES usage", re.compile(
        # Single DES only: the triple-DES spellings have their own rule above, and
        # the EVP_des_ede* family (two- and three-key) must not fall in here.
        r"crypto/des\b|\bDES_set_key\w*|\bDES_ecb_encrypt\b|"
        r"\bEVP_des_(?!ede)\w+|\bDESCryptoServiceProvider\b|\bdes\.NewCipher\b|"
        r"\bDES\.Create\b|\bDES\]::Create\b|"          # .NET DES.cs, row 70; PowerShell [...DES]::Create()
        r"Crypto(?:dome)?\.Cipher\s+import\s+[^\n#]*\bDES\b|Crypto(?:dome)?\.Cipher\.DES\b|"   # row 71
        # Node passes the cipher name to OpenSSL: single DES in one of its modes, not
        # des-ede3-* (row 69).
        r"\bcreate(?:Cipheriv|Decipheriv|Cipher|Decipher)\(\s*[\"']des(?:-(?:cbc|ecb|cfb|cfb1|cfb8|ofb))?[\"']",
        re.IGNORECASE,
    )),
    # Blockchain / wallet signing. These map onto the same classical primitives -- a
    # secp256k1 signature is ECDSA, and Shor breaks it like any other elliptic curve.
    # Not Node's `crypto.createECDH('secp256k1')`: "Creates an Elliptic Curve Diffie-Hellman
    # (ECDH) key exchange object" (https://nodejs.org/api/crypto.html), no signature (row 413).
    # Row 461: Ethereum's eth_keys (`keys.PrivateKey(...).sign_msg(...)`) and eth_account,
    # both secp256k1 only, gave nothing; the import names them.
    ("ECDSA", SECP256K1_RULE, re.compile(
        r"(?<!createECDH\(.)secp256k1|\bbtcec\b|bitcoinjs-lib|\b(?-i:ECPair|ecpair)\b|"
        # Not `ethers` or `web3` as bare words (row 598: Juice Shop's routes, component names and
        # i18n strings say "web3"; ethers' unit helpers sign nothing): their calls are read in
        # libcalls.py, in a file that imports them.
        r"\becrecover\s*\(|ECDSA\.recover|\beth_(?:keys|account)\b|"
        # Whole method names: `personal_signature` is a form field, not the JSON-RPC
        # call (ZA-OPRAVYANE row 78).
        r"(?<![A-Za-z0-9])(?:eth_sign\w*|personal_sign)(?![A-Za-z0-9])|signTypedData",
        re.IGNORECASE,
    )),
    # RFC 8784. Quantum resistance with no post-quantum algorithm to find, so it
    # is matched by the configuration directives that turn it on rather than by a
    # scheme name. Bare "ppk" is deliberately not enough: .ppk is also PuTTY's key
    # format, and a key file is not a postquantum preshared key.
    ("PPK", "RFC 8784 postquantum preshared key", re.compile(
        r"(?<![A-Za-z])ppk_(?:id|required|secret|dynamic)(?![A-Za-z])|"
        r"@ppk(?![A-Za-z])|"
        r"(?<![A-Za-z])ppk[ \t]+(?:manual|dynamic)(?![A-Za-z])|"
        r"RFC[ \t-]?8784",
        re.IGNORECASE,
    )),
    # X25519 is the classical half of every RFC 10024 TLS hybrid. Without it,
    # "X25519MLKEM768" reports the post-quantum half only, and the component Shor
    # actually breaks disappears from the inventory.
    ("X25519", "X25519 key agreement usage", re.compile(
        # Not a hex word, `0x25519f22` (row 498: a microcode blob in a .dtsi).
        # Row 483: CryptoKit's `Curve25519.Signing` is Ed25519 (below), not X25519.
        r"(?<![A-Za-z])(?<!\b0)x25519|(?<![A-Za-z])curve25519(?!\.Signing\b)|"
        # NaCl/libsodium never name it: crypto_box is curve25519xsalsa20poly1305,
        # crypto_kx is x25519blake2b, crypto_scalarmult is curve25519 (their own
        # *_PRIMITIVE, include/sodium/*.h); PyNaCl's nacl.public is the same box
        # (ZA-OPRAVYANE row 67). Not crypto_scalarmult_ed25519 or _ristretto255.
        r"\b(?:sodium_)?crypto_box_(?:keypair|seed_keypair|easy|open_easy|detached|"
        r"open_detached|beforenm|afternm|easy_afternm|open_easy_afternm|detached_afternm|"
        r"open_detached_afternm|open_afternm|seal|seal_open|open)\b|\bcrypto_box\s*\(|"
        r"\b(?:sodium_)?crypto_kx_\w+|\b(?:sodium_)?crypto_scalarmult(?:_base)?\b|"
        r"\bnacl\.public\b", re.IGNORECASE,
    )),
    # Uppercase X448 is unambiguous. Lowercase x448 is not: Bitcoin Core lists
    # node service flags in hex -- "x1, x5, x9, x408, x448, xc08" -- and three of
    # those read as the curve. Lowercase therefore has to be attached to an
    # identifier (asymmetric.x448, ossl_x448, param.x448) rather than standing
    # alone in prose.
    ("X448", "X448 key agreement usage", re.compile(r"(?<![A-Za-z])X448(?![0-9])")),
    ("X448", "X448 key agreement usage", re.compile(
        # `::` closes the Rust crate path: `use x448::{PublicKey, Secret}` matched
        # neither alternative, because :: is not in [._/-] and not in [._].
        r"(?<=[._/-])x448(?![0-9])|(?<![A-Za-z])x448(?=[._]|::)",
    )),
    ("X448", "X448 key agreement usage", re.compile(
        r"\bX448(?:Agreement|KeyPairGenerator|PrivateKeyParameters|PublicKeyParameters)\b",
    )),
    # Three families the classifier table has always been able to explain and no
    # rule could ever find: a scanner that answers "yes, I know Ed448" and then
    # reports nothing in a tree carrying 315 mentions of it is hiding
    # cryptography, which is the same defect as inventing it. Counts measured
    # across OpenSSL, OpenSSH and certbot: ECDH 679, Ed448 315, EdDSA 65, and 23
    # ecdh-sha2-nistp lines in SSH configuration where no library call appears.
    ("ECDH", "ECDH key agreement usage", re.compile(
        # ECDHE, the ephemeral form, is the one that actually appears in a cipher
        # list: 1329 mentions across the three repositories against 679 bare ECDH.
        # Excluding it would have left the most common spelling of the thing
        # invisible while claiming the family was covered.
        r"(?<![A-Za-z])ECDHE?(?![A-Za-z])|\bECDH_compute_key\b|\bEVP_PKEY_ECDH\b|"
        r"\bec\.ECDH\b|(?<![A-Za-z])ecdh-sha2-nistp(?:256|384|521)|"
        # pycryptodome's Crypto.Protocol.DH takes ECC keys only -- NIST curves,
        # Curve25519, Curve448 (Crypto/Protocol/DH.py) -- so it is ECDH, not
        # finite-field DH (row 71).
        r"Crypto(?:dome)?\.Protocol\.DH\b|Crypto(?:dome)?\.Protocol\s+import\s+[^\n#]*\bDH\b|"
        # .NET's elliptic-curve Diffie-Hellman; it was filed under finite-field DH.
        r"\bECDiffieHellman(?:Cng|OpenSsl)?\b|"
        # Go's TLS curve IDs (crypto/tls/common.go): a key exchange group, as the TLS
        # group table files curvep256 (row 75).
        r"\btls\.CurveP(?:256|384|521)\b",
        re.IGNORECASE,
    )),
    # oqs-provider names its hybrids by prefix: p384_mlkem768, bp256_mlkem512,
    # p256_mldsa44, rsa3072_mldsa44 (ALGORITHMS.md, read 23.10.2026). The post-quantum half
    # was seen and the classical one was not, so `Groups = p384_mlkem768` read pqc_ready
    # (ZA-OPRAVYANE row 82). x25519_ and x448_ were already reached by their own rules.
    ("ECDH", "ECDH half of an oqs-provider hybrid key exchange", re.compile(
        r"(?<![A-Za-z0-9])b?p(?:256|384|512|521)_(?=e?frodo|bikel|hqc|mlkem|kyber)",
        re.IGNORECASE)),
    ("ECDSA", "ECDSA half of an oqs-provider composite signature", re.compile(
        r"(?<![A-Za-z0-9])p(?:256|384|521)_(?=mldsa|falcon|mayo|snova|mqom|OV_|sphincs|slhdsa)",
        re.IGNORECASE)),
    ("RSA", "RSA half of an oqs-provider composite signature", re.compile(
        r"(?<![A-Za-z0-9])rsa(?:2048|3072)_(?=mldsa|falcon|sphincs|slhdsa)", re.IGNORECASE)),
    # Row 734: OpenSSH's ML-DSA-44 / Ed25519 composite (ssh-mldsa-eddsa.c @fc6f265: the key type
    # and its `-cert`) is the Ed25519 half of a composite, as `ssh-mldsa87-p384` is the P-384 one
    # (row 142, below). Before "Ed25519 usage", which would take the line first.
    ("Ed25519", "Ed25519 half of an ML-DSA composite", re.compile(
        r"(?<![A-Za-z0-9])ssh-mldsa\d+-ed25519(?![0-9])", re.IGNORECASE)),
    ("Ed448", "Ed448 usage", re.compile(
        r"(?<![A-Za-z])Ed448(?![0-9])|asymmetric\s+import\s+[^\n#]*\bed448\b|"
        r"\bNID_ED448\b|\bEVP_PKEY_ED448\b|\bEd448(?:Signer|KeyPairGenerator)\b",
        re.IGNORECASE,
    )),
    ("EdDSA", "EdDSA usage", re.compile(
        r"(?<![A-Za-z])EdDSA(?![A-Za-z])|"
        r"KeyPairGenerator\.getInstance\(\s*[\"']EdDSA[\"']",
        re.IGNORECASE,
    )),
    ("Ed25519", "Ed25519 usage", re.compile(
        # The name glued into an identifier as well as standing alone: ED25519_sign
        # (BoringSSL), EVP_PKEY_ED25519, NID_ED25519, wc_ed25519_*, Ed25519PrivateKey,
        # ed25519_dalek, Go's x509.PureEd25519 (ZA-OPRAVYANE row 66). `\b` refused all of them.
        r"(?<![A-Za-z])ed25519|\bPureEd25519\b|tweetnacl|\bnacl\.sign\b|@solana/web3\.js|solana_program::|"
        r"sodium_crypto_sign|\bEd25519(?:Signer|KeyPairGenerator)\b|"
        # libsodium's crypto_sign is Ed25519 (crypto_sign_PRIMITIVE) and PyNaCl's
        # nacl.signing wraps it (row 67). Only the names the NIST/SUPERCOP signature API
        # does not share: crypto_sign_keypair, crypto_sign_open and the *BYTES constants
        # are also every post-quantum reference implementation's.
        r"\bcrypto_sign_(?:detached|verify_detached|seed_keypair|init|update|"
        r"final_create|final_verify|state|statebytes)\b|\bnacl\.signing\b|"
        # Row 402: PyNaCl's binding of the default key pair, named through its module.
        r"\bnacl\.bindings\.crypto_sign_(?:seed_)?keypair\b",
        re.IGNORECASE,
    )),
    ("Schnorr", "Schnorr signature usage", re.compile(
        r"\bschnorr\b|\bbip340\b|\btaproot\b", re.IGNORECASE,
    )),
    ("BLS", "BLS signature usage", re.compile(
        # Row 1044: the signature's own names. `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` is a
        # ciphersuite of draft-irtf-cfrg-bls-signature; blst.h `blst_sign_pk_in_g1`,
        # `blst_core_verify_pk_in_g2`, `blst_sk_to_pk_in_g1`, `blst_keygen`; relic_cp.h
        # `cp_bls_gen`, `cp_bls_sig`, `cp_bls_ver`, `cp_bls_agg_*`.
        _BLS12_SIGNS + r"|@chainsafe/bls|\bbls_(?:sig|pop)(?![a-z])|"
        r"\bblst\b[^\n]{0,80}?[.)](?:\w*verify|sign|aggregate|keygen|sktopk)\w*\(|"
        r"\bblst_(?:sign_pk_in|core_verify_pk_in|sk_to_pk_in|keygen)|"
        r"\bcp_bls_(?:gen|sig|ver|agg)(?![a-z])", re.IGNORECASE,
    )),
    # Rows 562, 563: pairing-based cryptography (classifier.py, role `proof`). Only names that are
    # pairing-based wherever they stand: the Barreto-Naehrig curve (py_ecc's alt_bn128, snarkjs's
    # bn128, gnark's ecc.BN254, arkworks' ark_bn254 and Bn254, noble's bn254), Groth16 (a pairing
    # SNARK by construction), snarkjs (Groth16, PLONK and FFLONK over bn128/BLS12-381, README) and
    # KZG commitments (pairing-checked by construction; c-kzg-4844 is EIP-4844's, over BLS12-381).
    # Not PLONK alone (also a word, and a PLONK over FRI is hash-based), not Poseidon or keccak.
    ("Pairing", PAIRING_BN254, re.compile(
        r"(?<![A-Za-z0-9])(?:alt_)?bn(?:254|128)(?![0-9])|"
        # Row 721: ffjavascript's `buildBn128()` (snarkjs builds its curve with it); the name is
        # glued to `build`, which the look-behind above refuses.
        r"\bbuildBn128\s*\(", re.IGNORECASE)),
    # Row 1044. arkworks' ed_on_bls12_381 (Jubjub) and its like are ordinary elliptic curves over
    # the pairing curve's scalar field, not pairing curves.
    *(("Pairing", PAIRING_CURVE_RULE % curve, re.compile(
        r"(?<!ed[-_]on[-_])(?:" + spelled + ")", re.IGNORECASE))
      for curve, spelled in _PAIRING_FRIENDLY),
    ("EC", "EC: a twisted Edwards curve over a pairing curve's scalar field (arkworks ed_on_*)",
     re.compile(r"\b(?:ark[-_])?ed[-_]on[-_](?:bls12|bn254|bw6|cp6|mnt4)", re.IGNORECASE)),
    ("Pairing", PAIRING_EIP4844_KZG, re.compile(
        r"(?<![A-Za-z0-9])c-?kzg(?:-4844)?(?![A-Za-z0-9])|\brust_eth_kzg\b|"
        r"\b(?:blob_to_kzg_commitment|compute_blob_kzg_proof|verify_blob_kzg_proof(?:_batch)?|"
        r"compute_kzg_proof|verify_kzg_proof|compute_cells_and_kzg_proofs|verify_cell_kzg_proof_batch|"
        r"blobToKzgCommitment|computeBlobKzgProof|verifyBlobKzgProof(?:Batch)?|computeKzgProof|"
        r"verifyKzgProof|computeCellsAndKzgProofs|verifyCellKzgProofBatch)\b")),
    ("Pairing", "Pairing: Groth16 zk-SNARK (pairing-based by construction)", re.compile(
        r"(?<![A-Za-z])groth16(?![0-9])", re.IGNORECASE)),
    ("Pairing", "Pairing: snarkjs (Groth16, PLONK and FFLONK over pairing curves)", re.compile(
        r"(?<![A-Za-z0-9])snarkjs(?![A-Za-z0-9])")),
    ("Pairing", PAIRING_KZG_WORD, re.compile(
        r"(?<![A-Za-z])kzg(?![a-z])|(?<![A-Z])(?:Kzg|KZG)(?![a-z])")),
    ("Pairing", "Pairing: gnark's PLONK backend", re.compile(r"gnark/backend/plonk\b")),
    # MD5, SHA-1 and DES as a MAC or inside a key derivation: HmacSHA1, sshd's `MACs
    # hmac-sha1`, PBKDF2WithHmacSHA1, strongSwan's prfsha1, Bouncy Castle's DESMAC. Reported
    # as the hash or cipher it is, with the use and that a quantum computer does not break
    # it -- an inventory that skips it is silent about it (ZA-OPRAVYANE row 131, decided
    # 24.10.2026). Names from the JDK standard names, BC, .NET, Go x/crypto/ssh, ring, the
    # IANA SSH registry and strongSwan (qrp-kachestvo/imena-2026-10-23, class C09).
    # Before rows 136-143, whose generic SHA-1 and MD5 names would otherwise claim the line
    # first and drop the use; a lower-case word glued on is a variable (`hmac_md5_count`).
    ("SHA1", "SHA-1 in HMAC (a MAC, or the PRF of a key derivation); " + components.MAC_OR_KDF_NOTE,
     re.compile(r"(?:pbkdf2?[-_]?(?:with)?|pbe(?:with)?)?(?:hmac(?:pbe)?|prf)[-_/]?sha-?1"
                r"(?:[-_]?96)?(?![0-9])(?!_?(?-i:[a-z]))", re.IGNORECASE)),
    ("MD5", "MD5 in HMAC (a MAC, or the PRF of a key derivation); " + components.MAC_OR_KDF_NOTE,
     re.compile(r"(?:hmac|prf)[-_/]?md5(?:[-_]?96)?(?![0-9])(?!_?(?-i:[a-z]))", re.IGNORECASE)),
    ("DES", "DES as a MAC (CBC-MAC, ISO 9797); " + components.MAC_OR_KDF_NOTE,
     re.compile(r"(?<![A-Za-z0-9])DES(?:C?MAC(?:64)?|64|(?:WITH)?ISO9797\w*)")),
    # ---- ZA-OPRAVYANE row 139: families the vocabulary did not have. Measured 23.10.2026
    # (qrp-kachestvo/imena-2026-10-23): GOST R 34.10 in 331 library names, RC2 264, MD2 112,
    # MD4 76, SM2 47, ElGamal, the KpqC schemes -- all unreported, and SM2 called EC. Names
    # from Bouncy Castle r1rv86v2, OpenSSL 3.6 (include/openssl/{rc2,md2,md4}.h), pyca,
    # pycryptodome and RustCrypto. A short name only glued to an API word or in a call.
    ("GOST R 34.10", "GOST R 34.10 usage", re.compile(
        r"(?:(?<![A-Za-z])|(?<=with))(?:EC)?GOST[-_ ]?R?[-_ ]?34\.?10|"
        r"(?<![A-Za-z0-9])ECVKO|\bgost20(?:01|12)(?:_(?:256|512))?\b|"
        # GnuTLS's keys and signatures, which spell it GOST_01 / GOST_12_256 / GOST_94 (gnutls.h,
        # gnutls_pk_algorithm_t and gnutls_sign_algorithm_t: "GOST R 34.10-2001 algorithm per
        # rfc5832"; stage 3b). Not GNUTLS_CIPHER_GOST28147_*, GNUTLS_DIG_GOSTR_94 or the PARAMSETs:
        # a cipher, a hash, the cipher's parameters.
        r"\bGNUTLS_(?:PK_GOST_(?:01|12_256|12_512)|SIGN_GOST_(?:94|256|512))\b",
        re.IGNORECASE)),
    # Stage 3b: PKCS#11 3.1's XEdDSA and X3DH mechanisms (6.3.15, 6.5.1), Signal's schemes on
    # CKK_EC_MONTGOMERY keys. Their own families: not EdDSA, not DH (classifier.py).
    ("XEdDSA", "XEdDSA usage (PKCS#11 CKM_XEDDSA)", re.compile(r"\bCKM_XEDDSA\b")),
    ("X3DH", "X3DH usage (PKCS#11 CKM_X3DH_INITIALIZE / CKM_X3DH_RESPOND)",
     re.compile(r"\bCKM_X3DH_(?:INITIALIZE|RESPOND)\b")),
    # Row 535: ECVRF (RFC 9381), its own family and role (classifier.py). The libraries' import
    # paths and names (data/operations/vrf.toml, pages read 19.11.2026) and RFC 9381's four suite
    # names. Never `vrf` alone -- virtual routing and forwarding; the calls of a package imported
    # under that name are read in `_vrf_calls`.
    ("ECVRF", "ECVRF usage (RFC 9381 verifiable random function)", re.compile(
        r"[\"`]github\.com/(?:yahoo/coname/vrf|ProtonMail/go-ecvrf/ecvrf|"
        r"google/keytransparency/core/crypto/vrf/p256)[\"`]|"
        r"\becvrf\.(?:GenerateKey|NewPrivateKey|NewPublicKey|PrivateKey|PublicKey)\b|"
        r"\bECVRF-(?:P256-SHA256-(?:TAI|SSWU)|EDWARDS25519-SHA512-(?:TAI|ELL2))\b|"
        r"\bvrf::openssl\b|\bECVRF::from_suite\b|"
        r"\bCipherSuite::(?:P256|K163|SECP256K1)_SHA256_TAI\b")),
    ("SM2", "SM2 usage", re.compile(
        r"\bSM2(?:Engine|Signer|KeyPairGenerator|KeyExchange|ParameterSpec|WITH|with)|"
        r"(?:WITH|With|with)SM2\b|\bcurveSM2\b|\bEVP_PKEY_SM2\b|\bsm2p256v1\b")),
    ("ElGamal", "ElGamal usage", re.compile(r"\bElGamal\w*|\bELGAMAL\w*")),
    ("RC2", "RC2 usage", re.compile(
        r"\bRC2(?:Engine|WrapEngine|ParameterSpec|CryptoServiceProvider)\b|\bRC2\.Create\b|\bRC2\]::Create\b|"
        r"\bEVP_rc2\w*|\bRC2_(?:set_key|ecb_encrypt|encrypt|decrypt|cbc_encrypt|cfb64_encrypt|"
        r"ofb64_encrypt)\b|[<\"]openssl/rc2\.h[>\"]|\balgorithms\.RC2\b|\bARC2\.(?:new|MODE_\w+)\b|"
        r"Crypto(?:dome)?\.Cipher\s+import\s+[^\n#]*\bARC2\b|Crypto(?:dome)?\.Cipher\.ARC2\b|"
        r"\brc2::|\bforge\.rc2\b|(?i:[\"']rc2-(?:40-|64-|128-)?(?:cbc|ecb|cfb|ofb)[\"'])")),
    ("MD4", "MD4 usage", re.compile(
        r"\bMD4(?:Digest|_Init|_Update|_Final|Init|Update|Final)\b|\bEVP_md4\b|\bmd4::|"
        r"hashlib\.new\(\s*[\"']md4[\"']|Crypto(?:dome)?\.Hash(?:\s+import\s+[^\n#]*\b|\.)MD4\b|"
        r"\bMD4\.new\b|[<\"]openssl/md4\.h[>\"]")),
    ("MD2", "MD2 usage", re.compile(
        r"\bMD2(?:Digest|_Init|_Update|_Final|Init|Update|Final)\b|\bEVP_md2\b|\bmd2::|"
        r"Crypto(?:dome)?\.Hash(?:\s+import\s+[^\n#]*\b|\.)MD2\b|\bMD2\.new\b|[<\"]openssl/md2\.h[>\"]")),
    # NIST's name for triple DES and the RC4 alias; neither is a word.
    ("3DES", "3DES named as TDEA", re.compile(r"(?<![A-Za-z0-9])TDEA(?:WRAP)?(?![A-Za-z0-9])")),
    ("RC4", "RC4 named as ARCFOUR", re.compile(
        r"(?<![A-Za-z0-9])arcfour(?:128|256)?(?![A-Za-z0-9])", re.IGNORECASE)),
    # Korea's KpqC selections and BIKE by Bouncy Castle's parameter names. "Smaug" is a
    # dragon and "aimer" French, so both need their T or a parameter set or an API word.
    ("HAETAE", "HAETAE usage (KpqC)", re.compile(r"(?<![A-Za-z])haetae", re.IGNORECASE)),
    ("SMAUG-T", "SMAUG-T usage (KpqC)", re.compile(r"(?<![A-Za-z])(?i:smaug[-_]?t)(?![a-z])")),
    ("AIMer", "AIMer usage (KpqC)", re.compile(
        r"(?<![A-Za-z])AIM(?:er|ER)(?=[-_]?(?:128|192|256)|[A-Z])|"
        r"(?i:(?<![A-Za-z])aimer[-_]?(?:128|192|256)[fs]?)")),
    ("BIKE", "BIKE usage", re.compile(r"(?<![A-Za-z])BIKE(?:128|192|256)(?![0-9])")),
    # Bouncy Castle's lightweight classes for the post-quantum schemes (org/bouncycastle/
    # pqc/crypto/*), whose names put the API word straight after the scheme.
    *[(family, f"{family} named by a Bouncy Castle class", re.compile(
        rf"\b(?:{names})(?:KEMExtractor|KEMGenerator|KeyGenerationParameters|KeyPairGenerator|"
        rf"PrivateKeyParameters|PublicKeyParameters|Signer)\b"))
      for names, family in (("HQC", "HQC"), ("UOV", "UOV"), ("CMCE", "Classic McEliece"),
                            ("Falcon", "Falcon"), ("NTRU|NTRUPlus|NTRULPRime|SNTRUPrime", "NTRU"),
                            ("HAETAE", "HAETAE"), ("AIMer", "AIMer"), ("SmaugT", "SMAUG-T"),
                            ("Mayo", "MAYO"), ("LMS|HSS", "HSS/LMS"))],
    ("HSS/LMS", "HSS/LMS named by a Bouncy Castle class", re.compile(
        r"\bLM(?:Ots|Sig)Parameters\b")),
    # ---- ZA-OPRAVYANE row 137: the header a C file includes and the types it declares its
    # keys with (A-C classes G and H, 23.10.2026), and the Java/Bouncy Castle classes whose
    # API word follows the algorithm (B class C25). Header and type names from OpenSSL 3.6.5,
    # BoringSSL, Mbed TLS 3.6.7, wolfSSL 5.9.4, liboqs 0.16.0 and NSS 3.132; classes from
    # JDK 27 java.security.{spec,interfaces} and Bouncy Castle r1rv86v2; pyca 50.0.2.
    *[(family, f"{family} named by a library header", re.compile(rf"[<\"](?:{paths})\.h[>\"]"))
      for family, paths in (
          ("RSA", r"openssl/rsaerr|mbedtls/rsa"),
          ("DSA", r"openssl/dsaerr|wolfssl/wolfcrypt/dsa"),
          ("DH", r"openssl/dherr|mbedtls/dhm"),
          ("EC", r"openssl/ec(?:_key)?|mbedtls/ec(?:p|jpake)|wolfssl/wolfcrypt/(?:eccsi|sakke)"),
          ("DES", r"openssl/des|mbedtls/des"), ("MD5", r"mbedtls/md5"), ("SHA1", r"mbedtls/sha1"),
          ("MD4", r"wolfssl/wolfcrypt/md4"), ("MD2", r"wolfssl/wolfcrypt/md2"),
          ("RC2", r"wolfssl/wolfcrypt/rc2"), ("X448", r"wolfssl/wolfcrypt/curve448"),
          ("SM2", r"wolfssl/wolfcrypt/sm2"),
          ("HSS/LMS", r"mbedtls/lms|wolfssl/wolfcrypt/wc_lms|oqs/sig_stfl_lms(?:_wrap)?"),
          ("BIKE", r"oqs/kem_bike"), ("HQC", r"oqs/kem_hqc"), ("Falcon", r"oqs/sig_falcon"),
          ("MAYO", r"oqs/sig_mayo"), ("UOV", r"oqs/sig_uov"))],
    # C types. `RSA`, `DSA` and `DH` alone are words, so only as a pointer declaration.
    *[(family, f"{family} named by a C type", re.compile(
        # Not after pyca's module: `dh.DHPrivateKey` is its class, not the C type (row 706); cgo's
        # `C.EC_KEY` still is the C type.
        rf"(?<!dh\.)(?<!dsa\.)(?<!rsa\.)(?<!ec\.)\b(?:{names})\b" + (rf"|(?<![\w.>])(?:const\s+)?{bare}\s*\*+\s*(?:const\s+)?[A-Za-z_]"
                                if bare else "")))
      for family, bare, names in (
          ("RSA", "RSA", r"RSA_METHOD|RSA_OAEP_PARAMS|RSA_PSS_PARAMS|rsa_st|rsa_meth_st|"
                         r"rsa_(?:pss|oaep)_params_st|RSA(?:Private|Public)KeyStr|RsaPadding|RsaNb|"
                         r"sp_rsa_ctx|gnutls_rsa_params_t"),
          ("DSA", "DSA", r"DSA_SIG|DSA_SIG_st|DSA_METHOD|dsa_st|DSA(?:Private|Public)KeyStr|DsaKey|"
                         r"WOLFSSL_DSA"),
          ("DH", "DH", r"DH_METHOD|dh_st|DHParams(?:Str)?|DH(?:Private|Public)Key(?:Str)?|"
                       r"SECKEYDHParams|DhParams|DhNb|WOLFSSL_DH|sp_dh_ctx|gnutls_dh_params_t|"
                       r"psa_dh_family_t"),
          ("EC", "", r"EC_(?:KEY|GROUP|POINT|METHOD|KEY_METHOD)|ec_key_st|"
                     r"WOLFSSL_EC_(?:KEY|GROUP|POINT|METHOD|BUILTIN_CURVE)|ecc_point|ecc_set_type|"
                     r"ecc_curve_id|ecc_oid_t|ECParams(?:Str)?|ECFieldID(?:Str)?|"
                     r"EC(?:Private|Public)KeyStr|psa_ecc_family_t|mbedtls_ecjpake_context"),
          ("DES", "", r"(?:const_)?DES_cblock|DES_key_schedule|DES_ks|DES_LONG|DESContext(?:Str)?"),
          ("MD5", "", r"MD5_CTX|MD5Context(?:Str)?|MD5state_st|md5_state_st"),
          ("MD4", "", r"MD4_CTX|MD4state_st|md4_state_st|wc_Md4"),
          ("MD2", "", r"MD2_CTX|MD2_INT|MD2Context(?:Str)?|MD2state_st|wc_Md2"),
          ("SHA1", "", r"SHA_CTX|SHA1Context(?:Str)?|wc_Sha"),
          ("RC4", "", r"RC4_KEY|rc4_key_st|RC4Context(?:Str)?"),
          ("RC2", "", r"RC2_KEY|RC2_INT|rc2_key_st|RC2Context(?:Str)?|wc_Rc2"),
          ("X448", "", r"curve448_key"), ("Falcon", "", r"falcon_key"),
          ("HSS/LMS", "", r"LmsKey|LmsParams|HssPrivKey|wc_Lms(?:Parm|Rc|State)|oqs_lms_\w+"))],
    # Java and Bouncy Castle classes (C25), and the JS/Python/Rust equivalents.
    ("DSA", "DSA named by a Java/Bouncy Castle class", re.compile(
        r"\bDSA(?:Signer|DigestSigner|KeyPairGenerator|ParametersGenerator|Key|"
        r"GenParameterSpec|ParameterSpec)\b|\bPlainDSAEncoding\b")),
    # Rows 706/694/661(b)/681(b): the pyca and node-forge spellings below were in the Java
    # rules and carried their Java descriptions; each now names its own library.
    ("DSA", "DSA named by a pyca/cryptography class", re.compile(r"\bdsa\.DSA\w+")),
    ("ECDH", "ECDH named by a Bouncy Castle class", re.compile(
        r"\bECDH(?:Basic|Raw|C)Agreement\b|\bECDHCUnifiedAgreement\b")),
    ("EC", "EC named by a Java/Bouncy Castle class", re.compile(
        r"\bECKey(?:PairGenerator)?\b|(?<!\bec\.)\bEllipticCurve\b")),
    ("EC", "EC named by a pyca/cryptography class", re.compile(
        r"\bec\.(?:EllipticCurve\w*|Brainpool\w+)")),
    ("RSA", "RSA named by a Java/Bouncy Castle class", re.compile(
        r"\bRSA(?:KeyGenParameterSpec|PrivateCrtKey|MultiPrimePrivateCrtKey(?:Spec)?|"
        r"OtherPrimeInfo|DigestSigner|BlindingEngine|BlindingFactorGenerator|"
        r"BlindSignature(?:Client|Server)|KEMExtractor|KEMGenerator|KeyEncapsulation)\b|"
        r"\b(?:ISO9796d2(?:PSS)?|PSS|X931)Signer\b|\b(?:ISO9796d1|OAEP|PKCS1)Encoding\b|"
        r"\b(?:PSS|OAEP)ParameterSpec\b")),
    ("RSA", "RSA named by a pyca/cryptography class", re.compile(r"\brsa\.RSA\w+")),
    ("RSA", "RSA named by a node-forge function", re.compile(
        r"\bforge\.pki\.(?:wrap|encrypt|decrypt)RsaPrivateKey\b|\bpublicKeyToRSAPublicKey(?:Pem)?\b")),
    ("DH", "DH named by a Java class", re.compile(
        r"\bDH(?:Key|GenParameterSpec|ParameterSpec|PrivateKeySpec|PublicKeySpec)\b")),
    ("DH", "DH named by a pyca/cryptography class", re.compile(r"\bdh\.DH\w+")),
    ("DES", "DES named by a Java/Bouncy Castle class", re.compile(
        r"\bDES(?:KeyGenerator|KeySpec)\b")),
    ("DES", "DES named by node-forge", re.compile(r"\bforge\.des\.")),
    ("3DES", "3DES named by the RustCrypto des crate", re.compile(r"\bdes::Tdes\w+")),
    ("EdDSA", "EdDSA named by a JCA type", re.compile(
        r"\bEdEC(?:Key|PrivateKey|PublicKey|Point|PrivateKeySpec|PublicKeySpec)\b|"
        r"\bEdDSAParameterSpec\b")),
    ("X25519", "XDH named by a JCA type (X25519, or X448)", re.compile(
        r"\bXEC(?:Key|PrivateKey|PublicKey|PrivateKeySpec|PublicKeySpec)\b")),
    ("BLS", "BLS named by a Bouncy Castle class", re.compile(r"\bBLS(?:Signer|KeyPairGenerator)\b")),
    ("Schnorr", "Schnorr named by a Bouncy Castle class", re.compile(r"\bBIP340Signer\b")),
    # ---- ZA-OPRAVYANE row 138: JCA and Bouncy Castle algorithm names the `withRSA`/`withDSA`
    # rules stopped short of (B classes C08, C10, C17, C18, C28, C29, C30, 23.10.2026): a
    # suffix after the family (`...WithRSAEncryption`, `...inP1363Format`), the digest/scheme
    # spelling (`SHA256/RSA`), and the EC and DH schemes not spelled ECDSA/ECDH. Names from
    # the Bouncy Castle r1rv86v2 provider and JDK 27 Standard Names.
    ("RSA", "RSA named by a JCA/Bouncy Castle signature or padding name", re.compile(
        r"\w*with(?:RSAEncryption|RSASSA[-_]PSS|RSA/?PSS|RSA/X9\.31|RSA/ISO9796-2)\b|"
        r"(?-i:(?<![A-Za-z0-9_])RAWRSA(?:SSA-PSS|PSS)?(?![A-Za-z0-9_]))", re.IGNORECASE)),
    ("RSA", "RSA named by a pyca/cryptography padding class", re.compile(
        r"\bpadding\.(?:PSS|OAEP|PKCS1v15)\b|\bPKCS1v15\s*\(", re.IGNORECASE)),
    ("RSA", "RSA named as <digest>/RSA", re.compile(
        r"(?<![A-Za-z0-9])(?:MD[245]|SHA[-0-9()]*|RIPEMD\d+|RMD\d+)/RSA(?![A-Za-z])")),
    ("DSA", "DSA named by a JCA/Bouncy Castle signature name", re.compile(
        r"\w*withDSAinP1363Format\b|(?<![A-Za-z0-9])DSAwithSHA|"
        r"(?<![A-Za-z0-9])(?:SHA[-0-9()]*|RIPEMD\d+)/DSA(?![A-Za-z])|"
        r"(?-i:(?<![A-Za-z0-9_])(?:RAW|DET)DSA(?![A-Za-z0-9_]))|\w*with(?:DET|D)DSA\b",
        re.IGNORECASE)),
    ("ECDSA", "ECDSA named by a JCA/Bouncy Castle signature name", re.compile(
        r"\w*withECDSAinP1363Format\b|(?:\w*with|(?<![A-Za-z0-9]))(?:DETECDSA|ECDDSA)\b",
        re.IGNORECASE)),
    # EC schemes that are not ECDSA or ECDH by name: Nyberg-Rueppel and ECCSI (RFC 6507) sign,
    # ECIES and ECMQV agree a key on the curve; the cofactor and unified ECDH variants.
    ("EC", "EC signature named as ECNR or ECCSI", re.compile(
        r"(?:\w*with|(?<![A-Za-z0-9]))ECNR(?:Signer)?\b|\bECCSI\w*", re.IGNORECASE)),
    ("ECDH", "ECDH named as ECIES, ECMQV or a cofactor/unified ECDH variant", re.compile(
        r"(?<![A-Za-z])ECIES\w*|(?<![A-Za-z])EC(?:C?DH[CU]?|MQV)(?:with\w*?C?KDF)?(?![A-Za-z])|"
        r"\bECDHC(?:Basic|Raw|Staged|Unified)Agreement\b|\bECMQV(?:Basic|Raw)Agreement\b|"
        r"(?<![A-Za-z])MQVwith\w*?KDF\b|\bhpke\.(?:New)?DHKEM\w*", re.IGNORECASE)),
    ("DH", "DH named by a KDF agreement, DHIES or a Bouncy Castle class", re.compile(
        r"(?i:(?<![A-Za-z])DHU?with\w*?C?KDF\b|(?<![A-Za-z])DHIES\w*)|"
        r"\bDH(?:Agreement|UnifiedAgreement|StandardGroups|BasicKeyPairGenerator)\b|"
        r"\bMQVBasicAgreement\b")),
    ("X25519", "XDH named by a Bouncy Castle agreement (X25519, or X448)", re.compile(
        r"\bXDH(?:Basic|Unified)Agreement\b|(?<![A-Za-z])XDHwith\w+")),
    ("ElGamal", "ElGamal named by a package or within a longer name", re.compile(
        r"\belgamal\.\w+|\w+ElGamal\w*")),
    # Libgcrypt names a key by its algorithm in an S-expression: "(genkey (rsa (nbits
    # 4:2048)))", "(public-key (rsa (n n-mpi ) (e e-mpi )))", "(private-key (dsa ...",
    # "(private-key (ecc (curve ..." -- "To create an Elgamal key, substitute "elg" for "rsa""
    # (Libgcrypt manual, General public-key related Functions; RSA, DSA, ECC key parameters).
    *[(family, f"{family} key in a Libgcrypt S-expression", re.compile(
        rf"\((?:genkey|public-key|private-key)\s*\(\s*{name}(?![\w-])"))
      for family, name in (("RSA", "rsa"), ("DSA", "dsa"), ("ElGamal", "elg"), ("EC", "ecc"))],
    # The digest glued to the scheme in a signature or PBE name (`MD5withRSA`, `MD2/RSA`,
    # `PBEWITHMD5ANDDES`). SHA-1 in the same shapes is row 143.
    *[(family, f"{family} named in a signature or PBE name", re.compile(
        rf"(?<![A-Za-z0-9]){family}(?=with|/|and)|PBEWITH{family}AND", re.IGNORECASE))
      for family in ("MD5", "MD2", "MD4")],
    # PKCS#12 and PKCS#5 PBE names: PKCS#12's bare `SHA` is SHA-1, DES2KEY/DES3KEY two- and
    # three-key triple DES.
    ("SHA1", "SHA-1 named in a PBE name", re.compile(r"PBEWITHSHA(?:-?1)?AND", re.IGNORECASE)),
    ("RC2", "RC2 named in a PBE name", re.compile(r"PBEWITH\w*?AND\d*(?:BIT)?RC2", re.IGNORECASE)),
    ("RC4", "RC4 named in a PBE name", re.compile(r"PBEWITH\w*?AND\d*(?:BIT)?RC4", re.IGNORECASE)),
    ("3DES", "3DES named in a PBE name", re.compile(r"PBEWITH\w*?ANDDES[23]KEY", re.IGNORECASE)),
    ("DES", "DES named in a PBE name", re.compile(
        r"PBEWITH(?:MD2|MD5|SHA-?1?)ANDDES(?:-CBC)?(?![A-Za-z0-9])", re.IGNORECASE)),
    # ---- ZA-OPRAVYANE row 140: the family named only by the package, enum or constant it
    # is reached through (B classes C20-C24, C32, C33, C35, 23.10.2026). Members from Go
    # 1.27.3 and x/crypto v0.58.0 (crypto, crypto/{dsa,elliptic,rsa,des,md5,sha1,x509},
    # ssh, ssh/agent, openpgp/packet), RustCrypto, rustls 0.23.46, ring 0.17.14, aws-lc-rs
    # 1.18.2, .NET v10.0.13 and pycryptodome/python-rsa. Case-sensitive: each library
    # writes its names exactly so. Only named members where the package is also a word.
    ("DSA", "DSA named by a package, enum or constant", re.compile(
        r"(?<![A-Za-z_-])dsa\.(?:Parameters|PublicKey|PrivateKey|ParameterSizes|"
        r"ErrInvalidPublicKey|L\d{4}N\d{3})\b|"
        # RustCrypto's dsa crate by its own items: `namespace dsa` is also data structures
        # and algorithms in C++.
        r"\bdsa::(?:OID|Signature|SigningKey|VerifyingKey|Components|KeySize|BoxedUint)\b|"
        r"\bx509\.DSA\b|"
        r"\bssh\.(?:Insecure)?(?:KeyAlgo|CertAlgo|CertSigAlgo|SigAlgo)DSA\w*|"
        r"\bpacket\.(?:PubKeyAlgo|New)DSA\w*|\bSignatureAlgorithm::DSA\b|"
        r"\bCngAlgorithmGroup\.Dsa\b|\bDSA(?:OpenSsl|Parameters|Signature(?:De)?[Ff]ormatter|"
        r"CertificateExtensions)\b|CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?DSA\"")),
    ("EC", "EC named by a package, enum or constant", re.compile(
        r"\belliptic\.(?:GenerateKey|Marshal|MarshalCompressed|Unmarshal|UnmarshalCompressed|"
        r"Curve|CurveParams)\b|\belliptic_curve::|\bk256::|\bCngKeyBlobFormat\.Ecc\w+|\bECCurve\b")),
    ("RSA", "RSA named by a package, enum or constant", re.compile(
        r"\brsa\.(?:EncryptOAEPWithOptions|PSSOptions|PSSSaltLength\w+|DecryptPKCS1v15SessionKey|"
        r"PKCS1v15DecryptOptions|OAEPOptions|PrecomputedValues|CRTValue|ErrMessageTooLong|"
        r"ErrDecryption|ErrVerification|encrypt|decrypt|sign|verify|find_signature_hash|"
        r"compute_hash|sign_hash)\b|\brsa::|\bx509\.RSA\b|"
        r"\bssh\.(?:Insecure)?(?:KeyAlgo|CertAlgo|CertSigAlgo|SigAlgo)RSA\w*|"
        r"\bagent\.SignatureFlagRsa\w*|\bpacket\.(?:PubKeyAlgo|New)RSA\w*|"
        r"\bSignatureAlgorithm::RSA\b|\bOAEP_SHA\d+_MGF1SHA\d+\b|\bCngAlgorithmGroup\.Rsa\b|"
        r"\bRSA(?:Encryption|Signature)Padding(?:Mode\.\w+)?\b|\bRSAParameters\b|"
        r"\bRSA(?:OAEP|PKCS1)(?:KeyExchange|Signature)(?:De)?[Ff]ormatter\b|"
        r"\bPKCS1MaskGenerationMethod\b|\bExchangeAlgorithmType\.Rsa\w+|"
        r"\bRSA\.(?:generate|import_key|importKey|construct)\b|"
        r"CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?RSA\"")),
    ("ECDSA", "ECDSA named by a Go ssh or openpgp constant", re.compile(
        r"\bssh\.(?:KeyAlgo|CertAlgo)(?:SK)?ECDSA\w*|\bpacket\.(?:PubKeyAlgo|New)ECDSA\w*")),
    ("ECDH", "ECDH named by a package, enum or constant", re.compile(
        r"\bssh\.KeyExchangeECDH\w*|\bpacket\.PubKeyAlgoECDH\b|\bECDiffieHellman\w+|"
        r"\bDH\.key_agreement\b")),    # pycryptodome's Crypto.Protocol.DH is ECDH (row 71)
    ("DH", "DH named by a package, enum or constant", re.compile(
        r"\bssh\.(?:Insecure)?KeyExchangeDH\w*|\bNamedGroup::FFDHE\d+\b")),
    ("X25519", "X25519 named by a Go ssh constant", re.compile(r"\bssh\.KeyExchangeCurve25519\w*")),
    ("X448", "X448 named as a pycryptodome curve", re.compile(
        r"\bECC\.generate\([^)\n]*curve\s*=\s*[\"'][Cc]urve448[\"']")),
    ("Ed25519", "Ed25519 named by a Go ssh constant", re.compile(
        r"\bssh\.(?:KeyAlgo|CertAlgo)(?:SK)?ED25519\w*")),
    ("ML-DSA", "ML-DSA named by a Go ssh constant", re.compile(
        r"\bssh\.(?:KeyAlgo|CertAlgo)MLDSA\w*")),
    ("RC4", "RC4 named by a package, enum or constant", re.compile(
        r"\bssh\.InsecureCipherRC4\w*|\b(?:CipherAlgorithmType|CngAlgorithm)\.Rc4\b")),
    ("MD5", "MD5 named by a package, enum or constant", re.compile(
        r"\bcrypto\.MD5(?:SHA1)?\b|\bmd5\.(?:Size|BlockSize)\b|\bssh\.FingerprintLegacyMD5\b|"
        r"\bHashAlgorithm::MD5\b|\bCngAlgorithm\.MD5\b|\bHashAlgorithmType\.Md5\b|"
        r"CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?MD5(?:Cng|Managed|"
        r"CryptoServiceProvider)?\"|xmldsig-more#(?:rsa-)?md5\b")),
    ("SHA1", "SHA-1 named by a package, enum or constant", re.compile(
        r"\bcrypto\.(?:MD5)?SHA1\b|\bsha1\.(?:Size|BlockSize)\b|\bHashAlgorithm::SHA1\b|"
        r"\b(?:HKDF_)?SHA1_(?:FOR_LEGACY_USE_ONLY|OUTPUT_LEN)\b|\bCngAlgorithm\.Sha1\b|"
        r"\b(?:HashAlgorithmType|X509SubjectKeyIdentifierHashAlgorithm)\.(?:Sha1|ShortSha1|"
        r"CapiSha1)\b|\bSHA\.new\b|CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?"
        r"SHA1?(?:Cng|Managed|CryptoServiceProvider)?\"|xmldsig#(?:rsa-|dsa-|hmac-)?sha1\b")),
    ("MD4", "MD4 named by a package or constant", re.compile(
        r"\bcrypto\.MD4\b|\bmd4\.(?:New|Size|BlockSize|Sum)\b")),
    ("DES", "DES named by a package, enum or constant", re.compile(
        r"\bdes\.(?:BlockSize|KeySizeError)\b|\bdes::(?:Des|WeakKeyError)\b|"
        r"\bDES_(?:FOR_LEGACY_USE_ONLY|KEY_LEN|"
        r"CBC_IV_LEN)\b|\bCipherAlgorithmType\.Des\b|"
        r"CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?DES\"|xmlenc#des-cbc\b")),
    ("3DES", "3DES named by a package, enum or constant", re.compile(
        r"\bTDES_FOR_LEGACY_USE_ONLY\b|\bCipherAlgorithmType\.TripleDes\b|"
        r"CryptoConfig\.\w+\(\s*\"Triple ?DES\"|xmlenc#tripledes-cbc\b")),
    ("RC2", "RC2 named by a package, enum or constant", re.compile(
        r"\bCipherAlgorithmType\.Rc2\b|CryptoConfig\.\w+\(\s*\"(?:System\.Security\.Cryptography\.)?"
        r"RC2(?:CryptoServiceProvider)?\"")),
    # ---- ZA-OPRAVYANE row 141: protocol settings (B classes C04, C11-C15, 23.10.2026). Names
    # from IANA's TLS SignatureScheme, SSH, JOSE, COSE and DNSSEC registries (read 21.10 to
    # 29.09.2026), Go crypto/tls and strongSwan 6.1.0's proposal keywords. Short words only
    # under the key that gives them their meaning; the match starts at the key.
    ("RSA", "RSA named by a TLS SignatureScheme, SSH or JOSE/COSE name", re.compile(
        r"(?<![A-Za-z0-9_])rsa_(?:pss_(?:rsae|pss)_sha(?:256|384|512)|"
        r"pkcs1_(?:sha1|sha224|sha256|sha384|sha512|md5)(?:_legacy)?)(?![A-Za-z0-9_])|"
        r"\btls\.(?:PKCS1|PSS)WithSHA\d+\b|"
        r"(?<![A-Za-z0-9-])(?:rsa(?:1024|2048)-sha(?:1|256)|(?:spki|pgp)-sign-rsa|"
        r"x509v3-rsa2048-sha256)(?![A-Za-z0-9-])|(?<![A-Za-z])RSAES-OAEP\b|"
        r"[\"']alg[\"']\s*:\s*[\"']RS1[\"']")),
    ("DSA", "DSA named by an SSH host key type or a BIND algorithm", re.compile(
        r"(?<![A-Za-z0-9-])(?:spki|pgp)-sign-dss(?![A-Za-z0-9-])|"
        r"\balgorithm\s+[\"']?dsa[\"']?\s*;", re.IGNORECASE)),
    ("DH", "DH named by an SSH GSS key exchange or a BIND algorithm", re.compile(
        r"(?<![A-Za-z0-9-])gss-(?:group\d+|gex)-sha\d+-|\balgorithm\s+[\"']?dh[\"']?\s*;",
        re.IGNORECASE)),
    ("SM2", "SM2 named by a TLS SignatureScheme or DNSSEC mnemonic", re.compile(
        r"(?<![A-Za-z0-9])(?:sm2sig_sm3|sm2sm3)(?![A-Za-z0-9])", re.IGNORECASE)),
    ("GOST R 34.10", "GOST R 34.10 named by a DNSSEC mnemonic", re.compile(
        r"(?<![A-Za-z0-9-])ecc-gost(?:12)?(?![A-Za-z0-9-])", re.IGNORECASE)),
    ("DES", "DES named as an SSH cipher", re.compile(
        r"(?<![A-Za-z0-9])des-cbc(?:@ssh\.com)?(?![A-Za-z0-9-])", re.IGNORECASE)),
    # S4 (0.63.0): `openssl enc -CIPHER` and `openssl CIPHER`, the names of openssl-enc(1), SUPPORTED
    # CIPHERS (docs.openssl.org/3.5/man1/openssl-enc), of the families read here; in a shell line or
    # the list of a program's arguments.
    *[(family, f"{family} chosen for openssl enc", re.compile(
        rf"\bopenssl(?:\.exe)?[\"'\s,]+(?:enc[\"'\s,](?:[^\n|;&]*?[\"'\s,])?-)?(?:{names})(?![\w-])"))
      for family, names in (("DES", "des(?:-(?:cbc|cfb|ofb|ecb))?"),
                            ("3DES", "des3|des-ede3?(?:-(?:cbc|cfb|ofb))?"),
                            ("RC2", "rc2(?:-(?:cbc|cfb|ecb|ofb|64-cbc|40-cbc))?"),
                            ("RC4", "rc4(?:-(?:64|40))?"),
                            ("AES-ECB", "aes-(?:128|192|256)-ecb"))],
    ("MD5", "MD5 named as an SSH MAC", re.compile(
        r"(?<![A-Za-z0-9-])hmac-md5(?:-96)?(?:-etm@openssh\.com)?(?![A-Za-z0-9-])")),
    # strongSwan proposals (swanctl.conf `proposals`, ipsec.conf `ike`/`esp`/`ah`): the
    # keywords between dashes, read only on such a line.
    *[(family, f"{family} named in a strongSwan proposal", re.compile(
        rf"\b(?:proposals|ike|esp|ah)\s*=\s*[^#\n]*?(?<![A-Za-z0-9_])(?:{words})(?=[-,!\s]|$)",
        re.IGNORECASE))
      for family, words in (("DES", "des"), ("SHA1", "sha1?|sha1_160"), ("MD5", "md5(?:_128)?"))],
    ("EC", "EC named by a strongSwan brainpool group", re.compile(
        r"(?<![A-Za-z])ecp(?:224|256|384|512)bp(?![0-9A-Za-z])", re.IGNORECASE)),
    # JOSE (RFC 7518, draft-ietf-jose-hpke-encrypt) and COSE (RFC 9864) names, only as an
    # `alg` value or a quoted name: HPKE-0..2 and 7 are NIST curves, 3-4 X25519, 5-6 X448.
    ("SHA1", "SHA-1 named as a JOSE algorithm (RS1, HS1)", re.compile(
        r"[\"']alg[\"']\s*:\s*[\"'][RH]S1[\"']")),
    ("ECDSA", "ECDSA named as a fully specified JOSE/COSE algorithm (ESP*, ESB*)", re.compile(
        r"[\"'](?:ESP(?:256|384|512)|ESB(?:256|320|384|512))[\"']")),
    ("ECDH", "ECDH named as a JOSE HPKE algorithm (P-256, P-384, P-521)", re.compile(
        r"[\"']HPKE-[0127](?:-KE)?[\"']")),
    ("X25519", "X25519 named as a JOSE HPKE algorithm", re.compile(r"[\"']HPKE-[34](?:-KE)?[\"']")),
    ("X448", "X448 named as a JOSE HPKE algorithm", re.compile(r"[\"']HPKE-[56](?:-KE)?[\"']")),
    # A JWK/COSE key's curve and type (RFC 7518 6.2, RFC 9053 7.1).
    ("EC", "EC named by a JWK or COSE key's crv or kty", re.compile(
        r"[\"']crv[\"']\s*:\s*[\"'](?:P-(?:256|384|521)|brainpoolP\d{3}r1|secp256k1)[\"']|"
        r"[\"']kty[\"']\s*:\s*[\"']EC2?[\"']")),
    ("X448", "X448 named by Node's key generation", re.compile(
        r"\bgenerateKeyPair(?:Sync)?\(\s*[\"']x448[\"']")),
    # Curve448 by name: OpenSSH's curve448-sha512, strongSwan's curve448, pycryptodome.
    ("X448", "X448 named as curve448", re.compile(r"(?<![A-Za-z])curve448(?![0-9])", re.IGNORECASE)),
    # ---- ZA-OPRAVYANE row 142: composites and hybrids with a half unreported (B classes C03
    # and C31, 23.10.2026). .NET 10 CompositeMLDsaAlgorithm members, Go 1.27 crypto/hpke and
    # x/crypto/ssh, OpenSSL's curveSM2MLKEM768, Bouncy Castle's hash-then-sign and X-Wing
    # classes. The post-quantum scheme glued after `with` is read in capitals only.
    ("ML-DSA", "ML-DSA named by a composite or hash-then-sign name", re.compile(
        r"(?<=[Ww][Ii][Tt][Hh])ML-?DSA|\bHashMLDSASigner\b|\bCompositeMLDsa\w*")),
    ("SLH-DSA", "SLH-DSA named by a hash-then-sign name", re.compile(
        r"(?<=[Ww][Ii][Tt][Hh])(?:SLH-?DSA|SPHINCS)|\bHashSLHDSASigner\b")),
    ("ECDSA", "ECDSA half of an ML-DSA composite", re.compile(
        r"(?i:MLDsa\d+WithECDsa)|(?i:mldsa\d+[-_](?:nist)?p(?:256|384|521))(?![0-9])")),
    ("Ed25519", "Ed25519 half of an ML-DSA composite", re.compile(r"(?i:MLDsa\d+WithEd25519)")),
    ("Ed448", "Ed448 half of an ML-DSA composite", re.compile(r"(?i:MLDsa\d+WithEd448)")),
    ("RSA", "RSA half of an ML-DSA composite", re.compile(r"(?i:MLDsa\d+WithRSA)")),
    ("ECDH", "ECDH half of an ML-KEM hybrid (NIST curve)", re.compile(
        r"(?i:(?<![A-Za-z])MLKEM(?:768|1024)[-_]?P(?:256|384|521))(?![0-9])")),
    ("ML-KEM", "ML-KEM half of a Go ssh hybrid key exchange", re.compile(r"\bssh\.KeyExchangeMLKEM\w*")),
    ("SM2", "SM2 half of the curveSM2MLKEM768 hybrid", re.compile(r"\bcurveSM2MLKEM\d+\b")),
    *[(family, "X-Wing hybrid KEM (ML-KEM-768 + X25519), Bouncy Castle class", re.compile(
        r"\bXWing(?:KeyGenerationParameters|KeyPairGenerator|KeyParameters|PrivateKeyParameters|"
        r"PublicKeyParameters|KEMExtractor|KEMGenerator)\b")) for family in ("ML-KEM", "X25519")],
    # ---- ZA-OPRAVYANE row 143: narrow gaps (A-C sections 4-5, 23.10.2026). SHA-1 was found
    # for 29 of 535 library names: the rule above lists calls, and SHA1 glued to a scheme,
    # a separator or a camel-case word was never read. SHA-1 as a whole name here, after
    # `with`/`and`/`hmac`/`md5`/`mgf1`, or as `Sha1` after a lower-case letter; never before
    # a digit (SHA-128, SHA1024) or a lower-case word (`sha1sum` is a tool, not a name part)
    # other than with/and/kdf. Joined on at least one side (`_`, `-`, `.`, `/`, `=`, a glued
    # word, a capital) or quoted alone: "legacy SHA1 path removed" is prose, not a name (the
    # A-C negative control). Bare `SHA` only glued to `with` or `/` and a signature.
    ("SHA1", SHA1_COMPOUND_NAME, re.compile(
        r"(?:(?<=[_./=-])|(?<=[Ww][Ii][Tt][Hh])|(?<=[Aa][Nn][Dd])|(?<=[Hh][Mm][Aa][Cc])|"
        r"(?<=[Mm][Dd]5)|(?<=[Mm][Gg][Ff]1))(?i:sha[-_]?1)(?:(?![0-9a-z])|(?=with|and|kdf|ckdf))|"
        r"(?<![A-Za-z0-9])(?i:sha[-_]?1)(?=[_(-]|[A-Z]|with|and|kdf|ckdf)|"
        r"(?<=[\"'])(?i:sha-?1)(?=[\"'])|"
        r"(?<=[a-z])Sha1(?![0-9a-z])|(?<=[0-9])SHA1(?![0-9a-z])|"   # DH14SHA1, MD5SHA1
        r"(?<![A-Za-z0-9])SHA(?=(?:with|WITH|With)(?:RSA|DSA|ECDSA)|/(?:RSA|DSA|ECDSA)\b)")),
    # Row 466 (QCI CBOM-Benchmark 2.6.6): SHA-1 quoted alone was a row (`TOKEN_DIGEST = "sha1"`,
    # the third alternative above) and MD5 quoted alone was not: `digest("MD5", data)` into a
    # wrapper over MessageDigest.getInstance, `static final String AUDIT_DIGEST = "MD5"`,
    # `AUDIT_DIGEST = "md5"` gave nothing. The same rule for MD5.
    ("MD5", "MD5 named as a quoted string", re.compile(r"(?<=[\"'])(?i:md5)(?=[\"'])")),
    # Row 377 (W1): a CNG algorithm identifier string, plain, wide (`L"MD5"`) or `TEXT("...")`,
    # as BCryptOpenAlgorithmProvider's second argument (Learn, "CNG Algorithm Identifiers").
    *[(family, f"{family} named by its CNG algorithm identifier string", re.compile(
        r"\bBCryptOpenAlgorithmProvider\s*\([^,]*,\s*(?:L|u|TEXT\(\s*|_T\(\s*)?\"(?:"
        + ids + r")\"")) for family, ids in (
        ("RSA", "RSA|RSA_SIGN"), ("DSA", "DSA"), ("DH", "DH"),
        ("ECDSA", "ECDSA|ECDSA_P256|ECDSA_P384|ECDSA_P521"),
        ("ECDH", "ECDH|ECDH_P256|ECDH_P384|ECDH_P521"),
        ("MD5", "MD5"), ("MD4", "MD4"), ("MD2", "MD2"), ("SHA1", "SHA1"),
        ("3DES", "3DES|3DES_112"), ("DES", "DES|DESX"), ("RC4", "RC4"), ("RC2", "RC2"))],
    # The same identifiers by their bcrypt.h macros, for the asymmetric providers whose key
    # BCryptGenerateKeyPair makes (Learn, BCryptGenerateKeyPair: BCRYPT_RSA_ALGORITHM,
    # BCRYPT_DSA_ALGORITHM, BCRYPT_DH_ALGORITHM; closure keysize/NET). ECDSA_P256 and the
    # others already name their family.
    *[(family, CNG_MACRO_RULE % family, re.compile(
        r"\bBCryptOpenAlgorithmProvider\s*\([^,]*,\s*BCRYPT_" + family + r"(?:_SIGN)?_ALGORITHM\b"))
      for family in ("RSA", "DSA", "DH")],
    # apiname/NET closure (zatv-a): every CNG identifier macro of bcrypt.h a tracked family has
    # (Learn, "CNG Algorithm Identifiers"), wherever it is written -- held in a local before the
    # call, or the hash and cipher providers the rule above leaves out (BCRYPT_MD5_ALGORITHM).
    # A rule of its own, after that one: a provider opened by macro keeps its description.
    *[(family, f"{family} named by its CNG algorithm identifier macro (bcrypt.h)",
       re.compile(r"\bBCRYPT_(?:" + ids + r")_ALGORITHM\b")) for family, ids in (
        ("RSA", "RSA|RSA_SIGN"), ("DSA", "DSA"), ("DH", "DH"), ("ECDSA", "ECDSA|ECDSA_P256|ECDSA_P384|ECDSA_P521"),
        ("ECDH", "ECDH|ECDH_P256|ECDH_P384|ECDH_P521"), ("MD5", "MD5"), ("MD4", "MD4"), ("MD2", "MD2"),
        ("SHA1", "SHA1"), ("3DES", "3DES|3DES_112"), ("DES", "DES|DESX"), ("RC4", "RC4"), ("RC2", "RC2"))],
    # apiname/NET closure (zatv-a): CryptoAPI's ALG_ID constants of wincrypt.h (Learn, ALG_ID),
    # as CryptGenKey, CryptCreateHash or CryptDeriveKey take them, or held in a local first.
    *[(family, f"{family} named by its CryptoAPI ALG_ID", re.compile(r"\bCALG_(?:" + ids + r")\b"))
      for family, ids in (
        ("RSA", "RSA_KEYX|RSA_SIGN"), ("DSA", "DSS_SIGN"), ("DH", "DH_SF|DH_EPHEM"), ("ECDSA", "ECDSA"),
        ("ECDH", "ECDH|ECDH_EPHEM"), ("MD5", "MD5"), ("MD4", "MD4"), ("MD2", "MD2"), ("SHA1", "SHA1|SHA"),
        ("3DES", "3DES|3DES_112"), ("DES", "DES"), ("RC4", "RC4"), ("RC2", "RC2"))],
    # Rows 379, 382, 383 (W1): the digest a Windows certificate, signing or hashing tool is
    # told to use -- New-SelfSignedCertificate -HashAlgorithm, signtool /fd and /td,
    # certutil -hashfile FILE ALG, makecert -a.
    *[(family, f"{family} named as the digest of a Windows signing or hashing tool",
       re.compile(
           r"\bNew-SelfSignedCertificate\b[^\n]*\s-HashAlgorithm\s+[\"']?" + name + r"\b|"
           r"\bsigntool(?:\.exe)?\"?\s+sign\b[^\n]*\s/[ft]d\s+\"?" + name + r"\b|"
           r"\bSet-AuthenticodeSignature\b[^\n]*\s-HashAlgorithm\s+[\"']?" + name + r"\b|"
           r"\bmage(?:\.exe)?\b[^\n]*\s-(?:a|Algorithm)\s+" + name + r"RSA\b|"
           r"\bcertutil(?:\.exe)?\s+-hashfile\s+\S+\s+" + name + r"\b|"
           r"\bmakecert(?:\.exe)?\b[^\n]*\s-a\s+" + name + r"\b", re.IGNORECASE))
      for family, name in (("SHA1", "sha-?1"), ("MD5", "md5"))],
    # sign/NET closure (zatv-a): the XML-DSig signature methods of SignedXml -- "XmlDsigRSASHA1Url
    # Represents the Uniform Resource Identifier (URI) for the standard RSA signature method",
    # XmlDsigDSAUrl the DSA one, both over SHA-1 (Learn, SignedXml fields).
    ("RSA", "RSA named by the XML-DSig signature method of SignedXml",
     re.compile(r"\bXmlDsigRSASHA(?:1|256|384|512)Url\b")),
    ("DSA", "DSA named by the XML-DSig signature method of SignedXml", re.compile(r"\bXmlDsigDSAUrl\b")),
    ("SHA1", "SHA-1 named by the XML-DSig signature or digest method of SignedXml",
     re.compile(r"\bXmlDsig(?:RSASHA1|DSA|SHA1)Url\b")),
    # Row 380: Rfc2898DeriveBytes without a HashAlgorithmName defaults to SHA-1 (SYSLIB0041).
    ("SHA1", "SHA-1 as the default hash of Rfc2898DeriveBytes (no HashAlgorithmName given)",
     re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\((?!.*HashAlgorithmName)(?=.*\)\s*;)")),
    # Row 381: .NET's ECB mode, where the object is named for AES (minimum: its type is
    # usually declared on another line).
    ("AES-ECB", "AES in ECB mode (.NET CipherMode.ECB or EncryptEcb)", re.compile(
        r"\b\w*aes\w*\.Mode\s*=\s*CipherMode\.ECB\b|\b\w*aes\w*\.(?:En|De)cryptEcb\s*\(",
        re.IGNORECASE)),
    # X448 and Ed25519 inside a camel-case name (wolfSSL's SetX448KeyGenCb, libgcrypt-style
    # HpkeDhKemX448Sha512), and libsodium's old batch Ed25519 signature.
    ("X448", "X448 named in a camel-case name", re.compile(r"(?<=[a-z])X448(?=[A-Z_])")),
    ("Ed25519", "Ed25519 named in a camel-case name or libsodium's batch signature", re.compile(
        r"(?<=[a-z])Ed25519(?=[A-Z_])|\bcrypto_sign_edwards25519sha512batch\w*|"
        r"[<\"]sodium/crypto_sign_edwards25519sha512batch\.h[>\"]")),
    # LMS through wolfSSL's parameter sets, liboqs's ids and Mbed TLS's API and types
    # (wolfssl/wolfcrypt/wc_lms.h, oqs/sig_stfl.h, mbedtls/lms.h).
    ("HSS/LMS", "HSS/LMS named by the wolfSSL, liboqs or Mbed TLS API", re.compile(
        r"\bWC_LMS_PARM_\w+|\bOQS_LMS_ID_\w+|\bmbedtls_lms_\w+|\bMBEDTLS_LMS_\w+|"
        r"\b(?:MBEDTLS_)?LMOTS_(?:SHA256|SHAKE)_N\d+_W\d+\b|\bMBEDTLS_LMOTS_\w+")),
    # ---- Round 3 (qrp-pokazateli kragg-3 DEV corpus, 25.10.2026): the Config and Rust misses
    # that were real inventory. An SSH host or identity key named by its file: OpenSSH's
    # ssh_host_<type>_key and id_<type> (ssh-keygen(1) FILES), in Ansible vars, sshd_config,
    # container manifests and test fixtures. Lower case, as the files are named. In
    # configuration only (CONFIG_ONLY): in code `['id_rsa', 'id_dsa']` is a list of names.
    ("RSA", SSH_RSA_KEY_FILE, re.compile(
        r"(?<![A-Za-z0-9])(?:ssh_host_|id_)rsa(?:_key)?(?![A-Za-z0-9])")),
    ("DSA", SSH_DSA_KEY_FILE, re.compile(
        r"(?<![A-Za-z0-9])(?:ssh_host_|id_)dsa(?:_key)?(?![A-Za-z0-9])")),
    # The key type of a generation task: community.crypto's openssl_privatekey `type: RSA`
    # (RSA, DSA, ECC, ...) and openssh_keypair `type: rsa`, a whole YAML value; and
    # ssh-keygen's -t. Ed25519 and ECDSA are named by their own rules already.
    ("RSA", "RSA named as the key type of a generation task (type: RSA, ssh-keygen -t rsa)",
     re.compile(r"^\s*(?:-\s+)?type:\s*[\"']?(?i:rsa)[\"']?\s*(?:#.*)?$|"
                r"\bssh-keygen\b[^\n]*?\s-t\s*[\"']?(?i:rsa)(?![A-Za-z0-9-])")),
    ("DSA", "DSA named as the key type of a generation task (type: DSA, ssh-keygen -t dsa)",
     re.compile(r"^\s*(?:-\s+)?type:\s*[\"']?(?i:dsa)[\"']?\s*(?:#.*)?$|"
                r"\bssh-keygen\b[^\n]*?\s-t\s*[\"']?(?i:dsa)(?![A-Za-z0-9-])")),
    ("EC", "EC named as the key type of a generation task (type: ECC)", re.compile(
        r"^\s*(?:-\s+)?type:\s*[\"']?ECC[\"']?\s*(?:#.*)?$")),
    # DH parameters configured: nginx ssl_dhparam, Dovecot ssl_dh = <file, HAProxy
    # tune.ssl.default-dh-param, Postfix smtpd_tls_dh1024_param_file, Apache
    # SSLOpenSSLConfCmd DHParameters. Each enables finite-field DHE. Settings only: a
    # variable called ssl_dhparams is a name without an operation.
    ("DH", "DH parameters configured (ssl_dhparam, ssl_dh, default-dh-param, DHParameters)",
     re.compile(r"^\s*ssl_dhparam\s+[\"']?[^\s;\"']+|^\s*ssl_dh\s*=\s*<|"
                r"\btune\.ssl\.default-dh-param\s+\d+|\bsmtpd?_tls_dh(?:512|1024)_param_file\s*=|"
                r"\bSSLOpenSSLConfCmd\s+DHParameters\b")),
    # sshd options that name RSA (sshd_config(5); RSAAuthentication is protocol 1's).
    ("RSA", "RSA named by an sshd option (RSAAuthentication, RequiredRSASize)", re.compile(
        r"\b(?:Rhosts)?RSAAuthentication\b|\bRequiredRSASize\b")),
    # Types and variants named after the family, as RustCrypto writes them (ssh-key's
    # RsaKeypair, DsaKeypair, KeypairData::Dsa, Algorithm::Rsa; jwt-simple's
    # RsaOaepDecryptionKey; sigstore's RSAKeys). Case-sensitive: `MlDsa65` and `SlhDsa`
    # have no boundary before the D. DSA by its key and signature types only: libcrux's
    # ML-DSA calls its XOF `DsaXof` (OpenSSH libcrux_internal.h, the relALL gate). Not .NET's
    # DSASignatureFormat, the encoding enum ECDsa.SignData takes too (release R5); its
    # DSASignatureFormatter is DSA's own.
    ("RSA", "RSA named by a type or enum variant (RsaKeypair, RSAKeys, Algorithm::Rsa)",
     re.compile(r"\bRsa[A-Z0-9]\w*|\bRSA[A-Z][a-z]\w*|::Rsa\b")),
    ("DSA", "DSA named by a type or enum variant (DsaKeypair, KeypairData::Dsa)",
     re.compile(r"\b(?:Dsa|DSA)(?:Key[Pp]air|PrivateKey|PublicKey|Signature(?!Format\b)|SigningKey|VerifyingKey|"
                r"Params|Parameters|Components|Authentication)\w*|::Dsa\b")),
    # Rust only (RUST_ONLY below): the family as a word of a snake_case name, a module or a
    # cargo feature -- `fn decode_dsa_openssh`, `mod dsa;`, `#[cfg(feature = "dsa")]`,
    # `rsa_to_pkcs8`. Not the post-quantum ml_dsa / slh_dsa / fn_dsa.
    ("RSA", RUST_RSA_WORD,
     re.compile(r"(?<![A-Za-z0-9])rsa(?![A-Za-z0-9])")),
    ("DSA", RUST_DSA_WORD,
     # Nor tinycrypt's ECDSA, ecc_dsa.c (row 506).
     re.compile(r"(?<![A-Za-z0-9])(?<!ml_)(?<!slh_)(?<!fn_)(?<!ml-)(?<!slh-)(?<!fn-)(?<!ecc_)dsa"
                r"(?![A-Za-z0-9])")),
    # Post-quantum schemes. Without these, a codebase that has already adopted
    # ML-KEM scans as having no post-quantum cryptography at all, which reads as
    # "not started" rather than "migrating".
    # Where the scheme name is also an ordinary English word (falcon, bike, hawk,
    # frodo), the pattern requires a parameter set: a false positive on a bicycle
    # is worse than missing an unparameterised mention.
    # Neither end carries a plain \b. Real code writes the parameter set as a
    # suffix (slh_dsa_sha2_128s, ml_kem_768_keygen, mceliece348864), and RFC 10024
    # names the TLS hybrids by concatenation: X25519MLKEM768 puts a digit in front
    # of the scheme. A word boundary refuses both. What does the protective work is
    # the lookbehind for a LETTER -- it is why "FXMSS" still does not match XMSS.
    ("ML-KEM", "ML-KEM usage", re.compile(r"(?<![A-Za-z])ml[-_]?kem", re.IGNORECASE)),
    # X-Wing (draft-connolly-cfrg-xwing-kem) is ML-KEM-768 with X25519 -- CIRCL's
    # kem/xwing/xwing.go holds an mlkem768 key and an x25519 key -- and was in no table
    # (ZA-OPRAVYANE row 77). Both halves, as for X25519MLKEM768. Only library spellings:
    # bare "X-Wing" is a starfighter.
    *[(family, "X-Wing hybrid KEM (ML-KEM-768 + X25519)", re.compile(
        r"crypto_kem_xwing\w*|kem/xwing\b|"
        r"\bxwing\.(?:Scheme|GenerateKeyPair|DeriveKeyPair|NewKeyFromSeed|Encapsulate\w*|"
        r"Decapsulate)\b|(?i:x-?wing[-_ ]?kem)")) for family in ("ML-KEM", "X25519")],
    # Round-3 Kyber is not ML-KEM: FIPS 203 Appendix C, a different Fujisaki-Okamoto
    # variant, and the two do not interoperate. Until 0.28.0 every spelling below was
    # reported as standardised ML-KEM (Mehrdad Daei, 5 Oct 2026). These are the names
    # the round-3 code carries: the reference and SUPERCOP/PQClean APIs, the Python
    # and Rust pqcrypto packages, liboqs's algorithm ids, CIRCL's package, and the
    # draft TLS hybrids (X25519Kyber768Draft00 and the oqs-provider group names).
    ("Kyber", "Kyber usage (a Kyber identifier, not FIPS 203 ML-KEM)", re.compile(
        r"pqcrystals[-_]?kyber|crypto_kem_(?:keypair_|enc_|dec_)?kyber|PQCLEAN_KYBER|"
        r"pqcrypto[-_.](?:kem\.)?kyber|pqcrypto\.kem\s+import\s+kyber|"
        r"(?<![A-Za-z])(?:x25519|x448|p256|p384|p521|secp\d+r1)[-_]?kyber|"
        r"kyber\d*[-_]?draft|OQS_KEM_(?:alg_)?kyber|circl/kem/kyber|(?<![A-Za-z])pqc_kyber",
        re.IGNORECASE,
    )),
    # The word alone. It names the round-3 scheme and is also an old name people
    # still use for ML-KEM, and the line does not say which; so it is not counted as
    # the standard. A line that names ML-KEM as well resolves it (see
    # KYBER_BY_NAME_ONLY in scan_source_file).
    ("Kyber", KYBER_BY_NAME_ONLY, re.compile(r"(?<![A-Za-z])kyber(?![A-Za-z])", re.IGNORECASE)),
    # OpenSSH 10.4's experimental composite, which 10.6 replaced without the suffix:
    # keys made with it "must be regenerated and/or removed" (10.6 release notes). Before
    # ML-DSA, which then skips the matches inside it (scan_source_file).
    ("ML-DSA-44-Ed25519 experimental", EXPERIMENTAL_SSH_MLDSA, re.compile(
        r"(?<![A-Za-z])ssh-mldsa44-ed25519@openssh\.com", re.IGNORECASE)),
    ("Dilithium round 3", PRE_STANDARD_DILITHIUM, re.compile(
        r"\bcrystals\.dilithium\b|\bDilithium(?:KeyPairGenerator|Signer|KeyGenerationParameters|"
        r"PrivateKeyParameters|PublicKeyParameters|Parameters)\b")),
    ("ML-DSA", "ML-DSA (Dilithium) usage", re.compile(
        # CIRCL's eddilithium2/3 hybrids carry Dilithium after "ed" (row 77).
        # Row 506: a digit right after the name starts a parameter set (44, 65, 87; FIPS 204)
        # or another name -- U-Boot's SH7722 register `MLDSA1R`.
        r"(?<![A-Za-z])ml[-_]?dsa(?:(?![0-9])|(?=44|65|87))|(?<![A-Za-z])(?:ed)?dilithium|"
        r"pqcrystals[-_]?dilithium",
        re.IGNORECASE,
    )),
    # Their classical halves (sign/eddilithium2/eddilithium.go: "Ed25519-Dilithium2",
    # eddilithium3: "Ed448-Dilithium3"), read 23.10.2026.
    ("Ed25519", "Ed25519 half of the Ed25519-Dilithium2 hybrid (CIRCL eddilithium2)",
     re.compile(r"(?<![A-Za-z])eddilithium2(?![0-9])", re.IGNORECASE)),
    ("Ed448", "Ed448 half of the Ed448-Dilithium3 hybrid (CIRCL eddilithium3)",
     re.compile(r"(?<![A-Za-z])eddilithium3(?![0-9])", re.IGNORECASE)),
    ("SPHINCS+ round 3", PRE_STANDARD_SPHINCS, re.compile(
        r"\bOQS_SIG_alg_sphincs_\w+|\bcrypto\.sphincsplus\b|"
        # Row 577: pyspx, "bindings for SPHINCS+ ... all parameter sets included as part of the
        # SPHINCS+ submission to NIST's Post-Quantum Cryptography Standardization project" (README).
        r"(?<![\w.])pyspx(?:\.\w+)?\b|"
        r"\bSPHINCSPlus(?:Signer|KeyPairGenerator|KeyGenerationParameters|PrivateKeyParameters|"
        r"PublicKeyParameters)\b")),
    ("SLH-DSA", "SLH-DSA (SPHINCS+) usage", re.compile(
        r"(?<![A-Za-z])slh[-_]?dsa|(?<![A-Za-z])sphincs", re.IGNORECASE,
    )),
    ("Falcon", "Falcon (FN-DSA) usage", re.compile(
        # The padded variant: liboqs OQS_SIG_alg_falcon_padded_512 (src/sig/sig.h), PQClean
        # FALCONPADDED512, oqs-provider falconpadded512 (ALGORITHMS.md), row 76.
        r"(?<![A-Za-z])falcon[-_]?(?:padded[-_]?)?(512|1024)|(?<![A-Za-z])fn[-_]?dsa|"
        r"\bwc_falcon_\w+|[<\"]wolfssl/wolfcrypt/falcon\.h[>\"]", re.IGNORECASE,
    )),
    ("Classic McEliece", "Classic McEliece usage", re.compile(
        r"(?<![A-Za-z])classic[-_ ]?mceliece|(?<![A-Za-z])mceliece", re.IGNORECASE,
    )),
    # A trailing guard as well as a leading one: "ntrunc" (n truncated) is a
    # variable in Bitcoin Core and matched 22 times. The real parameter sets are
    # spelled ntruhps2048509 / ntruhrss701 / ntru_prime, so they are named rather
    # than left to a boundary that cannot tell them from an ordinary word.
    ("NTRU", "NTRU usage", re.compile(
        # NTRU LPRime and NTRU+ (KpqC) by Bouncy Castle's names, row 139.
        r"(?<![A-Za-z])ntru(?:hps|hrss|prime|lpr|plus|[-_\d]|(?![A-Za-z]))|"
        r"(?<![A-Za-z])sntrup(?:\d+|rime)",
        re.IGNORECASE,
    )),
    ("BIKE", "BIKE usage", re.compile(r"(?<![A-Za-z])bike[-_]?l[135]", re.IGNORECASE)),
    # liboqs and oqs-provider now name HQC by security level: OQS_KEM_alg_hqc_1/3/5 and
    # hqc1/hqc3/hqc5 (src/kem/kem.h, ALGORITHMS.md; ZA-OPRAVYANE row 81).
    ("HQC", "HQC usage", re.compile(r"(?<![A-Za-z])hqc[-_]?(?:128|192|256|[135])(?![0-9])",
                                    re.IGNORECASE)),
    # Also hash-then-sign, SHA256WITHXMSSMT (Bouncy Castle), row 139.
    # Row 576: leanSig / hash-sig's "XMSS-like hash-based signatures from ... incomparable
    # encodings" (ePrint 2025/055), instantiated with Poseidon or SHA3 -- not RFC 8391 XMSS. Before
    # XMSS, which then leaves the line alone.
    ("Generalized XMSS", GENERALIZED_XMSS, re.compile(
        # The crate names only as a Rust path: `hashsig` and `leansig` are also variables' names.
        r"(?<![A-Za-z])generalized_xmss\b|(?<![A-Za-z0-9_:])(?:leansig|hashsig)::")),
    ("XMSS", "XMSS usage", re.compile(r"(?<![A-Za-z])xmss|(?<=with)xmss", re.IGNORECASE)),
    # Stateful hash-based, SP 800-208. CNSA 2.0 requires LMS or XMSS for firmware
    # and code signing, so a firmware pipeline that had complied scanned as empty.
    ("HSS/LMS", "LMS/HSS stateful signature usage", re.compile(
        # `lms_sha` needs its digest after it: LMS_SHARED_SECRET is a learning
        # management system's setting (row 78).
        r"(?<![A-Za-z])lms[-_]?sha(?=\d|ke)|(?<![A-Za-z])hss[-_/]?lms|(?<![A-Za-z])lms[-_]?(sha256|shake)|"
        r"(?<![A-Za-z])hsslms|lms_sha256_m\d+_h\d+|"
        # Through the library API (ZA-OPRAVYANE row 50): wolfSSL's wc_LmsKey_* (lms.h),
        # hash-sigs' hss_* entry points, Bouncy Castle's LMS/HSS signers. Whole names only:
        # bare `hss` is a home subscriber server and bare `lms` a learning system.
        r"\bwc_LmsKey_\w+|"
        # Every entry point hash-sigs' read.me documents (closure pqc/C): the working key, the
        # reservation and the incremental sign and verify too.
        r"\bhss_(?:validate_signature\w*|generate_private_key|generate_signature|"
        r"load_private_key|generate_working_key|load_working_key|reserve_signature|"
        r"set_autoreserve|sign_inc|validate_inc|init_extra_info)\b|\b(?:LMS|HSS)Signer\b",
        re.IGNORECASE,
    )),
    # The nine schemes NIST advanced to the third additional-signatures round on
    # 14 May 2026, plus CROSS, which it dropped. "mayo" and "cross" are ordinary
    # words, so those two need their parameter set, as falcon and bike do.
    ("FAEST", "FAEST usage", re.compile(r"(?<![A-Za-z])faest", re.IGNORECASE)),
    ("SQIsign", "SQIsign usage", re.compile(r"(?<![A-Za-z])sqisign", re.IGNORECASE)),
    ("SNOVA", "SNOVA usage", re.compile(r"(?<![A-Za-z])snova", re.IGNORECASE)),
    ("SDitH", "SDitH usage", re.compile(r"(?<![A-Za-z])sdith", re.IGNORECASE)),
    ("MQOM", "MQOM usage", re.compile(r"(?<![A-Za-z])mqom", re.IGNORECASE)),
    ("QR-UOV", "QR-UOV usage", re.compile(r"(?<![A-Za-z])qr[-_]?uov", re.IGNORECASE)),
    # liboqs's OQS_SIG_alg_uov_ov_Is and oqs-provider's OV_Is_pkc (src/sig/sig.h,
    # ALGORITHMS.md; row 81). OV_* only in liboqs's own capitalisation.
    ("UOV", "UOV usage", re.compile(
        r"(?<![A-Za-z])uov[-_]?(i|ip|iii|v|s|pkc)|(?<![A-Za-z])uov[-_]ov[-_]|"
        r"(?-i:(?<![A-Za-z0-9])OV_(?:Is|Ip|III|V)(?:_pkc(?:_skc)?)?(?![A-Za-z0-9]))|"
        # The strings the liboqs macros stand for, as OQS_SIG_new takes them (sig.h: "OV-Is",
        # "OV-Ip-pkc-skc"), quoted whole only.
        r"(?-i:(?<=[\"'])OV-(?:Is|Ip|III|V)(?:-pkc(?:-skc)?)?(?=[\"']))",
        re.IGNORECASE)),
    ("MAYO", "MAYO usage", re.compile(r"(?<![A-Za-z])mayo[-_]?[1235]", re.IGNORECASE)),
    ("CROSS", "CROSS usage (dropped by NIST)", re.compile(
        r"(?<![A-Za-z])cross[-_]?r?[-_]?sdp", re.IGNORECASE,
    )),
    ("FrodoKEM", "FrodoKEM usage", re.compile(
        # e-: liboqs's ephemeral eFrodoKEM (OQS_KEM_alg_efrodokem_*), row 143.
        r"(?<![A-Za-z])e?frodokem|(?<![A-Za-z])e?frodo[-_]?(640|976|1344)", re.IGNORECASE,
    )),
    # Recognising these two is the point: both are post-quantum by design and
    # neither is safe to rely on. Unrecognised, they read as "nothing found".
    # Parameterised or hyphenated forms, case-insensitively. The bare word is
    # handled separately below: lowercase "sike" is a word in Venda, and matched
    # a translation string in Bitcoin Core -- which would have reported the one
    # broken scheme in the list as present in Bitcoin.
    ("SIKE", "SIKE usage (broken)", re.compile(
        r"(?<![A-Za-z])sikep?\d{3}|(?<![A-Za-z])sike[-_]", re.IGNORECASE,
    )),
    ("SIKE", "SIKE usage (broken)", re.compile(r"(?<![A-Za-z])SIKE(?![A-Za-z])")),
    # Row 723: Rainbow by its parameter-set names only -- liboqs's `Rainbow-I-Classic`,
    # `OQS_SIG_alg_rainbow_V_compressed`, PQClean's `PQCLEAN_RAINBOWICLASSIC_CLEAN_*` -- never the
    # word alone (rainbow tables, colours).
    ("Rainbow", "Rainbow usage (broken)", re.compile(
        r"(?<![A-Za-z])rainbow[-_]?(?:i{1,3}|v|1|3|5)[-_]?(?:classic|circumzenithal|compressed)"
        r"(?![A-Za-z])", re.IGNORECASE)),
    ("HAWK", "HAWK usage (withdrawn)", re.compile(
        r"(?<![A-Za-z])hawk[-_]?(256|512|1024)", re.IGNORECASE,
    )),
    # Isogeny key exchange in no standardisation process (research, 7 Oct 2026). The
    # identifiers are the implementations' own: mike_c's API and CMake options and the
    # six primes, the Rust crate (not on crates.io), the SageMath module, the GitHub
    # org. `mike` alone never matches -- a person, the MkDocs versioning tool on PyPI,
    # MIKEY (RFC 3830) -- and neither does `import mike`, which cannot be told apart
    # from MkDocs by a regex.
    ("MIKE", "MIKE usage (isogeny NIKE, research)", re.compile(
        r"(?<![A-Za-z0-9_])mike_(?:keypair|exchange)\s*\(|"
        r"(?<![A-Za-z0-9_])MIKE_(?:BUILD_TYPE|PRIME_CHOICE|VARIANT|API|NAMESPACE)\b|"
        r"(?<![A-Za-z0-9])p(?:308_633|474_593|628_317|374_117|566_77|758_41)(?![0-9])|"
        r"(?<![A-Za-z0-9_])mike_rs(?![A-Za-z0-9_])|\bMike(?:PublicKey|PrivateKey|Parameters|Constants)\b|"
        r"from\s+mike\.mike\s+import\b|(?i:tensor-mike/mike_(?:c|rs|py))",
    )),
    # CSIDH and its constant-time CTIDH: CIRCL's dh/csidh, the reference code,
    # highctidh (C, PyPI, Go), secsidh and the csidh crate. The tokens did not occur
    # outside isogeny code on the research's negative corpus. `sidh` alone stays SIKE's.
    ("CSIDH/CTIDH", "CSIDH/CTIDH usage (isogeny NIKE, research)", re.compile(
        r"(?<![A-Za-z])d?csidh|(?<![A-Za-z])(?:d|high)?ctidh|(?<![A-Za-z])secsidh",
        re.IGNORECASE,
    )),
    # Merkle Tree Certificates: the three OIDs IANA assigned on 28 Sep 2026, Cloudflare's
    # experimental arc used until then, the draft's ASN.1 names, and BoringSSL/Chrome
    # identifiers. All three generations, because BoringSSL still uses the draft arc.
    # Trust Anchor IDs (TLSEXT_TYPE_trust_anchors, 0xca34) are a prerequisite, not MTC,
    # and `merkle` alone is CT, git and every blockchain.
    ("MTC", "Merkle Tree Certificate identifier (issuer or verifier code)", re.compile(
        r"(?<![\d.])1\.3\.6\.1\.5\.5\.7\.(?:6\.67|1\.38|25\.3)(?![\d])|"
        r"(?<![\d.])1\.3\.6\.1\.4\.1\.44363\.47(?:\.[0-5])?(?![\d])|"
        r"\b1,\s*3,\s*6,\s*1,\s*4,\s*1,\s*44363,\s*47(?:,\s*\d)?\b|"
        r"\b1L?,\s*3L?,\s*6L?,\s*1L?,\s*5L?,\s*5L?,\s*7L?,\s*(?:6L?,\s*67|1L?,\s*38|25L?,\s*3)L?\b|"
        r"\b(?:id[-_]alg[-_]mtcProof|id[-_]pe[-_]mtcCertificationAuthority(?:[-_]SHA256)?|"
        r"alg[-_]mtcProof[-_]draft|pe[-_]mtcCertificationAuthority[-_]draft|MTCProof|MTCLogEntry|"
        r"TBSCertificateLogEntry|MerkleTreeCertEntry)\b|"
        r"\b(?:X509_V_FLAG_USE_MTC_DRAFT_PLANTS_\d+|NID_(?:alg_mtcProof|pe_mtcCertificationAuthority)_draft|"
        r"MTCAnchor|kVerifyMTCs|VerifyMTCs|verify-mtcs)\b",
    )),
    # ZA-OPRAVYANE row 124. OpenSSL's curves API names its family by itself: curl's
    # `SSL_CTX_set1_curves_list(octx->ssl_ctx, ...)` is EC key agreement although the list
    # is a variable. The groups API is not here: a group list can hold FFDHE and ML-KEM
    # hybrids, so without a literal it names no family (the group reader reads literals).
    ("ECDH", "EC key agreement: the TLS curve list set by OpenSSL's curves API", re.compile(
        r"\bSSL(?:_CTX)?_set1_curves(?:_list)?\b")),
    # The RFC 7919 groups as a word of their own: `groups=ffdhe6144` in an mbedtls test.
    ("DH", "DH named by an RFC 7919 FFDHE group", re.compile(
        r"(?<![A-Za-z0-9_])ffdhe(?:2048|3072|4096|6144|8192)(?![A-Za-z0-9])", re.IGNORECASE)),
    # Row 1171: RFC 5114's groups by the names OpenSSL's providers and `-pkeyopt group:` take
    # (EVP_PKEY-DH(7): "dh_1024_160", "dh_2048_224", "dh_2048_256").
    ("DH", "DH named by an RFC 5114 group", re.compile(
        r"(?<![A-Za-z0-9_])dh_(?:1024_160|2048_224|2048_256)(?![A-Za-z0-9_])", re.IGNORECASE)),
    # ---- Release 3e (qrp-pokazateli kragg-3 DEV-2 corpus, 25.10.2026): Python, Go, Java and
    # JavaScript kinds a substring matcher found and these rules did not. Each is a vocabulary
    # from the specification or API that defines it, not the lines the corpus held:
    # * XML-DSig / XML-Enc algorithm URIs: W3C xmldsig-core1 §6 and xmlenc-core1 §5, RFC 6931
    #   (xmldsig-more) and RFC 9231 (EdDSA); the key-value types of xmldsig-core1 §4.5.2.
    # * the libraries' names for them: pysaml2 saml2.xmldsig SIG_*, JSR 105
    #   javax.xml.crypto.dsig.SignatureMethod (also signxml's SignatureMethod), python-xmlsec
    #   xmlsec.constants.Transform*.
    # * pyOpenSSL OpenSSL.crypto.TYPE_RSA/TYPE_DSA/TYPE_EC/TYPE_DH; the DH-parameter calls
    #   ssl.SSLContext.load_dh_params, OpenSSL.SSL.Context.load_tmp_dh / set_tmp_ecdh, and
    #   Node's tls.createSecureContext `dhparam` option.
    # * key specs: AWS KMS KeySpec (RSA_2048 is above; ECC_NIST_P256, ECC_SECG_P256K1), ACM
    #   KeyAlgorithm (EC_prime256v1), Google Cloud KMS CryptoKeyVersionAlgorithm
    #   (RSA_SIGN_PSS_2048_SHA256, EC_SIGN_P256_SHA256), AWS KMS EncryptionAlgorithmSpec
    #   (RSAES_OAEP_SHA_1, RSAES_OAEP_SHA_256), a size glued to the family
    #   (RSA2048, ECCPRIME256V1, as Lemur and many key-type enums write it), and cfssl's key
    #   request (csr.KeyRequest "algo"). The glued and Cloud KMS names only as a whole quoted
    #   value: `rsa1024-leaf.der` is a fixture's file name, and the name in a sentence ("RSA_SIGN_
    #   PKCS1_2048_SHA256 is refused by the policy") is not a request for it.
    # * COSE algorithm constants as go-webauthn's webauthncose names them (AlgES256, AlgEdDSA).
    # * SSH key-exchange messages: RFC 4253 §8 KEXDH_*, RFC 4419 KEX_DH_GEX_*, RFC 5656 §7.1
    #   KEX_ECDH_*.
    ("RSA", "RSA named by an XML-DSig/XML-Enc URI, a key spec or a library constant (release 3e)",
     re.compile(
        r"(?i:(?:xmldsig(?:11|-more)?|xmlenc(?:11)?)#(?:[a-z0-9]+-)?rsa(?![a-z])|xmldsig#RSAKeyValue)|"
        r"\bSIG_RSA_\w+|\bSignatureMethod\.(?:SHA\d+_)?RSA\w*|\bTransformRsa\w*|"
        r"\bxmlsec\.Transform\.RSA_\w+|\bcrypto\.TYPE_RSA\b|"
        r"[\"'](?i:rsa)(?:1024|2048|3072|4096|8192)[\"']|"
        r"[\"']RSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_(?:2048|3072|4096)\w*[\"']|"
        # AWS KMS EncryptionAlgorithmSpec, RSA key transport (ZA-OPRAVYANE row 208).
        r"\bEncryptionAlgorithmSpec\.RSAES_OAEP_SHA_(?:1|256)\b|[\"']RSAES_OAEP_SHA_(?:1|256)[\"']|"
        # Row 528 (audit #9): AWS KMS SigningAlgorithmSpec, the RSA signing names of every boto3
        # example. (#11): Google Cloud KMS's enum by its member, unquoted, as the client writes it.
        r"\bSigningAlgorithmSpec\.RSASSA_(?:PSS|PKCS1_V1_5)_SHA_(?:256|384|512)\b|"
        r"[\"']RSASSA_(?:PSS|PKCS1_V1_5)_SHA_(?:256|384|512)[\"']|"
        r"\bCryptoKeyVersionAlgorithm\.RSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_"
        r"(?:2048|3072|4096)\w*|"
        r"(?i:\b(?:key_?algo|algo)[\"']?\s*[:=]\s*[\"']rsa[\"'])|\bAlg(?:RS|PS)(?:1|256|384|512)\b|"
        # Fabric CA's YAML `keyrequest: algo: rsa`, unquoted (fix list, 04.11.2026).
        r"(?i:^\s*algo\s*:\s*rsa\s*(?:#.*)?$)")),
    ("DSA", "DSA named by an XML-DSig URI or a library constant (release 3e)", re.compile(
        r"(?i:xmldsig(?:11)?#dsa-|xmldsig#DSAKeyValue)|\bSIG_DSA_\w+|\bSignatureMethod\.DSA_\w+|"
        r"\bTransformDsa\w*|\bcrypto\.TYPE_DSA\b")),
    ("ECDSA", "ECDSA named by an XML-DSig URI, a key spec or a library constant (release 3e)",
     re.compile(
        r"(?i:xmldsig(?:11|-more)?#ecdsa-)|\bSIG_ECDSA_\w+|\bSignatureMethod\.ECDSA_\w+|"
        r"\bTransformEcdsa\w*|[\"']EC_SIGN_(?:P256|P384|SECP256K1)_SHA\d+[\"']|\bECC_SECG_P256K1\b|"
        r"\bCryptoKeyVersionAlgorithm\.EC_SIGN_(?:P256|P384|SECP256K1)_SHA\d+\b|"
        r"(?i:\b(?:key_?algo|algo)[\"']?\s*[:=]\s*[\"']ecdsa[\"'])|\bAlgES(?:256K?|384|512)\b")),
    ("EC", "EC named by a key spec or a library constant (release 3e)", re.compile(
        r"\bECC_NIST_P(?:256|384|521)\b|\bEC_(?:prime256v1|secp384r1|secp521r1)\b|"
        r"[\"'](?i:ECC(?:PRIME256V1|SECP(?:224|256|384|521)R1))[\"']|"
        r"\bcrypto\.TYPE_EC\b")),
    ("ECDH", "ECDH named by an XML-Enc URI, an SSH message or a TLS call (release 3e)", re.compile(
        r"(?i:xmlenc11#ECDH-ES)|\.set_tmp_ecdh\s*\(|\b(?:SSH_MSG_)?KEX_?ECDH_(?:INIT|REPLY)\b")),
    ("DH", "DH named by an XML-Enc URI, an SSH message or a DH-parameter call (release 3e)",
     re.compile(
        r"(?i:xmlenc(?:11)?#dh(?:-es)?(?![\w-])|xmlenc#DHKeyValue)|\.load_dh_params\s*\(|"
        r"\.load_tmp_dh\s*\(|\bcrypto\.TYPE_DH\b|"
        # Row 1048: not where the option is only listed with the kind of value it takes, in a table
        # or a type (nodemailer src/shared/config.ts, `dhparam: URL_ANY,`; `dhparam: string;`).
        r"(?<![\w$.-])dhparam\s*:(?!\s*(?:(?!\w*(?:DH|PEM|PARAM))[A-Z][A-Z0-9_]+\s*(?:[,;}]|$)|"
        r"(?:string|Buffer|any|unknown|boolean|undefined|null|false|true)\b(?!\s*\.)))|"
        r"\b(?:SSH_MSG_)?KEXDH_(?:INIT|REPLY)\b|"
        r"\b(?:SSH_MSG_)?KEX_DH_GEX_(?:REQUEST(?:_OLD)?|GROUP|INIT|REPLY)\b")),
    ("EdDSA", "EdDSA named by an XML-DSig URI or a COSE constant (release 3e)", re.compile(
        r"(?i:xmldsig-more#eddsa-ed(?:25519|448))|\bAlgEd(?:DSA|25519|448)\b")),
]

# The curve a DNSSEC mnemonic names, by the rule that matched it.
DNSSEC_CURVES = {
    "ECDSA P-256 named by a DNSSEC algorithm (13, ECDSAP256SHA256)": ("P-256", 256),
    "ECDSA P-384 named by a DNSSEC algorithm (14, ECDSAP384SHA384)": ("P-384", 384),
    # Row 501: the curve of an MCUboot name, the same way.
    "ECDSA P-256 named by MCUboot (SIGN_EC256, a root-ec-p256 signing key)": ("P-256", 256),
    "ECDSA P-384 named by MCUboot (SIGN_EC384)": ("P-384", 384),
    "ECDH P-256 named by MCUboot (ENC_EC256, ECIES-P256 key encryption)": ("P-256", 256),
}


# A cheap test before each pattern (ZA-OPRAVYANE row 114). 0.35.0 runs 95 patterns per
# line instead of 60, and a full OpenSSH scan went from 88.7 s to 133.5 s. Most lines
# name no algorithm at all, so each pattern gets the literal strings one of which every
# match of it must contain, read off the regex itself -- never written by hand, because
# a hand-written list is where a lost finding would come from. A line holding none of
# them cannot match, and the pattern is not run. A pattern with no such string always
# runs. The literals are lower-cased and checked against the lower-cased line, which can
# only let more lines through; a non-ASCII line runs every pattern, because under
# IGNORECASE `s` also matches `ſ` and `k` the Kelvin sign, which .lower() does not give.
try:
    from re import _constants as _sre, _parser as _sre_parse
except ImportError:  # Python 3.10
    import sre_constants as _sre  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT, getattr(_sre, "POSSESSIVE_REPEAT", None)} - {None}


def _required_literals(items) -> frozenset[str] | None:
    """Lower-cased strings, one of which every match of the parsed `items` contains.

    None when the regex promises no literal. Every element of a sequence must match, so
    any one element's set will do; the one with the fewest strings is kept (strings of
    three or more characters preferred), because it is the one checked fastest.
    """
    best: frozenset[str] | None = None
    run = ""

    def take(found: frozenset[str] | None) -> None:
        nonlocal best
        def rank(s: frozenset[str]) -> tuple[int, int, int]:
            shortest = min(map(len, s))
            return (min(shortest, 3), -len(s), shortest)
        if found and (best is None or rank(found) > rank(best)):
            best = found

    for op, av in items:
        if op is _sre.LITERAL:
            run += chr(av).lower()
            continue
        take(frozenset({run}) if run else None)
        run = ""
        if op is _sre.SUBPATTERN:
            take(_required_literals(av[-1]))
        elif op is _sre.BRANCH:
            alternatives = [_required_literals(a) for a in av[1]]
            if all(alternatives):
                take(frozenset().union(*alternatives))
        elif op in _REPEATS and av[0] >= 1:
            take(_required_literals(av[2]))
    take(frozenset({run}) if run else None)
    if best is None:
        return None
    # "rsa_new" is implied by "rsa": a line without the shorter has neither.
    return frozenset(s for s in best if not any(t != s and t in s for t in best))


def _prefilter(pattern: re.Pattern) -> tuple[str, ...] | None:
    try:
        found = _required_literals(_sre_parse.parse(pattern.pattern, pattern.flags))
    except Exception:  # unfamiliar regex internals: run the pattern on every line
        return None
    if not found or not all(s.isascii() for s in found):
        return None
    return tuple(sorted(found))


# ALGORITHM_PATTERNS with each pattern's literals; its shape is a public count, so the
# literals ride alongside instead of inside it.
_FILTERED_PATTERNS = [(algorithm, description, pattern,
                       _warm.derived("prefilter", (pattern.pattern, pattern.flags),
                                     lambda pattern=pattern: _prefilter(pattern)))
                      for algorithm, description, pattern in ALGORITHM_PATTERNS]
# Any literal of any pattern: most lines hold none, and then no pattern is tried at all.
# One pattern without literals and the gate is the empty regex, which every line passes.
_ANY_LITERAL = re.compile("" if any(f[3] is None for f in _FILTERED_PATTERNS) else
                          "|".join(sorted({re.escape(s) for f in _FILTERED_PATTERNS for s in f[3]})))
# Which patterns a line can match, from the literals it holds. Rows 136-143 doubled the
# patterns, and checking each one's literals on every line came to cost more than the
# regexes did (OpenSSH 26 s -> 37 s). One scan finds, at every position, the longest
# literal starting there; any other literal on the line is a prefix of one of those, so
# the literals inside the ones found are exactly the literals present. The patterns tried
# are those holding one of them -- the same set the per-pattern check selects -- in list
# order, plus any pattern without literals.
def _trie_regex(words: list[str]) -> str:
    """The words as one regex shaped like a prefix tree, so each position is tried one
    branch per next character rather than one per word; at a position it matches the
    longest word starting there (children before the end of a word)."""
    tree: dict = {}
    for word in words:
        node = tree
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def build(node: dict) -> str:
        branches = [re.escape(ch) + build(child) for ch, child in sorted(node.items()) if ch]
        if "" in node:
            branches.append("")
        if len(branches) == 1:
            return branches[0]
        return "(?:" + "|".join(branches) + ")"
    return build(tree)


_ALL_LITERALS = sorted({s for f in _FILTERED_PATTERNS if f[3] for s in f[3]},
                       key=lambda s: (-len(s), s))
# Derived from the literals alone, so kept between runs by _warm under them (release 3c).
_LITERALS_KEY = tuple(f[3] for f in _FILTERED_PATTERNS)
_LITERAL_AT = re.compile(_warm.derived(
    "literal_at", _LITERALS_KEY, lambda: "(?=(" + _trie_regex(_ALL_LITERALS) + "))"))
_INSIDE = _warm.derived("inside", _LITERALS_KEY, lambda: {
    s: frozenset(t for t in _ALL_LITERALS if t in s) for s in _ALL_LITERALS})
_PATTERNS_WITH = _warm.derived("patterns_with", _LITERALS_KEY, lambda: {
    s: frozenset(i for i, f in enumerate(_FILTERED_PATTERNS) if f[3] and s in f[3])
    for s in _ALL_LITERALS})
_ALWAYS_TRIED = frozenset(i for i, f in enumerate(_FILTERED_PATTERNS) if not f[3])


def _candidate_patterns(lowered: str | None, allowed: frozenset[int] | None = None) -> list:
    """The patterns worth trying on a line; every pattern for a non-ASCII line. `allowed`,
    where the compiled core gave it, leaves out the patterns it found cannot match the
    line (linegate.Hot)."""
    if lowered is None:
        return _FILTERED_PATTERNS
    if allowed is not None and not _ALWAYS_TRIED:
        # The core gives `allowed` only where every pattern has literals, and both callers
        # skip a pattern none of whose literals the line holds before trying it: so the
        # patterns tried are the same, without the search for the literals (release 3c).
        return [_FILTERED_PATTERNS[i] for i in sorted(allowed)]
    present: set[str] = set()
    for m in _LITERAL_AT.finditer(lowered):
        present |= _INSIDE[m.group(1)]
    indices = set(_ALWAYS_TRIED)
    for s in present:
        indices |= _PATTERNS_WITH[s]
    if allowed is not None:
        indices &= allowed
    return [_FILTERED_PATTERNS[i] for i in sorted(indices)]


_ALL_LINES_UNKNOWN = object()


def hot_lines(lines: list[str], ext: str) -> linegate.Hot | None:
    """The lines to read rule by rule (linegate.Hot); None for all of them.

    A .properties file is read whole: an algorithm there is a bare value (`hashAlg1=MD5`),
    which only _property_settings, by the key, can tell from any other word."""
    return LINE_GATE.hot_lines(lines, read_all=ext == ".properties")


def _a_pattern_matches(line: str, allowed: frozenset[int] | None = None) -> bool:
    """Whether an algorithm pattern the line's literals select matches it outside a blob:
    what the loop in scan_source_file needs before it can report anything. Asked of an
    ASCII line only."""
    blobs = _blob_spans(line)
    searched = _masked(line, blobs)
    lowered = searched.lower()
    for _algorithm, _description, pattern, literals in _candidate_patterns(lowered, allowed):
        if literals and not any(s in lowered for s in literals):
            continue
        if any(not _in_blob(m.start(), blobs) for m in pattern.finditer(searched)):
            return True
    return False

def _names_an_assigned_variable(line: str, match: re.Match) -> bool:
    """The match is a piece of a word that is assigned to: `implicitSha1 = ...`."""
    start, end = match.start(), match.end()
    while start > 0 and (line[start - 1].isalnum() or line[start - 1] == "_"):
        start -= 1
    while end < len(line) and (line[end].isalnum() or line[end] == "_"):
        end += 1
    return start < match.start() or end > match.end() \
        if re.match(r"\s*=(?!=)", line[end:]) else False


# Row 421: `ecdsa_fallback_count = 0`, `const ED25519_ROLLOUT_PCT: u32 = 100;` -- the family is
# a piece of the name being assigned, with or without a type annotation, and nothing else on
# the line names it. RSA in the same place was already an identifier row (registry); ECDSA and
# Ed25519 were declarations at medium (the L1 control, 19 of 21 planted lines).
_ASSIGNED_AFTER_NAME = re.compile(r"\s*(?::\s*[\w&<>\[\]()', ]+?)?\s*=(?![=>~])")


def _only_names_the_assigned_variable(line: str, matches: list[re.Match]) -> bool:
    for match in matches:
        start, end = match.start(), match.end()
        while start > 0 and (line[start - 1].isalnum() or line[start - 1] in "_$"):
            start -= 1
        while end < len(line) and (line[end].isalnum() or line[end] == "_"):
            end += 1
        if not (start < match.start() or end > match.end()):
            return False
        # A switch (`CONFIG_ECDSA=y`, `ECDSA_ENABLED = true`) names what it turns on: set on,
        # it is a declaration of the use; set off, a ban (_switched_off).
        name = line[start:end].lstrip("$")
        if _SWITCH_NAME.search(name) or _SWITCH_NAME_CAMEL.search(name):
            return False
        if not _ASSIGNED_AFTER_NAME.match(line, end):
            return False
        before = line[:start].rstrip()
        # Only a name being declared: nothing but keywords and a type before it.
        if before and not re.fullmatch(r"[\w\s.<>\[\],?]*", before):
            return False
    return True


# Row 463 (QCI CBOM-Benchmark 2.6.6, PQC-washing): `self.mlkem_key = ec.generate_private_key(...)`,
# `def kyber_exchange`, `class MlkemSession` and `KeyPair mlKemKeyPair;` named ML-KEM and Kyber
# as calls at high, and a file doing ECDH on P-256 read as hybrid_partial. A post-quantum name
# that is only a piece of a name THIS FILE defines -- a function, class, method, field or
# variable it declares or assigns -- is what the author called something, not what the code
# does: an identifier row, which is low and never moves the headline (scan._identifier_only).
# Post-quantum families only: a classical name over-reports a vulnerability, a post-quantum
# one over-claims readiness. A name the file does not define (`ml_kem_768.generate_keypair()`,
# `mlkem.GenerateKey768()`, `MlKem768::generate`) and a string literal stay uses. Not seen: a
# washing name defined in another file and only used here still reads as a use.
_NOT_A_TYPE = (r"(?!(?:return|throw|new|case|else|yield|await|goto|typeof|delete|in|of|not|and|"
               r"or|is|print|echo|import|package|using|from|raise|assert|del|with|as)\b)")
_DEFINES = re.compile(
    # def/class/function/fn/func/type/struct/... NAME, let/const/var/val NAME
    r"\b(?:def|class|function|func|fn|struct|enum|trait|interface|type|record|object|let|const|"
    r"var|val)\s+(?:mut\s+)?(?:\([^)\n]*\)\s*)?([A-Za-z_$][\w$]*)"
    # self.NAME = / this.NAME = / this->NAME =
    r"|\b(?:self|this)\s*(?:\.|->)\s*([A-Za-z_$][\w$]*)\s*(?::[^=\n]*)?=(?![=>~])"
    # a typed declaration: `KeyPair mlKemKeyPair;`, `uint8_t mlkem_pk[32];`, `Foo bar = ...`
    r"|\b" + _NOT_A_TYPE + r"[A-Za-z_][\w.]*(?:<[^<>\n]*>)?(?:\[\])*\s+\**([A-Za-z_]\w*)"
    r"\s*(?:\[[^\]\n]*\]\s*)?(?:;|=(?![=>~]))"
    # a method or function declaration: `byte[] kyberAgree(PqWashing peer) throws E {`
    r"|\b" + _NOT_A_TYPE + r"[A-Za-z_][\w.]*(?:<[^<>\n]*>)?(?:\[\])*\s+\**([A-Za-z_]\w*)"
    r"\s*\([^;\n]*\)\s*(?:throws\s+[\w.,\s]+)?\{",
    re.MULTILINE)
# NAME = / a, b := at the start of a line (Python, Go, Ruby, shell).
_ASSIGNED_NAMES = re.compile(
    r"^\s*((?:[A-Za-z_$][\w$]*\s*,\s*)*[A-Za-z_$][\w$]*)\s*(?::[^=\n]*)?(?::=|=(?![=>~]))",
    re.MULTILINE)


@functools.cache
def _pqc_names() -> frozenset[str]:
    "Detector names the classifier reads as post-quantum (ready or pre-standard)."
    from .classifier import classify_algorithm
    return frozenset(name for name in {a for a, *_ in ALGORITHM_PATTERNS}
                     if classify_algorithm(name, "explicit", source="", location="").classification
                     in ("pqc_ready", "pqc_pre_standard"))


def names_defined_in(lines: list[str]) -> frozenset[str]:
    """The names a file defines (row 463): declared, or assigned at the start of a line."""
    text = "\n".join(lines)
    names = {name for m in _DEFINES.finditer(text) for name in m.groups() if name}
    for m in _ASSIGNED_NAMES.finditer(text):
        names.update(part.strip() for part in m.group(1).split(","))
    return frozenset(names)


def _settle_names_defined_here(findings: list[dict[str, Any]]) -> None:
    """Row 463, per family and file: the rows that only name something the file defines are
    identifiers where the family has no other use in the file (washing: `mlkem_key = ec...`).
    Where it has one -- a call into a library, a string naming the algorithm -- they keep their
    kind: there the names are the code around a real use (OpenSSH's kexmlkem768x25519.c)."""
    used = {f["algorithm"] for f in findings
            if f.get("evidence_kind") not in ("comment", "ban", "identifier")}
    for f in findings:
        if "_kind_if_used" in f:
            kind = f.pop("_kind_if_used")
            if f["algorithm"] in used:
                f["evidence_kind"] = kind


def _only_names_defined_here(line: str, matches: list[re.Match], code: str,
                             defined: frozenset[str]) -> bool:
    """Every match is a piece of a word the file defines, outside any string literal."""
    strings = [(m.start(), m.end()) for m in _STRING_LITERAL.finditer(code)]
    for match in matches:
        if _in_spans(match.start(), strings):
            return False
        start, end = match.start(), match.end()
        while start > 0 and (line[start - 1].isalnum() or line[start - 1] in "_$"):
            start -= 1
        while end < len(line) and (line[end].isalnum() or line[end] in "_$"):
            end += 1
        if line[start:end].lstrip("$") not in defined and line[start:end] not in defined:
            return False
    return True


# (command_type, compiled regex) for signing commands found in CI/build configs.
SIGNING_COMMAND_PATTERNS: list[tuple[str, re.Pattern]] = [
    # Row 528 (audit #18): gpg(1) `-s`/`--sign`, `-b`/`--detach-sign`, `--clearsign`/
    # `--clear-sign`, after other options (`gpg --batch --yes --detach-sign`) and in a cluster of
    # short options (`-ab`, `-sa`). Not `--verify`, nor `-c` (a passphrase).
    ("gpg_sign", re.compile(
        r"\bgpg2?\b[^|;&\n]*?\s(?:--detach-sign|--sign|--clear-?sign|-[aequvz]*[sb][aequvzsb]*)"
        r"(?=\s|$)")),
    # sign/CI (24.11.2026): and a digest command, openssl-dgst(1) "openssl sha256 -sign
    # privatekey.pem -out signature.sign file.txt".
    ("openssl_sign", re.compile(r"\bopenssl\s+(dgst|smime|cms|sha(?:1|224|256|384|512)|sha3-\d{3}|"
                                r"sha512-2(?:24|56)|md5|sm3|ripemd160|blake2[bs]\d+)\b.*-sign\b")),
    ("cosign_sign", re.compile(r"\bcosign\s+sign\b")),
    # sign/NET closure (zatv-a): also `signtool.exe sign` and a quoted path, `& "...\\signtool.exe" sign`.
    ("signtool_sign", re.compile(r"\bsigntool(?:\.exe)?\"?\s+sign\b", re.IGNORECASE)),
    ("jarsigner", re.compile(r"\bjarsigner\b")),
    # Row 367: the command, followed by an option -- not `/f codesign.pfx`.
    ("codesign", re.compile(r"(?:^|[\s;&|(/\"'])codesign\s+-")),
    # Secure Boot, kernel modules and IMA/EVM (ZA-OPRAVYANE row 34), from each tool's
    # manual: sbsign(1), pesign(1) `-s`/`--sign`, kmodsign(1), evmctl(1) `sign`,
    # `ima_sign`, `sign_hash`, and the kernel's scripts/sign-file (module-signing.rst).
    ("sbsign", re.compile(r"\bsbsign\b")),
    ("pesign", re.compile(r"\bpesign\b.*\s(?:-s|--sign)(?=\s|$)")),
    ("kmodsign", re.compile(r"\bkmodsign\b")),
    ("evmctl_sign", re.compile(r"\bevmctl\b.*\s(?:ima_sign|sign_hash|sign)(?=\s|$)")),
    ("kernel_sign_file", re.compile(r"(?:^|[\s/])sign-file\s+(?:-\w+\s+)*\w+\s+\S+\s+\S+")),
    # Row 500: firmware signers. U-Boot's mkimage(1) signs with a key directory `-k`, a key file
    # `-G` or writes the public key into a device tree `-K`; `binman sign -k KEY -a ALGO`
    # (tools/binman/cmdline.py); MCUboot's `imgtool sign -k/--key` (docs/imgtool.md). Not
    # `imgtool getpub`, `keygen` or `verify`, and not `mkimage` without a key.
    ("mkimage_sign", re.compile(
        r"\bmkimage\b[^|;&\n]*\s(?:-[kKG]|--key-(?:dir|file|dest))(?=[\s=]|$)|\bmkimage\b[^|;&\n]*\s-G\S")),
    ("binman_sign", re.compile(r"\bbinman\s+sign\b")),
    ("imgtool_sign", re.compile(r"\bimgtool(?:\.py)?\s+sign\b")),
    # Row 482: keys in hardware. tpm2-tools' tpm2_sign (man/tpm2_sign.1.md), OpenSC's
    # `pkcs11-tool --sign`/`-s` (pkcs11-tool(1)), and openssl-pkeyutl(1) `-sign`.
    ("tpm2_sign", re.compile(r"\btpm2_sign\b")),
    ("pkcs11_tool_sign", re.compile(r"\bpkcs11-tool\b[^|;&\n]*\s(?:--sign|-s)(?=\s|$)")),
    ("openssl_sign", re.compile(r"\bopenssl\s+pkeyutl\b[^|;&\n]*\s-sign\b")),
    # sign/NET closure (zatv-a): PowerShell's Set-AuthenticodeSignature, "-HashAlgorithm ...
    # For earlier versions, the default is SHA1" (Learn).
    ("set_authenticodesignature", re.compile(r"\bSet-AuthenticodeSignature\b", re.IGNORECASE)),
    # sign/NET closure (zatv-a): mage(1)'s -Sign of a ClickOnce manifest ("-a, -Algorithm sha1RSA ...
    # Value must be "sha256RSA" or "sha1RSA"", Learn, Mage.exe).
    ("mage_sign", re.compile(r"\bmage(?:\.exe)?\"?\s+(?:[^|;&\n]*\s)?-Sign\b", re.IGNORECASE)),
    # sign/NET closure (zatv-a): `nuget sign` and `dotnet nuget sign` of a package, "-HashAlgorithm
    # Hash algorithm to be used to sign the package. Defaults to SHA256" (Learn, both commands).
    ("nuget_sign", re.compile(r"\b(?:dotnet\s+)?nuget(?:\.exe)?\s+sign\b", re.IGNORECASE)),
    # sign/NET closure (zatv-a): the Strong Name tool's re-signing, "-R[a] assembly infile Re-signs a
    # previously signed or delay-signed assembly with the key pair in infile" (Learn, Sn.exe), as a
    # command: at the start of the line or after `&`, a quote or a parenthesis.
    ("sn_sign", re.compile(r"(?:^|[\s&\"'(])sn(?:\.exe)?\"?\s+-Ra?(?=\s)")),
    # Row 363 (sign/NET closure, zatv-a): MSBuild's strong naming, <SignAssembly>true</SignAssembly>
    # with "AssemblyOriginatorKeyFile ... the file used to sign the assembly ( .snk or .pfx )" (Learn,
    # Common MSBuild project properties), in a project or a props file. A condition on it is kept.
    ("strong_name_sign", re.compile(r"<SignAssembly\b[^>]*>\s*true\s*</SignAssembly>", re.IGNORECASE)),
    # sign/CI (24.11.2026), from each tool's page: notation sign (notation_sign.md), minisign
    # `-S` alone or clustered (`-Sm`; `-V` verifies), ssh-keygen(1) `-Y sign` (not `-Y verify`),
    # and the GitHub actions that sign with Sigstore: sigstore/gh-action-sigstore-python and
    # actions/attest (actions/attest-build-provenance wraps it), on their `uses:` line.
    ("notation_sign", re.compile(r"\bnotation\s+sign\b")),
    ("minisign_sign", re.compile(r"\bminisign\b[^|;&\n]*?\s-[A-Za-z]*S[A-Za-z]*(?=\s|$)")),
    ("ssh_keygen_sign", re.compile(r"\bssh-keygen\b[^|;&\n]*\s-Y\s+sign\b")),
    ("sigstore_action", re.compile(
        r"\buses:\s*[\"']?(?:sigstore/gh-action-sigstore-python|actions/attest(?:-build-provenance)?)@")),
    # Row 661 (a): a certificate signed on the command line, from OpenSSL 3.0.13's help and
    # manual pages. openssl-x509(1): `-key`/`-signkey` ("Key for signing", "Same as -key"),
    # `-CA`/`-CAkey` (micro-CA; "-CAkey ... default is -CA arg"). openssl-ca(1): signs with
    # `-keyfile` ("The CA private key") or its config's private_key; `-revoke`, `-status` and
    # `-updatedb` sign nothing (`-gencrl` signs a CRL). openssl-req(1): `-x509` ("Output an
    # X.509 certificate structure instead of a cert request") or `-CA` ("implies -x509").
    ("openssl_cert_sign", re.compile(
        r"\bopenssl\s+x509\b(?=[^|;&\n]*\s-(?:key|signkey|CA|CAkey)(?:\s|=))")),
    # `openssl ca-certificates` (an apt package) is not the command: `ca` ends at a space or the end.
    ("openssl_cert_sign", re.compile(
        r"\bopenssl\s+ca(?=\s|$)(?![^|;&\n]*\s-(?:revoke|status|updatedb)\b)")),
    ("openssl_cert_sign", re.compile(r"\bopenssl\s+req\b(?=[^|;&\n]*\s-(?:x509|CA)(?:\s|=|$))")),
    # Row 912, OpenWrt's build: usign(1) `-S` signs (Ed25519 only); ucert `-A` appends a usign
    # signature to a certificate chain and `-I` issues one; fwtool `-S <file>: Append signature
    # file to firmware image` (fwtool.c), the signature another step made; apk v3 `mkndx
    # --sign KEY` / `--sign-key KEY` signs the package index with that key.
    ("usign_sign", re.compile(r"\busign\b[^|;&\n]*\s-S(?=\s|$)")),
    ("signify_sign", re.compile(r"\bsignify(?:-openbsd)?\b[^|;&\n]*\s-S[enz]*(?=\s|$)")),
    ("ucert_sign", re.compile(r"\bucert\b[^|;&\n]*\s-[AI](?=\s|$)")),
    ("fwtool_sign", re.compile(r"\bfwtool\b[^|;&\n]*\s-S(?=\s)")),
    # `,--sign` too: OpenWrt writes it inside `$(if $(CONFIG_SIGNED_PACKAGES),--sign KEY,)`.
    ("apk_sign", re.compile(r"\bapk\s+(?:[^|;&\n]*[\s,])?--sign(?:-key)?(?=[\s=])")),
]

# Row 479: encryption to a public key from a script -- the backups kept longest. The recipient
# is a key or certificate the command names; gpg's is a user id. Symmetric `openssl enc` and
# `gpg -c` encrypt with a passphrase and are not here. From each tool's manual: gpg(1)
# `-e`/`--encrypt`, openssl-smime(1) and openssl-cms(1) `-encrypt` (recipients positional, or
# `-recip`), openssl-pkeyutl(1) `-encrypt` with `-inkey`, age(1) `-r`/`-R`.
ENCRYPTION_COMMAND_PATTERNS: list[tuple[str, re.Pattern]] = [
    # `-e` alone or in a cluster of short options (`-er`, `-se`, `-sea`).
    ("gpg_encrypt", re.compile(r"\bgpg2?\b[^|;&\n]*?\s(?:--encrypt|-[asuvzrb]*e[asuvzrb]*)(?=\s|$)")),
    ("openssl_smime_encrypt", re.compile(r"\bopenssl\s+(?:smime|cms)\b[^|;&\n]*\s-encrypt\b")),
    ("openssl_pkeyutl_encrypt", re.compile(r"\bopenssl\s+pkeyutl\b[^|;&\n]*\s-encrypt\b")),
    ("age_encrypt", re.compile(
        r"(?:^|[\s|;&(])age\s+(?:[^|;&\n]*\s)?(?:-r|--recipient|-R|--recipients-file)(?=[\s=])")),
]
PUBLIC_KEY_ENCRYPTION = "public-key encryption to a key not in these files"
_OPTION_WITH_VALUE = re.compile(r"^-(?:in|out|inform|outform|passin|signer|inkey|certfile|"
                                r"keyform|recip|o|i|R|r)$")
_KEY_FILE = re.compile(r"\.(?:crt|pem|cer|der|pub|key|p7b)$", re.IGNORECASE)


def _recipient_file(command_type: str, segment: str) -> str | None:
    """The key or certificate file the encrypting command encrypts to, as written, or None."""
    tokens = segment.split()
    for i, token in enumerate(tokens[:-1]):
        if (command_type == "openssl_pkeyutl_encrypt" and token == "-inkey") or (
                command_type == "openssl_smime_encrypt" and token == "-recip") or (
                command_type == "age_encrypt" and token in ("-R", "--recipients-file")):
            return tokens[i + 1].strip("\"'")
    if command_type == "openssl_smime_encrypt":
        positional = [t for i, t in enumerate(tokens) if not t.startswith("-")
                      and not (i and _OPTION_WITH_VALUE.match(tokens[i - 1]))]
        files = [t.strip("\"'") for t in positional if _KEY_FILE.search(t.strip("\"'"))]
        return files[-1] if files else None
    return None


# The key a signing step names, so it can be joined to a key the scan found at that path.
# `openssl dgst -sign KEY` and `-inkey KEY`, `--key KEY` (sbsign, cosign, evmctl),
# signtool's `/f FILE`, and the second positional argument of kmodsign and sign-file.
# Row 500: mkimage's `-k DIR` / `-G FILE` (`--key-dir`, `--key-file`), binman's and imgtool's
# `-k KEY`.
_SIGNING_KEY_ARG = re.compile(
    # Row 482: a quoted value whole, so a `pkcs11:` URI is not cut at its `;`.
    # Row 510: a value never starts with `-`; `-sign -inkey KEY` took `-inkey` as -sign's value
    # and the match swallowed the -inkey that names the key.
    r"(?:\s-sign|\s-inkey|\s--key(?:-dir|-file)?|\s/f|\s-k|\s-G)(?:\s+|=)"
    r"(\"[^\"\n]*\"|'[^'\n]*'|(?!-)[^\s;|&)]+)|"
    r"(?:\bkmodsign|(?:^|[\s/])sign-file)\s+(?:-\w+\s+)*\w+\s+([^\s;|&)]+)")
# Row 500: the FIT algorithm a firmware signer is given on its line, `binman sign -a
# sha256,rsa4096`, `mkimage -o sha256,rsa2048`.
_SIGNING_ALGO_ARG = re.compile(
    r"\s(?:-a|-o|--algo)(?:\s+|=)(sha(?:1|256|384|512)),(rsa|ecdsa)(\d{3,5})(?![\w,])")
KEY_NOT_READ = "not determined: key not in the files read"
# Row 482: where the signing key lives -- `file`, `tpm`, `pkcs11_token` or `kms` -- from the
# command, the engine or provider it loads, or the URI it is given: RFC 7512 `pkcs11:`, and
# cosign's KMS URIs (doc/cosign_sign.md: awskms://, gcpkms://, azurekms://, hashivault://).
# `k8s://` and `env://` are none of these.
KEY_LOCATION_UNKNOWN = "not determined from the line"
_KEY_URI = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]+):")
_KMS_SCHEMES = {"awskms", "gcpkms", "azurekms", "hashivault"}
_PIN_ATTRIBUTE = re.compile(r";?pin-(?:value|source)=[^;]*", re.IGNORECASE)
# libp11's engine and pkcs11-provider are `pkcs11`; tpm2-openssl's provider is `tpm2`
# (docs/keys.md), tpm2-tss-engine's engine `tpm2tss` (README).
_KEY_ENGINE = re.compile(r"\s-(?:engine|provider)(?:\s+|=)(pkcs11|tpm2)", re.IGNORECASE)
# The family the line names: tpm2_sign `-s/--scheme` (tpm2-tools man/common/alg.md) and
# pkcs11-tool `-m/--mechanism` (a PKCS #11 mechanism name, `ECDSA-SHA256`, `SHA256-RSA-PKCS`).
_TPM2_SCHEME = re.compile(r"\s(?:-s|--scheme)(?:\s+|=)(rsassa|rsapss|ecdsa|sm2)\b", re.IGNORECASE)
_TPM2_FAMILY = {"rsassa": "RSA", "rsapss": "RSA", "ecdsa": "ECDSA", "sm2": "SM2"}
_JAVA_PKCS11 = re.compile(r"\s-storetype\s+[\"']?PKCS11\b|\s-(?:providerName|addprovider)\s+[\"']?SunPKCS11"
                          r"|\s-providerClass\s+[\"']?sun\.security\.pkcs11\.SunPKCS11\b", re.I)
_P11_MECHANISM = re.compile(r"\s(?:-m|--mechanism)(?:\s+|=)([A-Za-z0-9_-]+)")
# Row 912: and a make variable, `$(BUILD_KEY_APK_SEC)`.
_WHOLE_VARIABLE = re.compile(r"^(?:\$\d+|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|\$\([A-Za-z_]\w*\)|%[A-Za-z_]\w*%)$")

# (algorithm, description, compiled regex) for key algorithms declared in IaC syntax
# (Terraform tls_private_key/aws_kms_key resources, cert-manager Certificate manifests) --
# distinct from ALGORITHM_PATTERNS, which target source-code import/API syntax that doesn't
# appear in HCL or YAML.
IAC_ALGORITHM_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("RSA", "RSA key algorithm declared in IaC", re.compile(
        r"algorithm\s*[:=]\s*\"?RSA\"?|customer_master_key_spec\s*=\s*\"RSA_\d+\"|"
        r"key_algorithm\s*[:=]\s*\"?RSA\"?",
        re.IGNORECASE,
    )),
    ("ECDSA", "ECDSA key algorithm declared in IaC", re.compile(
        r"algorithm\s*[:=]\s*\"?ECDSA\"?|customer_master_key_spec\s*=\s*\"ECC_\w+\"",
        re.IGNORECASE,
    )),
]

# A TLS cipher suite names its families in one token: ECDHE-RSA-AES128-GCM-SHA256 is
# ECDH *and* RSA. Reading the suite as a word found ECDHE and missed the rest, so an
# Apache or nginx line reported elliptic-curve exchange and no RSA, DH, DSA or 3DES.
_SUITE_COMPONENT = {
    "DHE": "DH", "EDH": "DH", "ADH": "DH", "KDHE": "DH", "DH": "DH",
    "ECDHE": "ECDH", "ECDH": "ECDH", "EECDH": "ECDH", "AECDH": "ECDH",
    "RSA": "RSA", "ARSA": "RSA", "KRSA": "RSA",
    # Row 1015: the other keywords of openssl-ciphers(1). `kRSAPSK` sends the secret under RSA.
    "KEDH": "DH", "KDHEPSK": "DH", "KEECDH": "ECDH", "KECDHE": "ECDH", "KECDHEPSK": "ECDH",
    "KRSAPSK": "RSA", "AGOST": "GOST R 34.10", "AGOST01": "GOST R 34.10",
    "AGOST12": "GOST R 34.10", "KGOST": "GOST R 34.10", "KGOST18": "GOST R 34.10",
    "DSS": "DSA", "ADSS": "DSA", "DSA": "DSA",
    "ECDSA": "ECDSA", "AECDSA": "ECDSA",
    "3DES": "3DES", "CBC3": "3DES", "EDE3": "3DES", "DES": "DES", "DES40": "DES",
    "RC4": "RC4", "MD5": "MD5",
    # ZA-OPRAVYANE row 136. `SHA` alone is the record MAC, HMAC-SHA-1 (SHA256 and SHA384 are
    # other parts); MD5 and SHA-1 as a MAC are reported. RC2 is the export suites' cipher,
    # ECCPWD (RFC 8492) an elliptic-curve password exchange.
    "SHA": "SHA1", "RC2": "RC2", "ECCPWD": "EC",
}
# A line is read as a cipher list only when it carries a suite-shaped token: at least
# three dash-joined parts, or an IANA TLS_ name. "rsa-2048" is not a suite.
# Row 136: OpenSSL's own constants (`TLS1_CK_`, `SSL3_TXT_`, include/openssl/{tls1,ssl3}.h),
# JSSE's `SSL_*_WITH_*` names, and IANA's lowercase `anon` (TLS_DH_anon_WITH_...).
_SUITE_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:TLS_[A-Z0-9_]+(?:anon_[A-Z0-9_]+)?|"
    r"(?:SSL3|TLS1(?:_[123])?)_(?:CK|TXT|RFC)_[A-Z0-9_]+|"
    r"SSL_(?:[A-Z0-9]+_|anon_)+?WITH_[A-Z0-9_]+|"
    r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+){2,})(?![A-Za-z0-9])")
_SUITE_PREFIX = re.compile(r"TLS_|(?:SSL3|TLS1(?:_[123])?)_(?:CK|TXT|RFC)_|SSL_\w+_WITH_")


# What makes a dash-joined token a cipher suite rather than an ordinary hyphenated
# string: it names a bulk cipher AND a mode or MAC. Anything looser produced real
# false positives on real trees: "ML-DSA-65" read as DSA, "slh-dsa-sha2-128s" read as
# DSA, and a French translation ("Remplacer-par-des-frais") read as DES.
_SUITE_CIPHER = ("AES", "CAMELLIA", "CHACHA", "SEED", "IDEA", "RC4", "DES", "3DES", "NULL",
                 "ARIA", "RC2",     # row 136
                 "SM4")             # RFC 8998, openssl-ciphers(1) (row 1015)
_SUITE_MODE_OR_MAC = ("CBC", "GCM", "CCM", "POLY1305", "SHA", "MD5", "UMAC")


# OpenSSL 3 names the algorithm in a string rather than in the function name:
# EVP_PKEY_Q_keygen(libctx, propq, "RSA", bits). The old rules knew RSA_new and
# EVP_PKEY_RSA, so a file called EVP_PKEY_RSA_keygen.c produced no findings at all.
_FETCH_CALL = re.compile(
    r"\bEVP_(?:PKEY_Q_keygen|PKEY_CTX_new_from_name|PKEY_is_a|PKEY_CTX_is_a|"
    r"SIGNATURE_fetch|KEYMGMT_fetch|KEM_fetch|KEYEXCH_fetch|MD_fetch|CIPHER_fetch|"
    r"ASYM_CIPHER_fetch)\s*\([^)\n]*?[\"']([A-Za-z0-9][A-Za-z0-9._\-]*)[\"']")

# Only names this scanner already claims as families. An unrecognised name is left
# alone rather than turned into a family nobody can check.
_FETCH_NAME_FAMILY = {
    "RSA": "RSA", "RSA-PSS": "RSA", "RSASSA-PSS": "RSA",
    "EC": "EC", "ECDSA": "ECDSA", "ECDH": "ECDH", "SM2": "SM2",     # SM2: row 139
    "ED25519": "Ed25519", "ED448": "Ed448", "X25519": "X25519", "X448": "X448",
    "DSA": "DSA", "DH": "DH", "DHX": "DH",
    "ML-KEM": "ML-KEM", "ML-KEM-512": "ML-KEM", "ML-KEM-768": "ML-KEM", "ML-KEM-1024": "ML-KEM",
    "ML-DSA": "ML-DSA", "ML-DSA-44": "ML-DSA", "ML-DSA-65": "ML-DSA", "ML-DSA-87": "ML-DSA",
    "SLH-DSA": "SLH-DSA", "LMS": "HSS/LMS", "XMSS": "XMSS",
    "SHA1": "SHA1", "SHA-1": "SHA1", "MD5": "MD5",
    "DES-EDE3-CBC": "3DES", "DES-EDE3": "3DES", "DES-CBC": "DES", "RC4": "RC4",
}


# The Java Cryptography Architecture names the algorithm the same way: a string to
# getInstance. Only KeyPairGenerator and Cipher next to RSA/EC/DSA were read, so
# KeyFactory/KeyAgreement and the JDK's own aliases were not (ZA-OPRAVYANE row 68). The
# names and aliases are the JDK's: com/sun/crypto/provider/SunJCE.java, sun/security/ec/
# SunEC.java and sun/security/util/KnownOIDs.java (DiffieHellman alias DH, ARCFOUR alias
# RC4, SHA-1 aliases SHA and SHA1), read 23.10.2026; `XDH` generates X25519 unless
# initialised otherwise (XDHKeyPairGenerator.DEFAULT_PARAM_SPEC). FALCON is Bouncy
# Castle's BCPQC name (org/bouncycastle/pqc/jcajce/provider/Falcon.java). A Cipher
# transformation is read by its algorithm, the part before the first `/`.
_JCA_CALL = re.compile(
    r"\b(?:KeyFactory|KeyAgreement|KeyPairGenerator|Signature|Cipher|MessageDigest|"
    r"KeyGenerator|SecretKeyFactory|AlgorithmParameters|AlgorithmParameterGenerator|KEM)"
    r"\.getInstance\(\s*[\"']([A-Za-z0-9][A-Za-z0-9._\-]*)[\"'/]")

_JCA_NAME_FAMILY = {
    "RSA": "RSA", "RSASSA-PSS": "RSA", "EC": "EC", "ECDSA": "ECDSA", "ECDH": "ECDH",
    "DH": "DH", "DIFFIEHELLMAN": "DH", "DSA": "DSA",
    "XDH": "X25519", "X25519": "X25519", "X448": "X448",
    "EDDSA": "EdDSA", "ED25519": "Ed25519", "ED448": "Ed448",
    "DES": "DES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "ARCFOUR": "RC4", "RC4": "RC4",
    "SHA": "SHA1", "SHA-1": "SHA1", "SHA1": "SHA1", "MD5": "MD5",
    "FALCON": "Falcon", "FALCON-512": "Falcon", "FALCON-1024": "Falcon",
}
# Row 139: the families added then, and Bouncy Castle's names for the post-quantum ones
# (BouncyCastlePQCProvider, read in r1rv86v2).
_JCA_NAME_FAMILY.update({
    "SM2": "SM2", "ELGAMAL": "ElGamal", "RC2": "RC2", "RC2WRAP": "RC2", "TDEA": "3DES",
    "TDEAWRAP": "3DES", "MD2": "MD2", "MD4": "MD4", "LMS": "HSS/LMS", "HSS": "HSS/LMS",
    "BIKE": "BIKE", "HAETAE": "HAETAE", "SMAUGT": "SMAUG-T", "SMAUG-T": "SMAUG-T",
    "AIMER": "AIMer", "NTRULPRIME": "NTRU", "SNTRUPRIME": "NTRU", "NTRUPLUS": "NTRU",
    "HQC": "HQC", "UOV": "UOV", "MAYO": "MAYO", "CMCE": "Classic McEliece",
})
# Row 138: Bouncy Castle's bare scheme names. DHKEM is HPKE's, over X25519/X448 or a NIST
# curve (RFC 9180, JDK's DHKEM), so elliptic-curve.
_JCA_NAME_FAMILY.update({
    "OAEP": "RSA", "PSS": "RSA", "RSAPSS": "RSA", "RSA-KTS-KEM-KWS": "RSA", "DDSA": "DSA",
    "DHKEM": "ECDH",
})
# apiname/Java closure (zatv-a): Bouncy Castle's "DHU", Diffie-Hellman Unified (docs/specifications.md,
# Key Agreement).
_JCA_NAME_FAMILY.update({"DHU": "DH"})
# apiname/Java closure (zatv-a): rawDSA, "NONEwithDSA ... also known as rawDSA" (Standard Algorithm
# Names), in any case inside getInstance -- "Standard names are not case-sensitive". Outside a
# getInstance call the rule above keeps RAWDSA case-sensitive.
_JCA_NAME_FAMILY.update({"RAWDSA": "DSA"})


# COSE algorithm identifiers (IANA "COSE Algorithms", algorithms.csv, read 23.10.2026), as
# WebAuthn's pubKeyCredParams and mdoc requests write them: `{"type": "public-key",
# "alg": -7}` is ES256. A bare `"alg": -7` is a number, so the line has to say COSE or
# public-key as well (ZA-OPRAVYANE row 87, identity-samples CredentialManagerUtil.kt).
COSE_ALGORITHMS = {
    -7: ("ECDSA", "ES256"), -9: ("ECDSA", "ESP256"), -35: ("ECDSA", "ES384"),
    -36: ("ECDSA", "ES512"), -47: ("ECDSA", "ES256K"), -51: ("ECDSA", "ESP384"),
    -52: ("ECDSA", "ESP512"), -8: ("EdDSA", "EdDSA"), -19: ("Ed25519", "Ed25519"),
    -53: ("Ed448", "Ed448"), -37: ("RSA", "PS256"), -38: ("RSA", "PS384"),
    -39: ("RSA", "PS512"), -257: ("RSA", "RS256"), -258: ("RSA", "RS384"),
    -259: ("RSA", "RS512"), -48: ("ML-DSA", "ML-DSA-44"), -49: ("ML-DSA", "ML-DSA-65"),
    -50: ("ML-DSA", "ML-DSA-87"),
}
# Row 141: RS1 (-65535), the brainpool ESB* (-265..-268), HSS-LMS (-46), RSAES-OAEP
# (-40..-42), ECDH-ES/SS with and without key wrap (-25..-34) and SHA-1 (-14).
COSE_ALGORITHMS.update({
    -65535: ("RSA", "RS1"), -265: ("ECDSA", "ESB256"), -266: ("ECDSA", "ESB320"),
    -267: ("ECDSA", "ESB384"), -268: ("ECDSA", "ESB512"), -46: ("HSS/LMS", "HSS-LMS"),
    -40: ("RSA", "RSAES-OAEP"), -41: ("RSA", "RSAES-OAEP w/ SHA-256"),
    -42: ("RSA", "RSAES-OAEP w/ SHA-512"), -14: ("SHA1", "SHA-1"),
    **{n: ("ECDH", f"ECDH ({n})") for n in range(-34, -24)},
})
_COSE_ALG = re.compile(r"[\"']?\balg[\"']?\s*[:=]\s*(-\d{1,5})(?![0-9])")
_COSE_CONTEXT = re.compile(r"public-key|pubKeyCredParams|\bcose", re.IGNORECASE)


def scan_cose_algorithms(line: str) -> list[tuple[str, int, str]]:
    """(family, position, name) for each COSE algorithm identifier on a COSE/WebAuthn line."""
    if (names_none_of(line, ("public-key", "pubkeycredparams", "cose"))   # release D
            or not _COSE_CONTEXT.search(line)):
        return []
    out: list[tuple[str, int, str]] = []
    for m in _COSE_ALG.finditer(line):
        named = COSE_ALGORITHMS.get(int(m.group(1)))
        if named:
            out.append((named[0], m.start(), f"{named[1]} ({m.group(1)})"))
    return out


def scan_jca_names(line: str) -> list[tuple[str, int, str]]:
    """Families named as the algorithm of a JCA getInstance call, with the name used."""
    out: list[tuple[str, int, str]] = []
    if ".getInstance(" not in line:     # in every match of _JCA_CALL (release D)
        return out
    for m in _JCA_CALL.finditer(line):
        family = _JCA_NAME_FAMILY.get(m.group(1).upper())
        if family:
            out.append((family, m.start(), m.group(1)))
        # apiname/Java closure (zatv-a): a bare "ECDSA" signature is SHA-1 with ECDSA --
        # '"ECDSA" is an ambiguous name for the "SHA1withECDSA" algorithm' (Standard Algorithm
        # Names, Signature).
        if m.group(1).upper() == "ECDSA" and line[m.start():m.start() + 10] == "Signature.":
            out.append(("SHA1", m.start(), "ECDSA, which is SHA1withECDSA"))
    return out


def scan_openssl3_names(line: str) -> list[tuple[str, int]]:
    """Families named as a string argument to an OpenSSL 3 fetch or keygen call."""
    out: list[tuple[str, int]] = []
    if "EVP_" not in line:              # in every match of _FETCH_CALL (release D)
        return out
    for m in _FETCH_CALL.finditer(line):
        family = _FETCH_NAME_FAMILY.get(m.group(1).upper())
        if family:
            out.append((family, m.start()))
    return out


def _names_no_suite(line: str) -> bool:
    """No token here can be read as a suite: a prefixed one (_SUITE_PREFIX) has TLS or SSL
    in capitals, a dash-joined one a part starting with a bulk cipher (release D)."""
    return "TLS" not in line and "SSL" not in line and names_none_of(
        line, tuple(c.lower() for c in _SUITE_CIPHER))


_ARIA_RSA_SUITES = {"ECDHE-ARIA128-GCM-SHA256", "ECDHE-ARIA256-GCM-SHA384",
                    "ECDH-ARIA128-GCM-SHA256", "ECDH-ARIA256-GCM-SHA384"}


def scan_cipher_suites(line: str) -> list[tuple[str, int]]:
    """Families named inside cipher-suite tokens, with the position that named them.

    The position matters: a component preceded by `!` is a ban, not a use, and that
    distinction is checked by the caller exactly as it is for ordinary matches.
    """
    out: list[tuple[str, int]] = []
    for token in (() if _names_no_suite(line) else _SUITE_TOKEN.finditer(line)):
        text = token.group(0)
        pos = token.start()
        parts = re.split(r"[-_+]", text)
        upper = [part.upper() for part in parts]
        looks_like_suite = bool(_SUITE_PREFIX.match(text)) or (
            any(part.startswith(_SUITE_CIPHER) for part in upper)
            and any(part.startswith(_SUITE_MODE_OR_MAC) for part in upper))
        if not looks_like_suite:
            continue
        families = [_SUITE_COMPONENT.get(part.upper()) for part in parts]
        families = [family for family in families if family]
        # DES-CBC3-SHA decomposes to DES and CBC3. The suite is triple DES; the
        # bare DES part is the same cipher named twice, not a second one.
        if "3DES" in families:
            families = [family for family in families if family != "DES"]
        # OpenSSL's names for TLS_ECDH(E)_RSA_WITH_ARIA_* leave the RSA out (tls1.h), row 136.
        if text.upper() in _ARIA_RSA_SUITES:
            families.append("RSA")
        out.extend((family, pos) for family in families)
    return out + _cipher_string_parts(line) + _suite_table_entry(line)


# Rows 465, 475: the suites a cipher-suite setting enables, by name, so the CBOM can put them
# in `protocolProperties.cipherSuites`. scan_cipher_suites above splits a suite into its families
# and keeps no name; the excerpt that held the name is masked on the way out, so the name is
# carried here, before any level applies. IANA names from OpenSSL's own table
# (data/tls_cipher_suites.json, openssl-ciphers(1) "CIPHER SUITE NAMES", OpenSSL 3.6.5). Only an
# entry that is a suite: an OpenSSL name in that table or an IANA-shaped TLS_/SSL_..._WITH_ name.
# Selectors (HIGH, EECDH+aRSA, kRSA) and entries struck out with `!` or `-` are not suites, and a
# commented-out setting enables nothing.
_SUITE_TABLE = json.loads((Path(__file__).with_name("data") / "tls_cipher_suites.json")
                          .read_text(encoding="utf-8"))["openssl_to_iana"]
_IANA_SUITE = re.compile(r"(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Za-z0-9]+)*")
# TLS 1.3 suites (RFC 8446 B.4, RFC 9150) name no key exchange and are set apart from the rest.
_TLS13_SUITE = re.compile(r"TLS_(?:AES_\w+|CHACHA20_POLY1305_SHA256|SHA256_SHA256|SHA384_SHA384)$")
# Envoy joins suites of equal preference with `|`; Go writes `tls.TLS_...`.
_SUITE_ENTRY = re.compile(r"[^:,;|\s'\"(){}\[\]]+")


def scan_suite_names(line: str) -> list[dict[str, Any]]:
    """Each cipher suite this cipher-suite setting enables: the name written, its IANA name where
    known, the families it names, and whether it is a TLS 1.3 suite."""
    if line.lstrip().startswith(_COMMENT_START) or not _cipher_setting(line):
        return []
    out: list[dict[str, Any]] = []
    for entry in _SUITE_ENTRY.finditer(line):
        text = entry.group(0)
        if text[:1] in "!-":
            continue
        text = text.lstrip("+")
        if text.startswith("tls.TLS_"):
            text = text[4:]
        iana = _SUITE_TABLE.get(text.upper())
        if iana is None and ((_IANA_SUITE.fullmatch(text) and "_WITH_" in text)
                             or _TLS13_SUITE.match(text)):
            iana = text
        if iana is None or any(s["written"] == text for s in out):
            continue
        families: list[str] = []
        for family in ([f for f, _ in scan_cipher_suites(text)]
                       + _suite_families(re.split(r"[-_+]", text))):
            if family not in families:
                families.append(family)
        # AES256-SHA names no key exchange and is TLS_RSA_WITH_AES_256_CBC_SHA (row 43).
        if "RSA" not in families and static_rsa_positions("ssl_ciphers " + text):
            families.append("RSA")
        out.append({"name": iana, "written": text, "families": families,
                    "tls13": bool(_TLS13_SUITE.match(iana)), **_bulk_mode(iana)})
    return out


# Row 647: whether a suite's bulk cipher is an AEAD, read from its IANA name: GCM, CCM, CCM_8 and
# CHACHA20_POLY1305 are AEAD modes (RFC 5116, RFC 6655, RFC 7905); CBC is not; RC4 is a stream
# cipher; NULL encrypts nothing; RFC 9150's TLS_SHA256_SHA256 and TLS_SHA384_SHA384 are integrity
# only. Every TLS 1.3 suite of RFC 8446 B.4 is one of the AEAD modes.
_BULK_MODES = (("CHACHA20_POLY1305", True), ("CCM_8", True), ("CCM", True), ("GCM", True),
               ("CBC", False), ("RC4", False), ("NULL", False))


def _bulk_mode(iana: str) -> dict[str, Any]:
    if re.fullmatch(r"TLS_SHA(?:256|384)_SHA(?:256|384)", iana):
        return {"aead": False, "bulk_mode": "integrity_only"}
    bulk = iana.split("_WITH_", 1)[-1]
    for mode, aead in _BULK_MODES:
        if re.search(rf"(?:^|_){mode}(?:_|$)", bulk):
            return {"aead": aead, "bulk_mode": mode}
    return {}


# A key type given as a value (ZA-OPRAVYANE row 126, decision 25.10): `key_type = 'rsa'`,
# `private_key_type = "rsa"`, `'--key-type', 'rsa'`, `choices=['rsa', 'ecdsa']` beside a key
# type (certbot). A bare 'rsa' is refused everywhere else -- it names logos, files and
# variables -- so the line has to say it is a key type. RSA and ECDSA alike. The name of a
# setting (`rsa_enabled`) is not a value and stays silent.
_KEY_TYPE_FAMILY = {"rsa": "RSA", "ecdsa": "ECDSA", "dsa": "DSA", "ec": "EC",
                    "ed25519": "Ed25519", "ed448": "Ed448"}
_KEY_TYPE_VALUE = re.compile(
    r"(?i:key[_-]?type)\w*[\"']?\s*(?:[:=]=?|,|\s)\s*[\"']?"
    r"(?i:(rsa|ecdsa|dsa|ec|ed25519|ed448))(?![A-Za-z0-9_-])")
_KEY_TYPE_NAMED = re.compile(r"(?i:key[_-]?type)")
_CHOICES = re.compile(r"\bchoices\s*=\s*[\[(]([^\])]*)[\])]")
_QUOTED_WORD = re.compile(r"[\"']([A-Za-z0-9]+)[\"']")


def _key_type_values(line: str) -> list[tuple[str, int]]:
    if not _KEY_TYPE_NAMED.search(line):
        return []
    out = [(_KEY_TYPE_FAMILY[m.group(1).lower()], m.start(1))
           for m in _KEY_TYPE_VALUE.finditer(line)]
    for choices in _CHOICES.finditer(line):
        for word in _QUOTED_WORD.finditer(choices.group(1)):
            family = _KEY_TYPE_FAMILY.get(word.group(1).lower())
            if family:
                out.append((family, choices.start(1) + word.start(1)))
    return out


def _suite_families(parts: list[str]) -> list[str]:
    families = [f for f in (_SUITE_COMPONENT.get(p.upper()) for p in parts) if f]
    return [f for f in families if f != "DES"] if "3DES" in families else families


# OpenSSL cipher strings join selectors with `+` and separate entries with `:`, `,` or a
# space: `RC4+RSA`, `EECDH+aRSA`, `EDH+aRSA` (ZA-OPRAVYANE row 121; certbot's nginx test
# data). An entry struck out with `!` or `-` is not a use. A dash-joined entry is a suite
# name and stays with the suite reader above, which knows DES-CBC3-SHA is one cipher.
_CIPHER_ENTRY = re.compile(r"[^:,;\s'\"]+")
# GnuTLS priority strings: `NORMAL:-SIGN-ALL:+SIGN-RSA-SHA512` (mbedtls tests/ssl-opt.sh).
# Only an entry added with `+`; its keyword parts are split as a name is, so that
# `+SIGN-ML-DSA-65` stays ML-DSA and never becomes DSA.
_GNUTLS_PRIORITY = re.compile(r"--priority[= ]|\bgnutls_priority_\w+\s*\(|\bPRIORITY\s*=",
                              re.IGNORECASE)
_GNUTLS_KEYWORD = ("SIGN-", "KX-", "GROUP-", "CURVE-")


_SUITE_B = ("SUITEB128", "SUITEB128ONLY", "SUITEB128C2", "SUITEB192")


def _cipher_string_parts(line: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    gnutls = None if names_none_of(line, ("priority",)) else _GNUTLS_PRIORITY.search(line)
    if gnutls:
        for entry in _CIPHER_ENTRY.finditer(line, gnutls.end()):
            text = entry.group(0)
            if text.startswith("+") and text[1:].upper().startswith(_GNUTLS_KEYWORD):
                out += [(f, entry.start()) for f in _suite_families(components.components(text[1:]))]
        return out
    if line.lstrip().startswith(_COMMENT_START) or not _cipher_setting(line):
        return out
    for entry in _CIPHER_ENTRY.finditer(line):
        text = entry.group(0).lstrip("+")
        # Row 961: an entry struck out with `!` or `-` names the families it bans; its position
        # is the name's, after the mark, so the caller reads it as struck out (_struck_out).
        at = entry.start()
        if entry.group(0)[:1] in "!-":
            text, at = entry.group(0)[1:], at + 1
        if "-" in text or not text:
            continue
        if text in _SUITE_B:            # RFC 6460: ECDHE-ECDSA suites only (row 1015)
            out += [("ECDH", at), ("ECDSA", at)]
        out += [(f, at) for f in _suite_families(text.split("+"))
                if f not in {"SHA1"}]   # a bare SHA selector picks MACs, not a cipher use
    return out


# A table of TLS suites in C, one macro per suite with the IANA code first and the name's
# parts as bare words: curl's `CS_ENTRY(0x009E, DHE,RSA,AES128,GCM,SHA256,,,)`.
_SUITE_TABLE_ENTRY = re.compile(r"\b\w+\(\s*0x[0-9A-Fa-f]{4}\s*,((?:\s*[A-Z0-9]*\s*,)+\s*[A-Z0-9]*)\s*\)")


def _suite_table_entry(line: str) -> list[tuple[str, int]]:
    match = _SUITE_TABLE_ENTRY.search(line) if "0x" in line else None
    if not match:
        return []
    parts = [p.strip() for p in match.group(1).split(",") if p.strip()]
    if not any(p.startswith(_SUITE_CIPHER) for p in parts):
        return []
    return [(f, match.start(1)) for f in _suite_families(parts)]


# --- key sizes named on the same line as the algorithm ---
# Node's and WebCrypto's `modulusLength: 2048`, PHP's `"private_key_bits" => 2048` (rows 392,
# 396, 398): an option that is the size and names no family.
_SIZE_OPTIONS = r"\bmodulusLength\s*:\s*(\d{3,5})\b|[\"']private_key_bits[\"']\s*=>\s*(\d{3,5})\b"
_KEY_SIZE = re.compile(
    r"key_size\s*=\s*(\d{3,5})|(?<![A-Za-z])bits\s*=\s*(\d{3,5})|"
    r"(?<![A-Za-z])rsa(?P<sep>[:\-_])(?P<named>\d{3,5})(?![0-9])|\bRSA_(?P<named2>\d{3,5})\b|"
    # Rows 205, 196 (a): Kconfig `..._RSA_LEN=2048`; Yocto's `FIT_SIGN_ALG = "rsa2048"`, only as
    # a whole quoted value (`rsa512_key.pem` is a fixture's file name, as for the key specs).
    r"(?<![A-Za-z])rsa_(?:len|bits|size)\s*=\s*(\d{3,5})\b|[\"'](?i:rsa)(\d{3,5})[\"']|"
    # Row 499: U-Boot's FIT signature algorithm, `<hash>,rsa<bits>` (`"sha1,rsa2048"`).
    r"(?<![A-Za-z0-9])sha(?:1|256|384|512),rsa(\d{3,5})(?![0-9])|"
    r"GenerateKey\([^)]*?(\d{3,5})\s*\)|"
    # phpseclib 3: `RSA::createKey(4096)` (row 303).
    r"(?<![\w\\])RSA::createKey\(\s*(\d{3,5})\s*\)|"
    # Row 528 (audit #38): the old `RSA_generate_key(bits, e, cb, arg)` has the size first;
    # ahead of the `_ex(rsa, bits, ...)` form, which would read the exponent 65537 as the size.
    r"\bRSA_generate_key\(\s*(\d{3,5})\s*,|"
    r"\bRSA_generate_key(?:_ex)?\(\s*[^,]*,\s*(\d{3,5})|"
    # paramiko `RSAKey.generate(1024)` / `(bits=1024)`; cfssl's key request on one line,
    # `{"algo": "rsa", "size": 1024}` in either order; Swift's kSecAttrKeySizeInBits.
    r"\bRSAKey\.generate\(\s*(?:bits\s*=\s*)?(\d{3,5})\b|"
    r"[\"']algo[\"']\s*:\s*[\"']rsa[\"']\s*,\s*[\"']size[\"']\s*:\s*(\d{3,5})\b|"
    r"[\"']size[\"']\s*:\s*(\d{3,5})\s*,\s*[\"']algo[\"']\s*:\s*[\"']rsa[\"']|"
    r"\bkSecAttrKeySizeInBits(?:\s+as\s+String)?\s*:\s*(\d{3,5})\b|"
    r"\bgenrsa\b[^\n]*?(\d{3,5})|"
    r"EVP_PKEY_Q_keygen\((?:[^)]|\(size_t\))*?(\d{3,5})\s*\)|"
    # DNSSEC: BIND's `algorithm rsasha256 2048` and `dnssec-keygen -a RSASHA256 -b 2048`.
    r"\balgorithm\s+rsa\w*\s+(\d{3,5})\b|\bdnssec-keygen\b[^\n]*?\s-b\s+(\d{3,5})\b|"
    # Release 3d: certbot's `rsa-key-size = 4096` / `--rsa-key-size 4096` / `rsa_key_size`,
    # Java's `KeyPairGenerator.initialize(2048)`.
    r"\brsa[-_]key[-_]size[\"'\]]*\s*[=:,]?\s*[\"']?(\d{3,5})|(?:\.|\b)initialize\(\s*(\d{3,5})\b|"
    # Rows 392-400 (W2): the size argument of each library's key generation, on its line.
    r"\bRSA\.(?:new|generate)\(\s*(\d{3,5})\b|\bRsa::generate\(\s*(\d{3,5})\b|"
    r"\bRsaPrivateKey::new\([^,]*,\s*(\d{3,5})\b|\bwc_MakeRsaKey\([^,]*,\s*(\d{3,5})\b|"
    r"\bEVP_RSA_gen\(\s*(\d{3,5})\b|set_rsa_keygen_bits\([^,]*,\s*(\d{3,5})\b|"
    r"RSAKeyGenParameterSpec\(\s*(\d{3,5})\b|"
    # keysize/C, keysize/Java closure (zatv-a; row 400): OpenSSL's RSA_generate_multi_prime_key
    # (rsa, bits, primes, e, cb), Mbed TLS mbedtls_rsa_gen_key(ctx, f_rng, p_rng, nbits, e),
    # Bouncy Castle RSAKeyGenerationParameters(publicExponent, random, strength, certainty).
    r"\bRSA_generate_multi_prime_key\(\s*[^,]*,\s*(\d{3,5})\b|"
    r"\bmbedtls_rsa_gen_key\([^,]*,[^,]*,[^,]*,\s*(\d{3,5})\b|"
    r"\bRSAKeyGenerationParameters\([^,]*,[^,]*,\s*(\d{3,5})\b|"
    # Row 518: python-pkcs11, `session.generate_keypair(KeyType.RSA, 3072)`.
    r"\bgenerate_keypair\(\s*KeyType\.RSA\s*,\s*(\d{3,5})\b|"
    # Rows 369, 370, 374 (W1): .NET `RSA.Create(1024)`, `new RSACryptoServiceProvider(512)`,
    # `new RSACng(3072)`; PowerShell `New-SelfSignedCertificate ... -KeyLength 1024`.
    # And RSAOpenSsl(int), and the (int dwKeySize, CspParameters) overload (learn.microsoft.com,
    # RSAOpenSsl and RSACryptoServiceProvider constructors; closure keysize/NET).
    # S4 (0.63.0): PowerShell's `[...RSA]::Create(1024)`, `[...RSACng]::new(1024)` and New-Object
    # with the constructor's argument.
    r"\bRSA(?:\.|\]::)Create\(\s*(\d{3,5})\s*\)|"
    r"\b(?:RSACryptoServiceProvider|RSACng|RSAOpenSsl)(?:\]::new)?\(\s*(\d{3,5})\s*[,)]|"
    r"\bNew-Object\s+(?:-TypeName\s+)?[\"']?[\w.]*(?:RSACryptoServiceProvider|RSACng|RSAOpenSsl)[\"']?\s+"
    r"(?:-ArgumentList\s+|-Args\s+)?(?:@?\(\s*)?(\d{3,5})\b|"
    # S4: python-rsa (stuvel.eu, usage: `rsa.newkeys(512)`; reference: `newkeys(nbits, ...)`).
    r"(?<![\w.])rsa\.newkeys\(\s*(?:nbits\s*=\s*)?(\d{3,5})\b|"
    r"\bNew-SelfSignedCertificate\b[^\n]*?\s-KeyLength\s+(\d{3,5})\b|"
    # Row 373: CryptGenKey's dwFlags, "the key size ... is set with the upper 16 bits": written
    # as `(1024 << 16) | ...` or by the RSA1024BIT_KEY constant (Learn, CryptGenKey). The hex
    # form is read in key_size_on_line.
    r"\bCryptGenKey\s*\([^,]*,[^,]*,\s*\(?\s*(\d{3,5})\s*<<\s*16\b|\bRSA(\d{3,5})BIT_KEY\b|"
    + _SIZE_OPTIONS,
    re.IGNORECASE)
_CRYPTGENKEY_HEX = re.compile(r"\bCryptGenKey\s*\([^,]*,[^,]*,\s*0x([0-9A-Fa-f]{1,4})0000\b")
# The same for DSA and DH (release 3d): only the forms that name no algorithm themselves.
_KEY_SIZE_GENERIC = re.compile(
    r"key_size\s*=\s*(\d{3,5})|(?<![A-Za-z])bits\s*=\s*(\d{3,5})|(?:\.|\b)initialize\(\s*(\d{3,5})\b|"
    r"\b(?:DSA|DH)\.(?:new|generate)\(\s*(\d{3,5})\b|\bcreateDiffieHellman\(\s*(\d{3,5})\b|"
    r"set_dsa_paramgen_bits\([^,]*,\s*(\d{3,5})\b|set_dh_paramgen_prime_len\([^,]*,\s*(\d{3,5})\b|"
    r"\bDSA(?:\.|\]::)Create\(\s*(\d{3,5})\s*\)|"
    r"\b(?:DSACryptoServiceProvider|DSACng)(?:\]::new)?\(\s*(\d{3,5})\s*[,)]|"
    r"\bNew-Object\s+(?:-TypeName\s+)?[\"']?[\w.]*(?:DSACryptoServiceProvider|DSACng)[\"']?\s+"
    r"(?:-ArgumentList\s+|-Args\s+)?(?:@?\(\s*)?(\d{3,5})\b|"
    # CryptGenKey's upper 16 bits for a Diffie-Hellman ALG_ID, as for RSA above (stage 3b).
    r"\bCryptGenKey\s*\([^,]*,\s*CALG_DH_(?:EPHEM|SF)\s*,\s*\(?\s*(\d{3,5})\s*<<\s*16\b|"
    # keysize/C, keysize/Java closure (zatv-a; row 400): OpenSSL DSA/DH_generate_parameters_ex
    # (key, bits, ...), wolfCrypt wc_MakeDsaParameters(rng, modulus_size, dsa) and
    # wc_DhGenerateParams(rng, modSz, dh), JCA DHGenParameterSpec(primeSize, exponentSize) and
    # DSAGenParameterSpec(primePLen, subprimeQLen).
    r"\b(?:DSA|DH)_generate_parameters_ex\(\s*[^,]*,\s*(\d{3,5})\b|"
    r"\b(?:wc_MakeDsaParameters|wc_DhGenerateParams)\(\s*[^,]*,\s*(\d{3,5})\b|"
    r"\b(?:DH|DSA)GenParameterSpec\(\s*(\d{3,5})\b|"
    + _SIZE_OPTIONS,
    re.IGNORECASE)


_MODP_GROUP = re.compile(r"(?<![A-Za-z])modp(\d{3,5})(?![0-9])", re.IGNORECASE)
# keysize/C closure (zatv-a): a named Diffie-Hellman group is its prime's size -- OpenSSL's
# DH_get_1024_160/2048_224/2048_256 (RFC 5114), NID_ffdhe2048 and the "ffdheNNNN" group names
# (RFC 7919), NID_modp_1536 (RFC 3526), Mbed TLS MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN and
# MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN. Several on one line: the smallest, as for modp above.
_DH_NAMED_GROUP = re.compile(
    r"(?:\bDH_get|(?<![A-Za-z0-9_])dh)_(1024|2048)_(?:160|224|256)\b|(?<![A-Za-z0-9])ffdhe(2048|3072|4096|6144|8192)(?![0-9])|"
    r"(?<![A-Za-z0-9])modp_(1536|2048|3072|4096|6144|8192)\b|_MODP_(1536|2048|3072|4096|6144|8192)_",
    re.IGNORECASE)


_DKIM_KEY = re.compile(r"\bp=([A-Za-z0-9+/]{40,}={0,2})", re.IGNORECASE)


def _spki_rsa_bits(body: str) -> int | None:
    try:
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = serialization.load_der_public_key(base64.b64decode(body + "=" * (-len(body) % 4)))
    except Exception:  # noqa: BLE001 -- a truncated or foreign value is no size
        return None
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else None


# S4 (0.63.0): a size written `1 << 10`, `0x400` or `2 * 1024`. One operator, whole numbers, nothing
# more of the sum beside it; read as its value only where a key can have it.
_WRITTEN_NUMBER = re.compile(r"(0[xX][0-9A-Fa-f]{1,4}|[0-9]{1,5})(?:([ \t]*<<[ \t]*[0-9]{1,2})(?![0-9])|((?:[ \t]*\*[ \t]*[0-9]{1,5})+))?")


def fold_sizes(line: str, every: bool = False) -> str:
    """The line with each such number as its decimal value; `every`: whatever the value is."""
    if "<<" not in line and "*" not in line and "0x" not in line and "0X" not in line:
        return line
    out, last = [], 0
    for m in _WRITTEN_NUMBER.finditer(line):
        first, shifted, times = m.groups()
        hexadecimal = first[:2] in ("0x", "0X")
        if not (hexadecimal or shifted or times):
            continue
        value = int(first, 16) if hexadecimal else int(first)
        if shifted:
            value <<= int(shifted.strip(" \t<"))
        for factor in times.split("*")[1:] if times else ():
            value *= int(factor)
        # Two characters each way past the blanks, not the rest of the line: a minified file is one line.
        start, end = m.span()
        while start and line[start - 1] in " \t":
            start -= 1
        while end < len(line) and line[end] in " \t":
            end += 1
        before, after = line[max(0, start - 2):start], line[end:end + 2]
        if (not every and value not in registry._SIZES or value > 1 << 40
                or m.start() and (line[m.start() - 1].isalnum() or line[m.start() - 1] in "_.$")
                or line[m.end():m.end() + 1].isalnum() or line[m.end():m.end() + 1] in ("_", ".")
                or before.endswith(("*", "/", "%", "+", "-", "<<", ">>", "&", "|", "^", "**"))
                or after.startswith(("*", "/", "%", "+", "-", "<<", ">>")) and not after.startswith(("//", "/*"))):
            continue
        out += [line[last:m.start()], str(value)]
        last = m.end()
    return "".join(out) + line[last:]


def key_size_on_line(line: str, family: str = "RSA") -> int | None:
    """The key size named on this line, if any: RSA (where a size below the minimum is itself
    the finding), DSA and DH. Only a modulus size a key can have (registry._SIZES):
    `CKM_RSA_9796` is ISO/IEC 9796 padding, not a 9796-bit key (release 3d)."""
    if family == "DH" and "modp" in line.lower():
        # Row 310: an IKE proposal's `modp2048` is the MODP group's size in bits (Libreswan
        # ipsec.conf(5): "modp2048 (DH14)", "the very weak modp1024 (DH2)"; RFC 3526). A line
        # that offers several groups is as weak as the smallest it offers.
        offered = [int(n) for n in _MODP_GROUP.findall(line) if int(n) in registry._SIZES]
        if offered:
            return min(offered)
    if family == "DH":
        named = [int(next(g for g in m.groups() if g)) for m in _DH_NAMED_GROUP.finditer(line)]
        if named:
            return min(named)
    if family == "RSA" and "DKIM1" in line.upper():
        # Row 718: a DKIM key record's `p=` is the base64 SubjectPublicKeyInfo (RFC 6376 3.6.1),
        # possibly split into several quoted strings on the line.
        published = _DKIM_KEY.search(re.sub(r"[\"']\s+[\"']", "", line))
        if published:
            bits = _spki_rsa_bits(published.group(1))
            if bits:
                return bits
    if family == "RSA" and "CryptGenKey" in line:
        hexed = _CRYPTGENKEY_HEX.search(line)
        if hexed and int(hexed.group(1), 16) in registry._SIZES:
            return int(hexed.group(1), 16)
    # S2 (0.63.0): two calls on one line are as weak as the smaller key; the first one named
    # must not hide the other.
    sizes = []
    line = fold_sizes(line)
    for m in (_KEY_SIZE if family == "RSA" else _KEY_SIZE_GENERIC).finditer(line):
        if family == "RSA" and _digest_in_a_name(m, line):
            continue
        for group in m.groups():
            if group and group.isdecimal() and len(group) < 10 and int(group) in registry._SIZES:
                sizes.append(int(group))
                break
    return min(sizes, default=None)


# Row 434 (Daniel Stokes, paramiko 0e9ccb9): `SIGNED_RSA_512`, the fixture of an
# `rsa-sha2-512` signature, gave `key_size: 512`. In a name, a SHA-2 digest length after RSA is
# as likely the hash as the modulus; it is not read as a size when the name runs on before RSA
# (`SIGNED_RSA_512`, `ALG_RSA_512`) or the line names a SHA. `rsa:512` (openssl's key spec) and
# the size arguments (`bits=512`, `key_size=512`) are the key itself and still count.
_DIGEST_LENGTHS = {"256", "384", "512"}


def _digest_in_a_name(m: re.Match, line: str) -> bool:
    number = m.group("named") or m.group("named2")
    if number not in _DIGEST_LENGTHS or m.group("sep") == ":":
        return False
    before = line[m.start() - 1] if m.start() else ""
    return before == "_" or before.isalnum() or "sha" in line.lower()


# `ppk = ...` is a directive in a VPN configuration and an ordinary variable name in
# source code (a paramiko key), so it is matched in configuration files only.
PPK_CONFIG_ASSIGN = re.compile(r"(?<![A-Za-z])ppk[ \t]*=", re.IGNORECASE)

# PEM private key block header, embedded directly in an IaC file (e.g. a test key checked
# into a Terraform variable or a Kubernetes Secret manifest).
EMBEDDED_KEY_PATTERN = re.compile(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)?\s*PRIVATE KEY-----")


def _is_embedded_key(lines: list[str], index: int) -> bool:
    """Whether the PEM header on this line opens a key, or merely names one.

    `PEM_HEADER = "-----BEGIN RSA PRIVATE KEY-----"` is a parser's constant, and
    `placeholder="-----BEGIN RSA PRIVATE KEY-----..."` a hint in an input field (row 885):
    no key material. A key has its base64 after the header, on the same line (`\\n` escapes,
    a concatenation) or on the lines beneath; the header alone, whatever follows it, is a name.
    """
    match = EMBEDDED_KEY_PATTERN.search(lines[index])
    return bool(match) and key_body_follows(lines, index, match.end())


def _relative_parts(path: Path, root: Path) -> tuple[str, ...]:
    """`path.relative_to(root).parts`, without building a Path for every parent of `path`
    the way Python 3.12's relative_to does (a sixth of a curl scan; release D). Raises
    the same ValueError where `path` is not under `root`."""
    parts, prefix = path.parts, root.parts
    if parts[:len(prefix)] == prefix:
        return parts[len(prefix):]
    return path.relative_to(root).parts


def _relative_posix(path: Path, root: Path) -> str:
    """`path.relative_to(root).as_posix()`, by _relative_parts."""
    return "/".join(_relative_parts(path, root)) or "."


def display_path(rel: str) -> str:
    """A relative path that can always be printed and serialised.

    A file name that is not valid UTF-8 comes back from the filesystem with
    surrogate escapes; JSON and MCP serialisation reject those, which used to fail
    the whole scan. The bytes are kept visible as backslash escapes instead.
    """
    return os.fsencode(rel).decode("utf-8", "backslashreplace")


def _link_target(repo_path: Path, rel: str) -> str:
    """Where the link points, said without leaking a path outside the root."""
    try:
        resolved = (repo_path / rel).resolve(strict=False)
        inside = resolved.relative_to(repo_path.resolve(strict=False))
    except (OSError, ValueError, RuntimeError):
        return _OUTSIDE_ROOT
    return display_path(inside.as_posix())


_OUTSIDE_ROOT = "outside the scanned directory"

# Row 432: git records a symbolic link as an index entry of mode 120000 whose content is the
# target path. Checked out with core.symlinks=false (Windows' default) it is written as a small
# text file holding that path; read as a file it was a `.pem` claimed and not decoded, and the
# same commit's coverage differed between operating systems (certbot: 48 such entries).
_LINK_STUB = ("a symbolic link in git (index mode 120000) checked out as a text file holding "
              "its target, as git does with core.symlinks=false; counted as the link is")


def _folded_part(part: str, raw: dict[str, str], folded: dict[str, str]) -> str:
    """Row 749: a `path\0digest` part of the corpus digest with the CRLF-folded digest."""
    rel, _, value = part.partition("\0")
    return f"{rel}\0{folded[rel]}" if raw.get(rel) == value and rel in folded else part


def _git_link_stubs(repo_path: Path) -> set[str]:
    """Paths under repo_path that git records as links and that are regular files here."""
    from .coverage import _run_git
    try:
        out = _run_git(repo_path, "ls-files", "-s", "-z", "--", ".")
    except (OSError, subprocess.SubprocessError):
        return set()
    if out.returncode != 0 or "120000 " not in out.stdout:
        return set()
    stubs: set[str] = set()
    for entry in out.stdout.split("\0"):
        meta, _, name = entry.partition("\t")
        if meta.startswith("120000 ") and name:
            full = repo_path / name
            try:
                if not full.is_symlink() and full.is_file():
                    stubs.add(name)
            except OSError:
                continue
    return stubs


def _stub_target(repo_path: Path, rel: str) -> str:
    """The target the stub names, said as _link_target says a link's."""
    try:
        named = (repo_path / rel).read_bytes()[:4096].decode("utf-8").strip()
        resolved = ((repo_path / rel).parent / named).resolve(strict=False)
        inside = resolved.relative_to(repo_path.resolve(strict=False))
    except (OSError, ValueError, RuntimeError, UnicodeDecodeError):
        return _OUTSIDE_ROOT
    return display_path(inside.as_posix())


def _is_link(path: Path) -> bool:
    """A symlink, or a Windows junction, which is_symlink() does not report."""
    # On OSError the answer is False rather than True: lstat fails only when the
    # parent cannot be traversed, and then is_file() fails too, so the entry is
    # already reported as unreadable. Calling it a link instead would relabel a
    # permission problem as a policy decision and hide it.
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    junction = getattr(os.path, "isjunction", None)
    if junction is None:
        return False
    try:
        return bool(junction(path))
    except OSError:
        return False


def iter_repo_files(repo_path: Path, excluded_counter: dict[str, int] | None = None,
                    problems: list[tuple[str, str]] | None = None,
                    excluded_paths: dict[str, list[str]] | None = None):
    """Every file under the path, minus the vendored and generated directories.

    The exclusion is counted rather than silent. A directory name dropped here
    never reaches the denominator, so a filter that shapes the number and does
    not declare itself is the same defect this scanner exists to refuse -- and
    git will not tell you it happened, because build output is usually ignored
    and an ignored file leaves the tree reporting clean.

    What the walk cannot see is reported in ``problems`` as ("dir", path) for a
    directory it could not enter or list, and ("file", path) for an entry that is
    not a readable regular file (a broken link, a permission error on stat).

    Symlinks are not followed, and are reported as ("symlink", path) for a file
    and ("symlink_dir", path) for a directory. A link is a path out of the
    directory the caller named, and following one lets the scanned tree decide
    what this tool reads: an external audit of 0.9.0 found a link called
    linked.py returning the contents of a file next to the repository, presented
    as linked.py. The excerpt travels to an MCP client and into an exported CBOM,
    so that is the declared boundary failing rather than a cosmetic error.
    Before this, such directories vanished and the scan still said it had read
    every file. Only directory names exclude: a *file* called ``build`` is a file.
    """
    def rel(p: str) -> str:
        return display_path(Path(p).relative_to(repo_path).as_posix())

    def onerror(err: OSError) -> None:
        if problems is not None and err.filename:
            problems.append(("dir", rel(err.filename)))

    found: list[Path] = []
    found_posix: list[str] = []
    posix = os.name == "posix"
    # Row 507: a `vendor/` below the root and with no package manifest beside it is not what a
    # package manager vendors (U-Boot's tools/binman/test/vendor/ holds 35 test device trees),
    # and is read like any other directory.
    kept_vendor: set[tuple[str, ...]] = set()
    for dirpath, dirnames, filenames in os.walk(repo_path, onerror=onerror):
        dirnames.sort()
        dir_parts = Path(dirpath).relative_to(repo_path).parts
        at = next((i for i, part in enumerate(dir_parts) if part in EXCLUDED_DIRS
                   and not (part == "vendor" and dir_parts[:i + 1] in kept_vendor)), None)
        hit = None if at is None else dir_parts[at]
        if (hit is None and dir_parts and "vendor" in dirnames
                and not any(is_manifest(Path(name)) for name in filenames)):
            kept_vendor.add((*dir_parts, "vendor"))
        # os.walk already declines to descend into a linked directory; without this
        # it simply vanished, and the scan still said it had read every file.
        if hit is None:
            for name in list(dirnames):
                candidate = Path(dirpath) / name
                if _is_link(candidate):
                    if problems is not None:
                        problems.append(("symlink_dir", rel(str(candidate))))
                    dirnames.remove(name)
        for name in filenames:
            # Row 427: Go's vendor/modules.txt is the list of what was vendored, and the one
            # file of vendor/ that is read; the vendored code itself stays left out.
            if hit is not None and not (hit == "vendor" and name == "modules.txt"
                                        and dir_parts[-1] == "vendor"
                                        and sum(p in EXCLUDED_DIRS for p in dir_parts) == 1):
                if excluded_counter is not None:
                    excluded_counter[hit] = excluded_counter.get(hit, 0) + 1
                if excluded_paths is not None:
                    # Row 471: by the directory that removed it, from the tree's root.
                    root = display_path("/".join(dir_parts[:at + 1]))
                    excluded_paths.setdefault(root, []).append(
                        display_path("/".join((*dir_parts, name))))
                continue
            if posix:
                # One lstat of the path as a string answers both questions below where
                # there are no junctions (release 3c: the walk was two stats and three
                # Paths per file, 0.15 s of curl). A file that is not a link is its own
                # stat; one lstat cannot read is broken. Sockets, FIFOs and devices are
                # not files the tool reads.
                full = os.path.join(dirpath, name)
                try:
                    mode = os.lstat(full).st_mode
                except OSError:
                    if problems is not None:
                        problems.append(("file", rel(full)))
                    continue
                if stat.S_ISLNK(mode):
                    if problems is not None:
                        problems.append(("symlink", rel(full)))
                elif stat.S_ISREG(mode):
                    found_posix.append(full)
                continue
            path = Path(dirpath) / name
            if _is_link(path):
                # Not read, and named. A broken link is reported the same way: it
                # is still a link, and its target is still outside this tool's say.
                if problems is not None:
                    problems.append(("symlink", rel(str(path))))
                continue
            try:
                regular = path.is_file()
                # A file a checkout or an archive named `con.py` or `nul.py` opens the device on
                # Windows: it is in the folder and cannot be read (B1 M9).
                broken = not regular and (path.is_symlink() or not path.exists()
                                          or path.is_char_device())
            except OSError:
                # Listed but not stat-able: a directory that can be read but not entered.
                regular, broken = False, True
            if not regular:
                # Sockets, FIFOs and devices are not files the tool reads; a broken or
                # unreachable entry is a file it could not read, and says so.
                if broken and problems is not None:
                    problems.append(("file", rel(str(path))))
                continue
            found.append(path)
    if posix:
        # In the order sorted(Paths) gives: a POSIX Path compares its string's parts.
        yield from [Path(p) for p in sorted(found_posix, key=lambda p: p.split("/"))]
        return
    yield from sorted(found)


def is_ci_config_file(path: Path, repo_path: Path) -> bool:
    return is_ci_config_path(_relative_posix(path, repo_path))


def is_ci_config_path(rel: str) -> bool:
    """The same rule by the path relative to the root (row 726: what a signing step is said to be
    in -- a pipeline, or a script)."""
    suffix = posixpath.splitext(rel)[1].lower()
    if rel.startswith((".github/workflows/", ".circleci/")) and suffix in {".yml", ".yaml"}:
        return True
    return posixpath.basename(rel) in CI_CONFIG_FILENAMES


# Row 528, decided 17.11: the one new file type of the blind-spot audit is a dotenv file
# (`.env`, `.env.production`, `.env.local`), for the private key it can hold; read as
# configuration, so its `KEY=VALUE` lines are read by the same rules as a .properties line.
DOTENV_NAME = re.compile(r"^\.env(?:\.[\w.-]+)?$")


# Row 634: the system-wide crypto policy of Fedora/RHEL and their kin (crypto-policies(7), FILES):
# `config` "containing the name of the active crypto-policy", the back-end configurations
# (`back-ends/*.config`, `local.d/*.config`), and the policy definitions ("Full policy definition
# files have suffix `.pol`, subpolicy files have suffix `.pmod`"). Only under a `crypto-policies`
# directory: a `.pol` elsewhere is a Windows registry policy, binary.
CRYPTO_POLICIES_DIR = "crypto-policies"


def is_crypto_policies_file(path: Path) -> bool:
    if CRYPTO_POLICIES_DIR not in path.parts[:-1]:
        return False
    suffix = pathname.suffix(path).lower()
    return ((path.name == "config" and path.parent.name == CRYPTO_POLICIES_DIR)
            or suffix in (".pol", ".pmod")
            or (suffix == ".config" and path.parent.name in ("back-ends", "local.d")))


def crypto_policy_name(lines: list[str]) -> list[dict[str, Any]]:
    """The active policy `config` names (`DEFAULT:PQ`: the policy DEFAULT with the subpolicy PQ),
    as written. What it allows is in its definition; no family is claimed from a name."""
    for number, line in enumerate(lines, 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        policy, *subs = text.split(":")
        return [{"line": number, "protocol": "tls", "version": None,
                 "basis": "system_crypto_policy", "policy": policy, "subpolicies": subs,
                 "deprecated": False, "excerpt": text[:200],
                 "description": ("the system-wide crypto policy (crypto-policies(7)), named in "
                                 "`policy` and `subpolicies`: what it allows is in its definition "
                                 "(.pol, .pmod), read where the tree has it; no family is "
                                 "claimed from the name")}]
    return []


def is_config_file(path: Path) -> bool:
    """A configuration file, by extension or by one of the extensionless names."""
    return (pathname.suffix(path).lower() in CONFIG_EXTENSIONS or path.name in CONFIG_FILENAMES
            or is_crypto_policies_file(path)
            or bool(DOTENV_NAME.match(path.name))
            or bool(CONFIG_FILENAME_PATTERN.match(path.name))
            or (not pathname.suffix(path) and path.parent.name in CONFIG_DIRECTORIES)
            or bool(DOTNET_CONFIG_NAME.match(path.name)))


# Returned when the platform cannot open relative to a directory descriptor, to
# tell "this machine cannot do the chained open" apart from "the chained open
# refused". Falling back on a refusal would re-open the very path that was
# rejected, through the parent that was just swapped -- which is how the first
# version of this guard let an external file in while looking like it worked.
_NO_DIRFD = object()


def _read_within(root: Path, path: Path) -> bytes | None | object:
    """Read a file, refusing to leave `root` by any component of the path.

    `O_NOFOLLOW` on the final component closes the common window; it does not
    close the one an independent analysis used, which replaced a PARENT directory
    with a link after the walk and got content from outside the tree. Each
    component is opened relative to the one before it, with the link check applied
    at every step, so a directory swapped after the walk fails the open instead of
    redirecting it.

    Linux and the other platforms that carry `dir_fd`. Where the interpreter has no
    `dir_fd` support -- Windows -- this falls back to a plain open, after which the
    handle is asked where it ended up (`_opened_within`) and refused outside the root.
    """
    if not (os.open in os.supports_dir_fd and getattr(os, "O_NOFOLLOW", 0)):
        return _NO_DIRFD
    # The walk built `path` from `root`, so its components below the root are the walk's
    # own, and each is opened below without following a link. Resolving the path first
    # (two realpath walks per file, a tenth of a curl scan) only changed which file a
    # link swapped in after the walk led to; now such a link is refused like any other
    # (release 3c). A path not plainly beneath the root is resolved as before.
    lexical = path.parts[len(root.parts):]
    if path.parts[:len(root.parts)] != root.parts or ".." in lexical:
        try:
            lexical = _relative_parts(path.resolve(), root.resolve())
        except (OSError, ValueError):
            return None
    parts = lexical
    if not parts:
        return None
    flags = os.O_RDONLY | os.O_NOFOLLOW
    opened: list[int] = []
    try:
        current = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        opened.append(current)
        for name in parts[:-1]:
            nxt = os.open(name, flags | getattr(os, "O_DIRECTORY", 0), dir_fd=current)
            opened.append(nxt)
            current = nxt
        descriptor = os.open(parts[-1], flags, dir_fd=current)
    except OSError:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
        return None
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            return handle.read()
    except OSError:
        return None
    finally:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_file(path: Path, root: Path | None = None) -> tuple[bytes, list[str]] | None:
    """The file's bytes and its lines, read once (_read_bytes), or None when it could not be read."""
    raw = _read_bytes(path, root)
    return None if raw is None else (raw, _decode(raw))


def _read_bytes(path: Path, root: Path | None = None) -> bytes | None:
    """The file's bytes, read once, or None when it could not be read.

    One snapshot, two uses. The text scan, the binary parsers and the corpus digest
    all have to describe the same read: taking the bytes twice let a file change
    between them, and digesting the decoded text rather than the bytes let two
    different files agree. An external retest of 0.11.0 found both -- two DER blobs
    differing in one byte, one detected as RSA and one not, sharing a digest.

    The open refuses to follow a link at the final component (`O_NOFOLLOW`). The
    check that a path is a link happens while walking the tree, and the read comes
    after it; between the two, the entry can be replaced with a link to somewhere
    outside the root, which the same retest demonstrated. Opening without following
    closes that window.

    It does not close all of it: a PARENT directory swapped for a link after the
    walk is still followed, because each component would have to be opened relative
    to the last. That is stated here rather than implied away -- the tool says what
    it does not cover.
    """
    if root is not None:
        raw = _read_within(root, path)
        if raw is _NO_DIRFD:
            pass  # no dir_fd on this platform: the single-component read below
        elif raw is None:
            return None  # the chained open refused. It does not get a second try.
        else:
            return raw
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    if root is not None and os.name == "nt" and not _opened_within(descriptor, root):
        os.close(descriptor)
        return None  # a link swapped in after the walk led outside the root (row 150)
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            raw = handle.read()
    except OSError:
        return None
    return raw


def _opened_within(descriptor: int, root: Path) -> bool:
    """Windows: whether the file actually opened lies under `root`.

    Windows has neither `O_NOFOLLOW` nor `dir_fd`, so the open follows a link at any
    component, the last or a parent swapped after the walk. Asking the handle where it
    ended up (GetFinalPathNameByHandleW) after the open answers both, with no window
    between the check and the read: the bytes read are the handle's.
    """
    import ctypes
    import msvcrt
    buf = ctypes.create_unicode_buffer(32768)
    get_final = ctypes.windll.kernel32.GetFinalPathNameByHandleW
    n = get_final(msvcrt.get_osfhandle(descriptor), buf, len(buf), 0)
    if not 0 < n < len(buf):
        return False
    final = buf.value
    if final.startswith("\\\\?\\UNC\\"):
        final = "\\\\" + final[8:]
    elif final.startswith("\\\\?\\"):
        final = final[4:]
    final = os.path.normcase(final)
    base = os.path.normcase(os.path.realpath(root)).rstrip("\\")
    return final == base or final.startswith(base + "\\")


def _decode(raw: bytes) -> list[str]:
    """Bytes to lines, with the encodings a repository actually contains (decode_text)."""
    return decode_text(raw).splitlines()


def _read_lines(path: Path) -> list[str] | None:
    """Lines of the file, or None when it could not be read.

    None is not an empty file. A file the scanner cannot open -- no permission, an I/O
    error, a path it lacks the rights for -- yields no findings, and returning [] here
    would make that indistinguishable from a file that WAS read and is clean. scan_repo
    reports those paths separately, so a failed check cannot read as a pass.
    """
    read = _read_file(path)
    return None if read is None else read[1]


def is_iac_file(path: Path, repo_path: Path, lines: list[str] | None = None) -> bool:
    if pathname.suffix(path).lower() in IAC_EXTENSIONS:
        return True
    if pathname.suffix(path).lower() in {".yaml", ".yml"}:
        # Content-sniff for a Kubernetes manifest shape rather than trusting the extension
        # alone -- most .yaml files in a repo are not IaC.
        lines = (_read_lines(path) or []) if lines is None else lines
        has_api_version = any(re.match(r"^apiVersion:\s*\S+", line) for line in lines)
        has_kind = any(re.match(r"^kind:\s*\S+", line) for line in lines)
        return has_api_version and has_kind
    return False


# A cipher suite names what it excludes as well as what it allows: an OpenSSL
# cipher string writes "!3DES !MD5 !RC4". Reporting those as usage does not pad
# the answer, it inverts it -- the one configuration that took the trouble to ban
# a primitive gets recorded as using it. Found in Certbot's Apache fixtures,
# where eight of nine DES findings were the string "!3DES".
#
# This applies to CONFIGURATION ONLY. In C, "!" is logical negation, and applying
# the rule to source deleted 190 real findings in OpenSSL alone -- if (!MD5_Init(&c)),
# if (!EC_POINT_set_affine_coordinates(...)), if (!ml_kem_has(key, selection)).
# A rule that hides real cryptography is the same failure as one that invents it.
def _is_excluded(line: str, start: int) -> bool:
    """True when the match is an exclusion in a cipher list, not a use of it."""
    i = start - 1
    # Step back over a leading digit, so "!3DES" is judged from the "!" and not
    # from the "3" that the DES pattern happens to start on.
    while i >= 0 and line[i].isdigit():
        i -= 1
    return i >= 0 and line[i] == "!"


def _struck_out(line: str, start: int) -> bool:
    """Row 961: the cipher-string entry at `start` is struck out -- `!MD5`, or `-3DES` opening an
    entry (`ALL:-RSA`). A shell default, `${T:-ed25519}`, is the value, not a removal."""
    i = start - 1
    while i >= 0 and line[i].isdigit():
        i -= 1
    if i < 0:
        return False
    if line[i] == "!":
        return True
    return (line[i] == "-" and (i == 0 or line[i - 1] in ":,; \t\"'")
            and not re.search(r"\$\{\w*:$", line[:i]))


# A long hexadecimal or base64 blob can spell an algorithm name by accident: a NIST
# test vector in OpenSSH contains "ed448" inside the message bytes. A match that
# starts inside such a run is an accident of the alphabet, not a use.
_BLOB = re.compile(r"(?:[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{40,}={0,2})")

# The lines of a file any rule could match, in one search of the file (release D; see
# linegate.py), are LINE_GATE's: it is built below _HYBRID_NAME, whose names it is given.


def _blob_spans(line: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _BLOB.finditer(line)]


def _in_blob(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


# Row 1048: `github.com/x448/float16` is a floating-point library of a user called x448. Who owns a
# module, and where it is served from, are names chosen by people, not algorithms; the module's own
# name and the packages in it are read (`github.com/cloudflare/circl/dh/x448`, `@noble/ed25519`,
# `github.com/someone/ed25519`). Group 1 is the owner, one pattern per place that names one:
_OWNER_NAMES = (
    # a code host's or a registry's OWNER/REPO: Go module paths, Cargo and pip git URLs, plain URLs
    # (`git@github.com:owner/repo` too), GHCR, Quay, Docker Hub and gopkg.in's `user/pkg.v3`
    re.compile(r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|gitee\.com|git\.sr\.ht|"
               r"raw\.githubusercontent\.com|codeload\.github\.com|api\.github\.com/repos|jitpack\.io|"
               r"gopkg\.in|ghcr\.io|quay\.io|docker\.io|hub\.docker\.com/r)[/:]~?([\w.-]+)/", re.IGNORECASE),
    # the host of a URL, and `owner.github.io`
    re.compile(r"\b[a-z][a-z0-9+.-]*://(?:[^/\s\"'@]*@)?([\w.-]+)", re.IGNORECASE),
    re.compile(r"([\w-]+)\.(?:github|gitlab)\.io\b", re.IGNORECASE),
    # npm: "The name can optionally be scoped", `@scope/name` (docs.npmjs.com/cli/using-npm/scope)
    re.compile(r"(?<![\w.])@([\w.-]+)/(?=[\w.-])"),
    # GitHub Actions: `uses: {owner}/{repo}/{path}@{ref}` (workflow syntax, jobs.<id>.steps[*].uses)
    re.compile(r"\buses:\s*[\"']?(?:docker://)?([\w.-]+)/"),
    # Maven and Gradle: the groupId "is generally unique amongst an organization or a project"
    # (maven.apache.org/pom.html); `group:artifact:version`; sbt `"group" % "artifact"`
    re.compile(r"<groupId>([^<]*)</groupId>"),
    re.compile(r"[\"']((?:[\w-]+\.)+[\w-]+):[A-Za-z][\w.-]*:[\w.${}+-]+[\"'@:]"),
    re.compile(r"\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath|kapt|"
               r"annotationProcessor)\b\s*\(?\s*[\"']([\w.-]+):"),
    re.compile(r"[\"']([\w-]+(?:\.[\w-]+)+)[\"']\s*%%?%?\s*[\"']"),
    re.compile(r"\bgroup\s*[:=]\s*[\"']([\w.-]+)[\"']\s*,\s*(?:name|module)\b"),
    # container images `[HOST[:PORT]/]NAMESPACE/REPOSITORY[:TAG]` (docs.docker.com/reference/cli/
    # docker/image/tag): every part before the repository
    re.compile(r"(?:^\s*FROM\s+(?:--platform=\S+\s+)?|\bimage:\s*[\"']?|\bdocker\s+pull\s+)"
               r"((?:[\w.-]+(?::\d+)?/)*[\w.-]+(?::\d+)?)/[\w.-]+", re.IGNORECASE),
)


# Asked once per match, and a cipher list holds a thousand: the line is searched once, and kept by
# the string object itself, as _LINE_FACTS is. One pattern's matches do not overlap, so of its
# names only the last to start at or before the match can hold it.
_OWNERS_ON_LINE: list[Any] = [None, []]


def _names_an_owner(line: str, start: int, end: int) -> bool:
    """The match is only (a part of) the name of an owner, a namespace or a host."""
    if _OWNERS_ON_LINE[0] is not line:
        found = [[m.span(1) for m in pattern.finditer(line)] for pattern in _OWNER_NAMES]
        _OWNERS_ON_LINE[:] = line, [([s for s, _ in spans], spans) for spans in found if spans]
    for starts, spans in _OWNERS_ON_LINE[1]:
        at = bisect.bisect_right(starts, start) - 1
        if at >= 0 and end <= spans[at][1]:
            return True
    return False


def _masked(line: str, spans: list[tuple[int, int]]) -> str:
    """The line with the inside of each blob blanked, for searching only.

    A match that starts inside a blob is thrown away anyway, but searching through the
    blob first cost time that grows with the square of its length: a pattern that opens
    with `\\w*` walks to the end of the run from every position in it. One ML-DSA test
    vector line of 9,272 hex digits took 2.8 s for the 48 patterns, and BoringSSL has
    12,921 lines over 2,000 characters -- the scan never finished (2026-09-28). The first
    and last character stay, so a look-behind at the edge of a blob sees what it saw
    before; positions do not move, so every offset still points into the real line.
    """
    if not spans:
        return line
    chars = list(line)
    for start, end in spans:
        for i in range(start + 1, end - 1):
            chars[i] = " "
    return "".join(chars)


# What kind of evidence a line is. Asked for by an external audit and by a
# measured precision gap: a bare word in a comment and a real call site looked
# alike, and the same algorithm was reported twice -- once where its module is
# imported and once where it is called. A rival strips comments before matching;
# this scanner keeps them and says what they are, which is more information
# rather than less, provided the report says which is which.
# `#` opens a comment in shell, Python, Ruby, YAML and most configuration, and
# opens a preprocessor directive in C. `#define SSH_HOSTKEY_ALGS "ssh-ed25519"`
# is code, and calling it a comment hid a real finding -- caught by the suite
# rather than by reasoning about it.
_C_DIRECTIVE = re.compile(
    r"^\s*#\s*(?:define|include|if|ifdef|ifndef|elif|else|endif|pragma|undef|error|line)\b")
_COMMENT_LINE = re.compile(
    r"^\s*(?:#|//|--(?!\s*\w+\s*=)|;|/\*|\*(?!/)|<!--|\.\.\s|%|\bREM\b)", re.IGNORECASE)
_IMPORT_LINE = re.compile(
    r"^\s*(?:import\b|from\s+\S+\s+import\b|#\s*include\b|use\s+\S+;|require\s*\(|"
    r"using\s+\S+;|package\s+\S+;|\s*\"[\w./-]+\"\s*$)")
_CALL_SHAPE = re.compile(r"\w\s*\(")
_JS_FUNCTION_DEFINITION = re.compile(
    r"(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*[\w$]+\s*[<(]")


# Which comment markers a file actually uses. Applying all of them everywhere is
# how `;` in C or `#` in a preprocessor line becomes a comment that is not there,
# so an unknown extension gets no mid-line comment detection at all and keeps the
# older whole-line behaviour.
_SLASH_COMMENT_EXT = {
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".java", ".js",
    ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".swift", ".kt",
    ".kts", ".scala", ".sc", ".php", ".m", ".mm", ".groovy", ".dart", ".proto",
    ".json5", ".fs", ".fsx",
    # Row 498: device tree source (dtc) takes C comments.
    ".its", ".dts", ".dtsi", ".dtso",
    # Rows 562-566: Solidity takes `//`, `/* */` and NatSpec `/** */` comments. Until 0.54.0 its
    # comments were read as code: OpenZeppelin's P-256 was seen only in its NatSpec.
    ".sol",
    # Row 590: circom takes C comments.
    ".circom",
}
_HASH_COMMENT_EXT = {
    ".py", ".rb", ".rake", ".sh", ".bash", ".zsh", ".pl", ".pm", ".ps1", ".psm1", ".vy",
    ".yaml", ".yml", ".toml", ".conf", ".cnf", ".cfg", ".ini", ".properties",
    ".tf", ".tfvars", ".r", ".cmake", ".mk", ".t", ".env", ".gitignore",
}
_DASH_COMMENT_EXT = {".sql", ".lua", ".hs", ".adb", ".ads"}
# Languages whose triple-quoted strings are used as documentation. A docstring
# is a string to the interpreter and a comment to every reader, and an
# independent comparison counted an example call inside one as a use. Treated
# as a comment here for the same reason `#` is: nothing in it runs.
_DOCSTRING_EXT = {".py", ".pyi", ".vy"}  # Vyper's docstrings are Python's (row 567)
_TRIPLE = ('"""', "'''")


def _docstring_spans(line: str, inside: str) -> tuple[list[tuple[int, int]], str]:
    """Triple-quoted regions on this line, and which delimiter is still open.

    A value's triple-quoted string (`KEY = b\"\"\"`) is code, not documentation; it is
    carried as "v" + its delimiter (release 3e), so that its closing delimiter, alone on
    its line, is not read as a docstring's opener -- which swapped code and comment for
    the rest of the file (mitmproxy certs.py)."""
    # Almost every line has no triple quote in it. Asking that once is a string
    # search; asking it per character through a generator cost 13% of a scan.
    if not inside and (chr(34) * 3) not in line and (chr(39) * 3) not in line:
        return [], ""
    spans: list[tuple[int, int]] = []
    i, n = 0, len(line)
    if inside.startswith("v"):
        end = line.find(inside[1:])
        if end == -1:
            return [], inside
        i = end + 3
    elif inside:
        end = line.find(inside)
        if end == -1:
            return [(0, n)], inside
        spans.append((0, end + 3))
        i = end + 3
    while i < n:
        opener = next((q for q in _TRIPLE if line.startswith(q, i)), "")
        if not opener:
            i += 1
            continue
        # A docstring opens a statement. `KEY = """-----BEGIN RSA PRIVATE
        # KEY-----` opens a value, and a private key pasted into one is
        # exactly what this scanner is for. Anything before the delimiter
        # other than indentation means this is a string, not documentation.
        if line[:i].strip():
            end = line.find(opener, i + 3)
            if end == -1:
                return spans, "v" + opener
            i = end + 3
            continue
        end = line.find(opener, i + 3)
        if end == -1:
            spans.append((i, n))
            return spans, opener
        spans.append((i, end + 3))
        i = end + 3
    return spans, ""


# The characters _comment_spans stops at: outside a string a quote or one of the markers
# (by which markers the language uses), inside one its closing quote or a backslash.
_OUTSIDE_QUOTES = {
    (slash, hash_, dash): re.compile("[\"'" + "/" * slash + "#" * hash_ + "\\-" * dash + "]")
    for slash in (False, True) for hash_ in (False, True) for dash in (False, True)}
_IN_DOUBLE = re.compile(r'[\\"]')
_IN_SINGLE = re.compile(r"[\\']")


# Visual Basic's comment symbol `'` "tells the Visual Basic compiler to ignore the text
# following it", and "Comments can follow a statement on the same line" (Learn, Comments in
# Code); outside a string only ("" is a quote inside one). In a batch file "If a line begins
# with a colon, it's treated as a label and any commands on that line are ignored" (Learn,
# goto) -- which is why `::` serves as a comment; REM is matched by _COMMENT_LINE. Batch
# 0.42.0, the comment limits of rows 308 and 388.
_APOSTROPHE_COMMENT_EXT = {".vb"}
_BATCH_EXT = {".bat", ".cmd"}
_BATCH_LABEL_COMMENT = re.compile(r"^\s*:")


def _vb_comment_spans(line: str) -> list[tuple[int, int]]:
    in_string = False
    for i, char in enumerate(line):
        if char == '"':
            in_string = not in_string
        elif char == "'" and not in_string:
            return [(i, len(line))]
    return []


def _comment_spans(line: str, ext: str, inside_block: bool) -> tuple[list[tuple[int, int]], bool]:
    """Where the comments are on this line, and whether the next line continues one.

    Deciding comment-or-code for a whole line is what made `marker = "/*"` in
    Python silence every call beneath it, and made the text of
    `x = 1  # rsa.generate_private_key(...)` count as a use. Both were found by an
    external retest of 0.11.0. A quote-aware walk fixes both directions at once:
    a marker inside a string opens nothing, and a match after a marker is comment
    text rather than code.

    String contents stay code on purpose. A cipher suite or an algorithm name in a
    string literal is usually the configuration itself, and calling it a comment
    would lose the very lines a configuration scan is for.
    """
    if ext in _APOSTROPHE_COMMENT_EXT:
        return _vb_comment_spans(line), False
    if ext in _BATCH_EXT:
        return ([(0, len(line))] if _BATCH_LABEL_COMMENT.match(line) else []), False
    slash, hash_, dash = ext in _SLASH_COMMENT_EXT, ext in _HASH_COMMENT_EXT, ext in _DASH_COMMENT_EXT
    spans: list[tuple[int, int]] = []
    n, i, quote = len(line), 0, ""
    if inside_block:
        end = line.find("*/")
        if end == -1:
            return [(0, n)], True
        spans.append((0, end + 2))
        i = end + 2
    # Only a marker the file's language uses can open a comment: a line holding none of
    # them has no other span, whatever its quotes (release 3c; the walk below is the
    # same, jumping from one character that matters to the next).
    if not ((slash and "/" in line) or (hash_ and "#" in line) or (dash and "-" in line)):
        return spans, False
    outside = _OUTSIDE_QUOTES[(slash, hash_, dash)]
    while i < n:
        if quote:
            m = (_IN_DOUBLE if quote == '"' else _IN_SINGLE).search(line, i)
            if m is None:
                break
            i = m.start()
            if line[i] == "\\":
                i += 2
                continue
            quote = ""
            i += 1
            continue
        m = outside.search(line, i)
        if m is None:
            break
        i = m.start()
        c = line[i]
        if c in "\"'":
            quote = c
            i += 1
            continue
        if slash and line.startswith("//", i):
            spans.append((i, n))
            return spans, False
        if slash and line.startswith("/*", i):
            end = line.find("*/", i + 2)
            if end == -1:
                spans.append((i, n))
                return spans, True
            spans.append((i, end + 2))
            i = end + 2
            continue
        if hash_ and c == "#":
            spans.append((i, n))
            return spans, False
        if dash and line.startswith("--", i):
            spans.append((i, n))
            return spans, False
        i += 1
    return spans, False


def _lines_in_prose(lines: list[str], ext: str) -> set[int]:
    """Batch 0.61.0: the numbers of the lines that begin inside a docstring or a block comment,
    by the same walk the source rows use (`_comment_spans`, `_docstring_spans`; a value's
    triple-quoted string stays code). The per-line setting rules of `_read_one` refuse a line
    that starts with a comment marker; a docstring line or a block-comment line without a `*`
    is the same prose and was read as the setting it quotes."""
    doc, slash = ext in _DOCSTRING_EXT, ext in _SLASH_COMMENT_EXT
    out: set[int] = set()
    if not (doc or slash):
        return out
    inside_block, inside_doc = False, ""
    told = _told(lines, ext) if slash else lines
    for number, line in enumerate(lines, 1):
        spans: list[tuple[int, int]] = []
        if slash and (inside_block or "/*" in told[number - 1]):
            found, inside_block = _comment_spans(told[number - 1], ext, inside_block)
            spans += found
        if doc and (inside_doc or '"""' in line or "'''" in line):
            found, inside_doc = _docstring_spans(line, inside_doc)
            spans += found
        if spans and line.strip() and _in_spans(len(line) - len(line.lstrip()), spans):
            out.add(number)
    return out


# Rows 1136, 1137: a line that starts with `/*` or `*` is not always a comment.
_POINTER_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm", ".cs", ".go", ".rs"}
_SHELL_EXT = {".sh", ".bash", ".zsh"}
_NESTED_COMMENT_EXT = {".rs", ".swift", ".kt", ".kts", ".scala", ".sc", ".dart"}
# An assignment through a pointer: `*out =`, `**out =`, `*(out) =`, `*out, _ =`, `*flags |=`. No space after
# the star: ` * name = value` is how a line of a block comment looks.
_THROUGH_A_POINTER = re.compile(
    r"""\s*\*+(?:[A-Za-z_]|\(\s*[*A-Za-z_(])(?:[^=;"'!<>]|[!<>]+[^=!<>;"'])*(?:<<|>>)?=(?:[^=]|$)""")
# The default branch of a shell `case`, `*) command ;;`, and that of any absolute path, `/*)`.
_SHELL_CASE = re.compile(r"\s*(/?\*+)\)")
_COMMENT_MARKERS = ("#", ";", "//", "--", "/*", "*")
_IN_QUOTES = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _opened(lines: list[str], ext: str) -> list[str]:
    """The lines as the rules that look at a line's first characters may read them: a block comment that closes
    before code on its line is blanked (on the lines above too, where it opens there), and so is the star of an
    assignment through a pointer, or of a shell's `*)`. `lines` itself where there is none. Every other comment
    stays as written."""
    if ext in _SHELL_EXT:
        cases = [(i, m) for i, line in enumerate(lines) if "*)" in line and (m := _SHELL_CASE.match(line))]
        if not cases:
            return lines
        out = list(lines)
        for i, m in cases:
            out[i] = " " * m.end(1) + lines[i][m.end(1):]
        return out
    told = _told(lines, ext)
    changed: list[str] | None = None
    if told is not lines:               # a literal of several lines that closes here and began with a marker: `#"""; f()`
        for i, (line, of) in enumerate(zip(lines, told)):
            code = of.lstrip()
            at = len(line) - len(line.lstrip())
            if line != of and code and line[at:at + 1] != of[at:at + 1] and line.startswith(_COMMENT_MARKERS, at) \
                    and not line.startswith("-----END ", at):           # the end of a PEM block is read as it stands
                changed = changed or list(lines)
                changed[i] = " " * (len(of) - len(code) - 1) + "0" + code       # the literal is a value: `0; f()`
    if ext not in _SLASH_COMMENT_EXT:
        return changed or lines
    inside, deep, opens = False, 0, (0, 0)
    pointers, nests = ext in _POINTER_EXT, ext in _NESTED_COMMENT_EXT
    for i, (line, told) in enumerate(zip(lines, told)):
        if not inside and "/*" not in told:
            if nests and deep and "*/" in told:
                deep = max(0, deep - told.count("*/"))
            elif not deep and pointers and "=" in line and line.lstrip()[:1] == "*" and _THROUGH_A_POINTER.match(line):
                changed = changed or list(lines)
                changed[i] = _without_stars(line)
            continue
        if inside and "*/" not in told and not (nests and "/*" in told):
            continue
        was = inside
        spans, inside = _comment_spans(told, ext, inside)
        code = _code_only(told, spans)
        if nests:
            deep += sum(told.count("/*", s, e) for s, e in spans if not told.startswith("//", s)) \
                - sum(1 for s, _ in spans[1 if was else 0:] if told.startswith("/*", s))
        at = 0
        for start, end in spans:
            if line[at:start].strip():
                break
            at = end
        rest = line[at:]
        if not deep and code.strip() and (at or pointers) and "*/" not in _IN_QUOTES.sub("", code):
            new = " " * at + rest
            if pointers and _THROUGH_A_POINTER.match(new):
                new = _without_stars(new)
            if new != line:
                changed = changed or list(lines)
                if was and at:
                    first, pos = opens
                    changed[first] = changed[first][:pos] + " " * (len(changed[first]) - pos)
                    for k in range(first + 1, i):
                        changed[k] = ""
                changed[i] = new
        if nests and deep:
            deep = max(0, deep - code.count("*/"))
        if inside and not (was and len(spans) == 1 and spans[0] == (0, len(line))):
            opens = (i, spans[-1][0])
    return lines if changed is None else changed


def _excerpt_is_comment(path: str, excerpt: str) -> bool:
    """Whether a row's line opens with a comment marker and is one (rows 1136, 1137). Of a line whose comment
    opened above it, `*/ code` and ` * why */ code`, the part behind is code."""
    end = excerpt.find("*/") if excerpt.startswith("*") else -1
    if end >= 0 and "/*" not in excerpt[:end]:
        excerpt = "/*" + excerpt
    return _opened([excerpt], pathname.suffix(path).lower())[0].lstrip().startswith(_COMMENT_MARKERS)


def _with_opened(read: Any, line: str, opened: str) -> list[Any]:
    """What `read` finds on the line as written, and then what it finds only on the line as opened."""
    found = read(line)
    return found if opened is line else found + [x for x in read(opened) if x not in found]


def _without_stars(line: str) -> str:
    at = len(line) - len(line.lstrip())
    end = at + len(line[at:]) - len(line[at:].lstrip("*"))
    return line[:at] + " " * (end - at) + line[end:]


def _own_excerpts(rows: list[dict[str, Any]], opened: list[str], lines: list[str]) -> list[dict[str, Any]]:
    """The rows read from `opened`, with the line as the file has it."""
    if opened is not lines:
        for row in rows:
            n = row.get("line")
            if isinstance(n, int) and 0 < n <= len(lines) and row.get("excerpt") == opened[n - 1].strip()[:200]:
                row["excerpt"] = lines[n - 1].strip()[:200]
    return rows


def _in_spans(position: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= position < end for start, end in spans)


def _code_only(line: str, spans: list[tuple[int, int]]) -> str:
    """The line with its comments blanked out, so a search cannot read them.

    Blanked rather than removed: positions have to keep meaning for the caller.
    """
    if not spans:
        return line
    chars = list(line)
    for start, end in spans:
        for i in range(start, min(end, len(chars))):
            chars[i] = " "
    return "".join(chars)


# A sentence in a string is read the way a comment is: `"supports Ed25519 and ML-KEM"` is
# help text, not a configuration, and it was a finding (ZA-OPRAVYANE row 132). A string is
# a sentence when it has three or more words, two of them lower-case words, and one of them
# a word only prose uses. "openssl genrsa -out key.pem 2048" has no such word and stays code.
_STRING_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"|' r"'(?:[^'\\\n]|\\.)*'")
_PROSE_WORDS = {"a", "an", "the", "and", "or", "is", "are", "was", "were", "be", "not",
                "of", "for", "with", "from", "to", "in", "on", "by", "this", "that", "it",
                "supports", "support", "uses", "use", "using", "vs"}


def _go_raw_spans(line: str, inside: bool,
                  in_block: bool) -> tuple[list[tuple[int, int]], bool]:
    """The parts of a Go line inside a raw string (`...`, which may span lines and has no
    escapes), and whether one is still open at the end. Backticks in a "..." or '...'
    literal or in a comment open nothing. `in_block`: the line starts in a /* comment."""
    spans: list[tuple[int, int]] = []
    i, n = 0, len(line)
    if inside:
        j = line.find("`")
        if j < 0:
            return [(0, n)], True
        spans.append((0, j + 1))
        i = j + 1
    elif in_block:
        j = line.find("*/")
        if j < 0:
            return [], False
        i = j + 2
    while i < n:
        c = line[i]
        if c == "`":
            j = line.find("`", i + 1)
            if j < 0:
                spans.append((i, n))
                return spans, True
            spans.append((i, j + 1))
            i = j + 1
        elif c in "\"'":
            m = _STRING_LITERAL.match(line, i)
            i = m.end() if m else i + 1
        elif line.startswith("//", i):
            break
        elif line.startswith("/*", i):
            j = line.find("*/", i + 2)
            if j < 0:
                break
            i = j + 2
        else:
            i += 1
    return spans, False


# Row 423: a string handed to a log or print call is text whatever its words -- `log::info!(
# "Ed25519 key expires soon")`, ``console.info(`ECDSA ... ${t}`)`` were calls at high. The call
# names the logger; the strings after it on the line, template literals included, are what it
# prints. `fmt.Sprintf` builds a string that may be used, so it is not one of them.
_LOG_CALL = re.compile(
    r"(?<![\w.$])(?:log|logger|logging|LOG|LOGGER|Log|Logger|console|tracing|slog|klog|glog|"
    r"self\.log(?:ger)?|this\.log(?:ger)?)\s*(?:\.|::|->)\s*\w+\s*!?\s*\(|"
    r"\$\w*[Ll]og\w*\s*->\s*\w+\s*\(|"
    r"(?<![\w.])(?:println|eprintln|print|eprint|info|warn|error|debug|trace|panic)!\s*\(|"
    r"(?<![\w.])fmt\.(?:Print|Println|Printf|Fprint|Fprintln|Fprintf|Errorf)\s*\(|"
    r"(?<![\w.])System\.(?:out|err)\.print\w*\s*\(|(?<![\w.])print\s*\(|"
    # Row 962: C's and the embedded SDKs' loggers -- hostap's wpa_printf, ESP-IDF's ESP_LOGE,
    # Zephyr's LOG_ERR, Linux's pr_err/dev_err, wolfSSL's WOLFSSL_MSG, strongSwan's DBG1 --
    # and an error's message: `raise ValueError("...")`, `throw new Error("...")`, Go's
    # errors.New and panic. sprintf/snprintf build a string that may be used: not here.
    r"(?<![\w.>$])(?:printf|fprintf|vprintf|vfprintf|dprintf|printk|puts|fputs|perror|syslog|"
    r"wpa_printf|wpa_msg\w*|wpa_dbg|ESP_(?:EARLY_|DRAM_)?LOG[EWIDV]|LOG_(?:ERR|WRN|INF|DBG)|"
    r"pr_(?:emerg|alert|crit|err|warn|warning|notice|info|debug|devel|cont)|"
    r"dev_(?:emerg|alert|crit|err|warn|notice|info|dbg)|WOLFSSL_MSG|WOLFSSL_ERROR_MSG|DBG[0-4]|"
    r"errors\.New|panic)\s*\(|"
    r"(?<![\w.])(?:raise|throw(?:\s+new)?)\s+[\w.]+\s*\(")
_TEMPLATE_LITERAL = re.compile(r"`[^`]*`")


def _logged_spans(code: str) -> list[tuple[int, int]]:
    """The string literals that are arguments of a log or print call on this line -- its own
    arguments, not those of a call nested in it: `console.log(generateKeyPairSync('rsa'))`
    still generates a key."""
    call = _LOG_CALL.search(code)
    if not call:
        return []
    literals = sorted(m.span() for pattern in (_STRING_LITERAL, _TEMPLATE_LITERAL)
                      for m in pattern.finditer(code, call.end()))
    out: list[tuple[int, int]] = []
    depth, at = 0, call.end()
    for start, end in literals:
        if start < at:
            continue  # inside a literal already taken
        between = code[at:start]
        depth += between.count("(") - between.count(")")
        if depth < 0:
            break
        if depth == 0:
            out.append((start, end))
        at = end
    return out


# Row 978: a string that is only the path of a key or certificate file names the family in the
# file's name; the code neither builds nor loads that key by the name (`String certPath =
# "config/certs/ca_ecdsa.pem";`, BF-CBOM's cert-path decoy). Source code only: a TLS or build
# setting that loads the file (rows 491, 501) is a configuration.
_KEY_FILE_PATH = re.compile(r"[\w.~/\\:+-]+\.(?:pem|crt|cer|der|key|p12|pfx|jks|pub|csr|p8|pk8)",
                            re.IGNORECASE)
FILE_NAME_IN_A_STRING = "file_name_in_a_string"


def _key_file_path_spans(code: str) -> list[tuple[int, int]]:
    "String literals on this line that are only a key or certificate file's path."
    return [(m.start(), m.end()) for m in _STRING_LITERAL.finditer(code)
            if _KEY_FILE_PATH.fullmatch(m.group(0)[1:-1])]


# Row 985: a YAML scalar that is prose -- a block scalar's text (`notes: >`) or a plain value that
# reads as a sentence -- names and does not use, as a sentence in a string literal does; never under
# a key that holds a script (`run: |` in a CI file is code).
_YAML_PROSE_KEY = re.compile(r"^(\s*)(?:-\s+)?([\w.-]+)\s*:(?:\s+|$)")
_YAML_BLOCK_OPENER = re.compile(r"^[>|][-+]?\d*\s*(?:#.*)?$")
_YAML_SCRIPT_KEYS = frozenset({"run", "script", "scripts", "command", "commands", "cmd", "args",
                               "entrypoint", "before_script", "after_script", "shell", "exec",
                               "steps", "inline", "code", "source", "template", "body"})


def _is_prose(text: str) -> bool:
    words = text.split()
    lower = [w.strip(".,;:()") for w in words]
    lower = [w for w in lower if w.isalpha() and w.islower()]
    return len(words) >= 3 and len(lower) >= 2 and bool(_PROSE_WORDS & set(lower))


def _yaml_prose(lines: list[str]) -> dict[int, tuple[int, int]]:
    "Line index -> the span of its prose, for the YAML lines whose value is prose."
    out: dict[int, tuple[int, int]] = {}
    block_indent: int | None = None
    block_is_text = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if block_indent is not None:
            if not stripped or indent > block_indent:
                if block_is_text and stripped and _is_prose(stripped):
                    out[index] = (indent, len(line))
                continue
            block_indent = None
        key = _YAML_PROSE_KEY.match(line)
        if not key:
            continue
        value = line[key.end():]
        if _YAML_BLOCK_OPENER.match(value.strip()):
            block_indent = len(key.group(1))
            block_is_text = key.group(2).lower() not in _YAML_SCRIPT_KEYS
        elif (key.group(2).lower() not in _YAML_SCRIPT_KEYS and value.strip()
              and value.strip()[0] not in "[{&*!|>" and _is_prose(value.split(" #")[0])):
            out[index] = (key.end(), len(line))
    return out


def _prose_spans(code: str) -> list[tuple[int, int]]:
    "String literals on this line whose text is a sentence."
    spans: list[tuple[int, int]] = []
    for m in _STRING_LITERAL.finditer(code):
        words = m.group(0)[1:-1].split()
        lower = [w for w in words if w.isalpha() and w.islower()]
        if len(words) >= 3 and len(lower) >= 2 and _PROSE_WORDS & set(lower):
            spans.append((m.start(), m.end()))
    return spans


def _evidence_kind(line: str, inside_block_comment: bool, code: str | None = None) -> str:
    """The kind of evidence the CODE on this line carries.

    `code` is the line with comments blanked out; when it is given, the shape of
    the line is judged from the code alone, so a comment cannot turn an
    assignment into a call or the other way round.
    """
    stripped = (line if code is None else code).strip()
    if _C_DIRECTIVE.match(line):
        return "declaration"
    if inside_block_comment or _COMMENT_LINE.match(line):
        return "comment"
    if not stripped:
        return "comment"
    if _IMPORT_LINE.match(line):
        return "import"
    # Row 782: a JavaScript/TypeScript function's definition or declaration is not a call.
    if _JS_FUNCTION_DEFINITION.match(stripped):
        return "declaration"
    if _CALL_SHAPE.search(stripped):
        return "call"
    if "=" in stripped or ":" in stripped:
        return "declaration"
    return "reference"


# A ban is not a use. This scanner already refused to count `!MD5` in a cipher
# list and `-SSLv3` in an SSLProtocol line; a negative corpus written for this
# release found the same idea in a dozen shapes that were all counted as uses --
# an SSH directive removing an algorithm with a minus, a policy file listing what
# is forbidden, jdk.tls.disabledAlgorithms, a lint rule whose purpose is to
# forbid the pattern it quotes, a BANNED_CIPHERS set.
#
# Two triggers, both narrow. The line has to say denial, or the token itself has
# to be removed with a leading - or !. "enabledAlgorithms" must stay a use, so
# the words are matched whole and the negative forms are listed rather than
# guessed at.
#
# `weak` and `insecure` were here and are not any more. They describe a risk, not
# a prohibition: `weak_key = rsa.generate_private_key(key_size=1024)` is the very
# thing an inventory exists to find, and naming the variable honestly made this
# scanner drop it. An external retest of 0.11.0 found it, and a rule that hides
# cryptography is the same defect as a rule that invents it.
# The word is matched case-insensitively and the boundary after it is not: a
# camelCase identifier keeps the word whole (blockedAlgorithms, rejectedSuites),
# while a lower-case letter after it means a different word. Compiling the whole
# pattern with IGNORECASE made [a-z] match "A" and broke exactly that.
_DENIAL_WORDS = re.compile(
    r"(?<![A-Za-z])"
    r"(?i:disabled|disallow(?:ed)?|banned|blocked|blocklist|blacklist|"
    r"forbidden|prohibited|denied|deny|reject(?:ed)?|excluded|unsupported|"
    r"not[-_ ]?allowed|must[-_ ]?not|no[-_ ]?longer|removed)"
    r"(?![a-z])")
# Where a leading - or ! strikes an entry out rather than opening a command-line
# flag. `openssl req -newkey rsa:2048` is a use; `HostKeyAlgorithms -ssh-rsa` is a
# ban, and only the directive tells them apart. `algorithms` ends any name, whatever is before it:
# written `(?<![A-Za-z])\w*algorithms` it was tried from every digit of a hex blob (row 1036).
_ALGORITHM_LIST_LINE = re.compile(
    r"(?:(?<![A-Za-z])(?:HostKeyAlgorithms|KexAlgorithms|PubkeyAcceptedAlgorithms|"
    r"PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms|CASignatureAlgorithms|"
    r"Ciphers|MACs|SSLCipherSuite|SSLProtocol|ssl_ciphers|ssl_protocols|"
    r"cipher[-_]?(?:list|suites?))|algorithms)\s*[:=]?\s", re.IGNORECASE)


# A block a condition opens -- `if (err === 'ERR_UNSUPPORTED') {`, `} catch
# (UnsupportedAlgorithmError) {`, `except UnsupportedAlgorithm:` -- is the code that runs
# in that case, not a list of what is banned. Row 54 (0.34.0) stopped such a block from
# turning calls into bans; a declaration inside it (`const curve = 'prime256v1'`) was still
# one (ZA-OPRAVYANE row 90).
_CONDITION_OPENER = re.compile(
    r"^\s*\}?\s*(?:if|else|elif|elsif|catch|except|rescue|try|finally|switch|case|when|"
    r"while|for|unless)\b")
# A test that a call is rejected: everything in its block is attempted in order to fail,
# calls included (row 91, certbot crypto_util_test.py:236).
_REJECTION_TEST = re.compile(r"\b(?:pytest\.raises|assertRaises(?:Regex)?|assertThrows)\s*\(")


# A Python test whose docstring says the thing is removed, disabled or refused tests the
# refusal: everything in it is attempted in order to fail, as in a pytest.raises block.
# Mbed TLS's test_config_checks.py sets `#define MBEDTLS_KEY_EXCHANGE_RSA_ENABLED` to check
# that the removed option is rejected (rel3-rules review of rel3e: 10 sampled rows, FALSE).
# The test's own name is part of it. Test functions only: a library function documenting
# what it refuses still runs what it calls.
_TEST_DEF = re.compile(r"^\s*(?:async\s+)?def\s+test\w*\s*\(.*:\s*(?:#.*)?$")
_DOCSTRING_OPEN = re.compile(r"^\s*[rRuU]?(\"\"\"|\'\'\')")


def _rejection_tests(lines: list[str]) -> set[int]:
    """Indexes of the `def test...` lines whose docstring's first line has a denial word."""
    out: set[int] = set()
    for i, line in enumerate(lines[:-1]):
        if "def" not in line or not _TEST_DEF.match(line):
            continue
        opened = _DOCSTRING_OPEN.match(lines[i + 1])
        if opened:
            first = lines[i + 1][opened.end():]
            first = first.split(opened.group(1), 1)[0]
            if _DENIAL_WORDS.search(first):
                out.add(i)
    return out


# Row 505 (D11): a function defined inside such a test is a function -- what it calls it runs.
# U-Boot's test_vboot_ext_data_bounds ("... are rejected.") makes its signing key in a nested
# `create_rsa_pair`, and that was a ban. Its body is outside the test's rejection; the test's own
# lines stay in it.
_NESTED_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+\w+\s*\(")


def _helpers_in_rejection_tests(lines: list[str], tests: set[int]) -> dict[int, int]:
    """{index: the test's indent} for the body lines of a def nested in a rejection test."""
    out: dict[int, int] = {}
    for i in tests:
        test_indent = len(lines[i]) - len(lines[i].lstrip())
        helper: int | None = None
        for j in range(i + 1, len(lines)):
            text = lines[j]
            if not text.strip():
                continue
            indent = len(text) - len(text.lstrip())
            if indent <= test_indent:
                break
            if helper is not None and indent <= helper:
                helper = None
            if helper is None:
                nested = _NESTED_DEF.match(text)
                if nested:
                    helper = indent
                continue
            out[j] = test_indent
    return out


# Row 497: the `with` block of a rejection test that names a key size is one -- MCUboot's
# `with self.assertRaises(RSAUsageError):` over `RSA.generate(key_size=1024)` tests that 1024 is
# refused, and set the headline to RSA-1024 critical. Row 91 caught it only when the line also
# held a denial word (`match='Unsupported ...'`).
_REJECTION_WITH = re.compile(
    r"^\s*(?:async\s+)?with\s.*\b(?:pytest\.raises|assertRaises(?:Regex)?)\s*\(.*:\s*(?:#.*)?$")


def _rejection_blocks(lines: list[str]) -> set[int]:
    """Indexes of the `with pytest.raises(...):` / `with self.assertRaises(...):` lines whose
    block names a key size. A block without one -- `pytest.raises(InvalidSignature)` over a
    `verify` -- expects a working algorithm to refuse bad data: a use, as 0.46.0 read it."""
    out: set[int] = set()
    for i, line in enumerate(lines):
        if "aises" not in line or not _REJECTION_WITH.match(line):
            continue
        indent = len(line) - len(line.lstrip())
        for text in lines[i + 1:]:
            if text.strip() and len(text) - len(text.lstrip()) <= indent:
                break
            if any(key_size_on_line(text, f) for f in ("RSA", "DSA", "DH")):
                out.add(i)
                break
    return out


# The message a call expects or raises, as a keyword argument's string (`error='... was
# removed'`, pytest.raises(match=...)): text, as a prose string is (rel3-rules).
_MESSAGE_KEYWORD = re.compile(
    r"(?<![\w.])(?:error|match|msg|message|expected_error|expected_message)\s*=\s*"
    r"[rRbBuU]{0,2}(?=[\"'])")


def _message_spans(code: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _MESSAGE_KEYWORD.finditer(code):
        literal = _STRING_LITERAL.match(code, m.end())
        if literal:
            spans.append((m.start(), literal.end()))
    return spans


def _opens_a_denial_block(line: str) -> bool:
    """`forbiddenAlgorithms:` on its own line, with the names indented below it.

    A configuration file writes a ban as a block far more often than as a list on
    one line, and a line-by-line reader sees the names without the word that
    governs them.
    """
    stripped = line.rstrip()
    return bool(stripped.endswith((":", "= [", "=[", "{", "(", "["))
                and _has_denial_word(stripped)
                and not _CONDITION_OPENER.match(stripped))


# ZA-OPRAVYANE rows 203, 196 (b): a switch set off names the algorithm it would turn on --
# `USE_RSA = False`, Kconfig `CONFIG_ECDSA=n` -- and was counted as a use. The name has to be a
# switch (Kconfig's CONFIG_, or a use/enable/with/allow/support/have word), the value off, and
# nothing else on the line; `n` only for Kconfig.
# Row 422: the same switch in Rust, TypeScript, PHP, Java and Go -- `const ECDSA_ENABLED: bool =
# false;`, `static final boolean ...`, `$ecdsaEnabled = false;` -- after the declaring keywords,
# a type, a `$`, and with a type annotation; and `= 0`, off as `false` is.
_SWITCH_SET_OFF = re.compile(
    r"^\s*(?:export\s+)?"
    r"(?:(?:pub(?:\([\w:]+\))?|const|let|var|val|static|final|private|public|protected|"
    r"internal|readonly|mut)\s+)*(?:(?:boolean|bool|int)\s+)?\$?"
    r"([A-Za-z_][\w.-]*)\s*(?::\s*(?:bool|boolean|int|u8|u32|i32|number)\s*=|[:=])\s*"
    r"[\"']?(false|no|off|disabled|n|0)[\"']?\s*[,;]?\s*$", re.IGNORECASE)
_SWITCH_NAME = re.compile(
    r"^CONFIG_|(?:^|[_.-])(?:use|enable|enabled|with|allow|allowed|support|supported|have)"
    r"(?:[_.-]|$)", re.IGNORECASE)
# The same words in a camelCase name (`ecdsaEnabled`, `useEd25519`): a capital opens the word,
# and a lower-case letter right after it means a different word.
_SWITCH_NAME_CAMEL = re.compile(
    r"(?:^(?:use|enable|with|allow|support|have)|(?<=[a-z0-9])(?:Use|Enable|Enabled|With|Allow|"
    r"Allowed|Support|Supported|Have))(?![a-z])")


# Row 302: the same switch written into a file by a build script, `echo "USE_ML_KEM_768=false"
# >> Makefile.inc.local` (Libreswan's mk/config.mk reads USE_* as make variables). The echo, the
# assignment, an optional redirection, and nothing else.
_SWITCH_ECHOED_OFF = re.compile(
    r"^\s*(?:echo|printf)\s+(?:-\w+\s+)?[\"']?([A-Za-z_][\w.-]*)\s*=\s*(false|no|off|disabled|n)"
    r"[\"']?\s*(?:>>?\s*\S+)?\s*;?\s*$", re.IGNORECASE)


# Rows 365, 366: the Windows TLS cmdlets that remove a suite or a curve from the list.
# "The Disable-TlsCipherSuite cmdlet disables a cipher suite"
# (https://learn.microsoft.com/en-us/powershell/module/tls/disable-tlsciphersuite);
# Disable-TlsEccCurve: "Specifies the name of the ECC curve to disable"
# (https://learn.microsoft.com/en-us/powershell/module/tls/disable-tlsecccurve).
_DISABLE_CMDLET = re.compile(r"^\s*Disable-Tls(?:CipherSuite|EccCurve)\b", re.IGNORECASE)


# Row 420: in OpenSSH a list that begins with `-` removes every algorithm it names from the
# default set -- the prefix governs the list, not the first entry. sshd_config(5) and
# ssh_config(5) at 7fe3b24 for Ciphers, MACs, KexAlgorithms, PubkeyAcceptedAlgorithms,
# HostbasedAcceptedAlgorithms, CASignatureAlgorithms (and HostKeyAlgorithms in ssh_config);
# sshd assembles HostKeyAlgorithms with the same kex_assemble_names (servconf.c). `+` and `^`
# still offer what they name. The old *KeyTypes spellings are aliases of the same options.
_SSH_REMOVAL_LIST = re.compile(
    r"^\s*(?:HostKeyAlgorithms|KexAlgorithms|PubkeyAccepted(?:Algorithms|KeyTypes)|"
    r"HostbasedAccepted(?:Algorithms|KeyTypes)|CASignatureAlgorithms|Ciphers|MACs)"
    r"(?:\s*=\s*|\s+)\"?-", re.IGNORECASE)


# Row 498: Kconfig writes a switch set off as `# CONFIG_DSA is not set` in a .config, a
# defconfig and an sdkconfig (U-Boot scripts/kconfig/confdata.c, "# %s%s is not set\n").
# The line is the value `n`, not a comment about it.
_KCONFIG_NOT_SET = re.compile(r"^\s*#\s*(CONFIG_\w+)\s+is not set\s*$")


# Row 506: Mbed TLS 2.x's `#define MBEDTLS_REMOVE_3DES_CIPHERSUITES` / `..._ARC4_...` -- "Remove
# 3DES ciphersuites by default in SSL / TLS" (its config.h). A macro defined with a REMOVE word
# in its name removes what it names. Only the name of a `#define`: `keys.remove(rsa_key)` is
# still a use.
_REMOVE_DEFINE = re.compile(r"^\s*#\s*define\s+(\w*?(?<![A-Za-z0-9])REMOVE_\w+)")

# Row 788: a build option that leaves an algorithm out of the build. OpenSSL's Configure
# (INSTALL.md, "Enable and Disable Features": `no-{feature}`, e.g. `no-ml-dsa`, `no-ml-kem`,
# `no-slh-dsa`, `no-rc4`), the OPENSSL_NO_<feature> macro it defines, given on a compiler line
# (`-DOPENSSL_NO_RC4`) or by `#define OPENSSL_NO_...`, and autoconf's `--disable-<feature>` /
# `--without-<feature>` (wolfSSL `./configure --disable-mlkem`). The option is one token; the
# name inside it is what it removes. `#ifndef OPENSSL_NO_RSA` is a guard, not this.
_BUILD_EXCLUSION = re.compile(r"(?:no-|--(?:disable|without)-|-DOPENSSL_NO_)[\w-]",
                              re.IGNORECASE)
_NO_DEFINE = re.compile(r"^\s*#\s*define\s+(OPENSSL_NO_\w+)")
# Rows 835, 852 (batch 0.59.0 K1): the same exclusion by any library's `*_NO_<ALG>` macro --
# libxmlsec1's `#define XMLSEC_NO_MLDSA 1` and `add_definitions(-DXMLSEC_NO_MLDSA=1)`, wolfSSL's
# `WOLFSSL_NO_*` -- defined to anything but 0 (`= 0` / `OFF` leaves it in), and a module named in
# Botan's `--disable-modules=pkcs11,tls,x509,xmss` list. `#ifndef XMLSEC_NO_MLDSA` is a guard, not
# this: preproc.py reads what it guards.
_ANY_NO_DEFINE = re.compile(r"^\s*#\s*define\s+((?:[A-Za-z_]\w*_)?NO_\w+)(?:\s+(\S[^\n]*?))?\s*$")
_ANY_NO_FLAG = re.compile(r"-D((?:[A-Za-z_]\w*_)?NO_\w+)(?:=([^\s\"',;)]*))?")
_MODULE_LIST_EXCLUSION = re.compile(r"--(?:disable|without)-modules=[\w,.+-]*", re.IGNORECASE)
_OFF_LITERAL = re.compile(r"^\(*\s*(?:0+[uUlL]*|OFF|FALSE|NO|N)\s*\)*$", re.IGNORECASE)


def _excluded_from_build(code: str, position: int) -> bool:
    defined = _NO_DEFINE.match(code)
    if defined and defined.start(1) <= position < defined.end(1):
        return True
    defined = _ANY_NO_DEFINE.match(code)
    if (defined and defined.start(1) <= position < defined.end(1)
            and not (defined.group(2) and _OFF_LITERAL.match(defined.group(2)))):
        return True
    if "NO_" in code:
        for flag in _ANY_NO_FLAG.finditer(code):
            if flag.start(1) <= position < flag.end(1):
                return not (flag.group(2) and _OFF_LITERAL.match(flag.group(2)))
    if "modules=" in code:
        for listed in _MODULE_LIST_EXCLUSION.finditer(code):
            if listed.start() <= position < listed.end():
                return True
    start = position
    while start > 0 and code[start - 1] not in " \t\"'=,;([{":
        start -= 1
    if _BUILD_EXCLUSION.match(code, start):
        return True
    # Row 658: a crypto-policies subpolicy, `DEFAULT:NO-SHA1`: the `:` opens the module.
    colon = code.rfind(":", start, position)
    return colon >= 0 and bool(re.match(r"NO-[\w-]", code[colon + 1:]))


# Batch 0.59.0 K1 (rows 910, 874, 902): a switch the line itself sets off.
# * C: `#undef X` removes X; `#define X 0` sets a switch-shaped X off (a `_C` / `_ENABLED` /
#   HAVE / WANT / USE / CONF / WITH / SUPPORT / ALG / CONFIG_ name: `#define CKK_RSA 0` is a
#   constant, not a switch). ShorList's `switch_off` decoys SL-2114/2116 are the first shape.
# * CMake: `-DX=OFF` (also `=0`/`NO`/`FALSE`, on any line: a shell script's cmake call),
#   `set(X OFF …)`, `option(X "…" OFF)` and `option(X "…")` (CMake: "If no initial <value> is
#   provided, boolean OFF is the default value"), `cmake_dependent_option(X "…" OFF …)`.
# * A map entry whose value is false: `{"TLS_RSA_WITH_ARIA_128_GCM_SHA256": False}` (ShorList's
#   14 `switch_off` decoys), Go `mldsa.MLDSA65().String(): false,` (row 703). Only the key.
_C_SWITCH_OFF = re.compile(r"^\s*#\s*(?:undef\s+([A-Za-z_]\w*)|define\s+([A-Za-z_]\w*)\s+\(*\s*0+[uUlL]*\s*\)*)\s*$")
_C_SWITCH_SHAPE = re.compile(r"^CONFIG_|(?:^|_)(?:C|ENABLED?|HAVE|WANT|USE|CONF|WITH|SUPPORT|ALG)(?:_|$)")
_CMAKE_OFF = re.compile(
    r"-D([A-Za-z_]\w*)(?::\w+)?=[\"']?(?:OFF|0|NO|FALSE)\b|"
    r"\bset\s*\(\s*([A-Za-z_]\w*)\s+(?:OFF|FALSE|NO|0)\b|"
    r"\boption\s*\(\s*([A-Za-z_]\w*)\s+\"[^\"]*\"\s*(?:(?:OFF|FALSE|NO|0)\s*)?\)|"
    r"\bcmake_dependent_option\s*\(\s*([A-Za-z_]\w*)\s+\"[^\"]*\"\s+(?:OFF|FALSE|NO|0)\b",
    re.IGNORECASE)
_MAP_FALSE = re.compile(
    r"(?:\"([^\"\n]*)\"|'([^'\n]*)'|([A-Za-z_][\w.()\[\]-]*))\s*:\s*(?:false|False|FALSE)\b(?!\s*[|&.(\w])")


def _set_off_here(code: str, position: int) -> bool:
    if "#" in code:
        c = _C_SWITCH_OFF.match(code)
        if c:
            if c.group(1):
                return c.start(1) <= position < c.end(1)
            return (c.start(2) <= position < c.end(2)
                    and bool(_C_SWITCH_SHAPE.search(c.group(2))))
    low = code.lower()
    if ("=" in code or "set" in low or "option" in low):
        for m in _CMAKE_OFF.finditer(code):
            g = next(i for i in range(1, 5) if m.group(i) is not None)
            # A `-D` flag is one token; `set(` / `option(` is the statement, its doc string too.
            if m.start(g) <= position < (m.end(g) if g == 1 else len(code)):
                return True
    if "alse" in code or "ALSE" in code:
        for m in _MAP_FALSE.finditer(code):
            g = next(i for i in range(1, 4) if m.group(i) is not None)
            # A quoted key with its quotes: a rule may match from the quote (`"HPKE-2"`).
            quote = 1 if g < 3 else 0
            if m.start(g) - quote <= position < m.end(g) + quote:
                return True
    return False


def _switched_off(code: str, position: int) -> bool:
    unset = _KCONFIG_NOT_SET.match(code)
    if unset and position < unset.end(1):
        return True
    if _set_off_here(code, position):
        return True
    m = _SWITCH_SET_OFF.match(code) or _SWITCH_ECHOED_OFF.match(code)
    if not m or position >= m.end(1) or not (_SWITCH_NAME.search(m.group(1))
                                             or _SWITCH_NAME_CAMEL.search(m.group(1))):
        return False
    return m.group(2).lower() != "n" or m.group(1).startswith("CONFIG_")


# Row 203: a list whose name says LEGACY (`LEGACY_ALGS = ["RSA-PSS", "DSA"]`) is a list of
# names kept apart from what runs, not a use: an identifier row, low, as a name is.
_LEGACY_LIST = re.compile(r"^\s*[\w.]*(?i:legacy)\w*\s*[:=]\s*[\[({]")


def _has_denial_word(text: str) -> bool:
    """A denial word that governs the line. Row 962: one inside the text of a log or error
    message (`wpa_printf(MSG_DEBUG, "Unsupported ML-KEM variant")`) or of a sentence in a string
    describes a case; it bans nothing. A rejection test's expected message (`match='Unsupported
    ...'`) still governs: the call beside it is attempted in order to fail."""
    found = [m.start() for m in _DENIAL_WORDS.finditer(text)]
    if not found:
        return False
    if '"' not in text and "'" not in text and "`" not in text:
        return True
    expected = _message_spans(text)
    said = [span for span in _prose_spans(text) + _logged_spans(text)
            if not _in_spans(span[0], expected)]
    return any(not _in_spans(position, said) for position in found)


def _is_a_list_line(line: str) -> bool:
    return bool(_ALGORITHM_LIST_LINE.search(line) or _group_setting(line))


# _is_banned_here is asked once per match, and a line of libcrux_internal.h holds dozens:
# the two questions it asks of the whole line are answered once per line (release 3c). Keyed
# by the string object itself, which the memo holds, so a different line is never taken for
# the one before.
_LINE_FACTS: list[Any] = [None, False, None, False]


def _line_fact(slot: int, text: str, ask) -> bool:
    if _LINE_FACTS[2 * slot] is not text:
        _LINE_FACTS[2 * slot], _LINE_FACTS[2 * slot + 1] = text, ask(text)
    return _LINE_FACTS[2 * slot + 1]


def _is_banned_here(line: str, position: int, in_denial_block: bool = False,
                    code: str | None = None) -> bool:
    """Whether the algorithm at this position is being forbidden rather than used.

    `code` is the line with its comments blanked out. A denial word in a comment
    describes the code; it does not govern it. `key = generate(1024)  # weak key,
    kept for compatibility` is a use, and reading the comment made it a ban.
    """
    searchable = line if code is None else code
    if in_denial_block or _line_fact(0, searchable, _has_denial_word):
        return True
    if _switched_off(searchable, position):
        return True
    if _DISABLE_CMDLET.match(searchable):
        return True
    removed = _REMOVE_DEFINE.match(searchable)
    if removed and position < removed.end(1):
        return True
    if _excluded_from_build(searchable, position):
        return True
    removal = _SSH_REMOVAL_LIST.match(searchable)
    if removal and position >= removal.end() - 1:
        return True
    # Work in entries, not characters. A hyphen inside a name belongs to it --
    # ssh-rsa, ecdsa-sha2-nistp256, aes256-sha256-modp2048 -- and strikes an entry
    # out only when it opens one. So find the entry containing this position and
    # ask whether that entry begins with - or !.
    # A TLS group setting is a list too: `Groups = DEFAULT:-X25519MLKEM768` removes the
    # hybrid. The same test the TLS group rule asks, so the two cannot disagree
    # (ZA-OPRAVYANE row 56).
    start = position
    while start > 0 and line[start - 1] not in ",;:=([{ \t\"'":
        start -= 1
    # `if(!SSL_CTX_set1_curves_list(...))` negates a call's result; it strikes nothing out.
    if re.match(r"!\s*\w+\s*\(", line[start:]):
        return False
    # Row 857: an OpenSSL cipher string in code, `SSL_CTX_set_cipher_list(c, "DEFAULT:!ECDH")`:
    # a `!` that opens a string or follows a `:` strikes the entry out, and a `-` after a `:`
    # removes it, whatever the call is named. In code `!` is negation, so only these two places.
    # A shell default, `${T:-ed25519}`, is the value, not a removal.
    if start > 0 and (line[start:start + 1] == "!" and line[start - 1] in ":\"'"
                      or line[start:start + 1] == "-" and line[start - 1] == ":"
                      and not re.search(r"\$\{\w*:$", line[:start])):
        return True
    if not _line_fact(1, line, _is_a_list_line):
        return False
    return line[start:start + 1] in {"-", "!"}


# Row 473: the rule that closed a line as not a use, kept on the row so the decision can be
# reopened. Read in _is_banned_here's order, per line: a denial block or word and a struck-out
# `!` entry ban; a `-` list (OpenSSH's removal list, `Groups = DEFAULT:-X448`) or a Disable-Tls
# cmdlet removes; a switch set off switches off.
NOT_A_USE_RULES = ("removal list", "ban list", "switch off", "comment", "identifier")


def _ban_rule(line: str, in_denial: bool) -> str:
    code = line
    if in_denial or _has_denial_word(code):
        return "ban list"
    if (_SWITCH_SET_OFF.match(code) or _SWITCH_ECHOED_OFF.match(code)
            or _C_SWITCH_OFF.match(code) or _CMAKE_OFF.search(code) or _MAP_FALSE.search(code)):
        return "switch off"
    if _DISABLE_CMDLET.match(code) or _SSH_REMOVAL_LIST.match(code):
        return "removal list"
    return "ban list" if re.search(r"(?:^|[\s,;:=(\[{\"'])!\s*[A-Za-z0-9]", code) else "removal list"


# Batch 0.59.0 K1 (rows 902, P2's swupdate `crypto/Kconfig:96`): a Kconfig `help` block is the
# option's documentation -- "Falcon needs a larger stack" names nothing the build compiles. The
# block runs from `help` (or `---help---`) to the first non-blank line indented less than its
# first line (Linux Documentation/kbuild/kconfig-language.rst, "help text").
_KCONFIG_HELP = re.compile(r"^\s*(?:help|---help---)\s*$")


def kconfig_help_lines(lines: list[str]) -> set[int]:
    """1-based numbers of the help-text lines of a Kconfig file."""
    out: set[int] = set()
    i = 0
    while i < len(lines):
        if not _KCONFIG_HELP.match(lines[i]):
            i += 1
            continue
        i += 1
        first: int | None = None
        while i < len(lines):
            text = lines[i].expandtabs(8)
            if text.strip():
                indent = len(text) - len(text.lstrip())
                if first is None:
                    first = indent
                if indent < first or indent == 0:
                    break
            out.add(i + 1)
            i += 1
    return out


def _kconfig_help_text(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> None:
    if not rel_path.rsplit("/", 1)[-1].startswith("Kconfig") or not findings:
        return
    help_lines = kconfig_help_lines(lines)
    for f in findings:
        if f.get("line") in help_lines and f.get("evidence_kind") != "ban":
            f["evidence_kind"] = "comment"


def _name_not_a_use_rules(findings: list[dict[str, Any]], lines: list[str],
                          denial_lines: set[int]) -> None:
    for f in findings:
        kind = f.get("evidence_kind")
        if kind in ("comment", "identifier"):
            if f.get("not_a_use_rule") not in (FILE_NAME_IN_A_STRING, DETECTION_RULE,
                                               OWN_PACKAGE_NAME, FAMILY_NOT_PROVEN):
                f["not_a_use_rule"] = kind
        elif kind == "ban" and 0 < f.get("line", 0) <= len(lines):
            f["not_a_use_rule"] = _ban_rule(lines[f["line"] - 1], f["line"] in denial_lines)


def named_but_not_used_lines(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Row 473: every line of a family the inventory does not count as used -- named but not
    used, or named only by identifiers -- with the rule that closed it."""
    closed = {f["algorithm"] for f in findings} - {
        f["algorithm"] for f in findings
        if f.get("evidence_kind") not in ("comment", "ban", "identifier")}
    return [{"family": f["algorithm"], "path": f["path"], "line": f["line"],
             "rule": f.get("not_a_use_rule") or (
                 "ban list" if f.get("evidence_kind") == "ban" else f.get("evidence_kind"))}
            for f in findings if f["algorithm"] in closed]


def _families_named(findings: list[dict[str, Any]]) -> set[str]:
    return {f["algorithm"] for f in findings}


def _families_in_use(findings: list[dict[str, Any]]) -> set[str]:
    """Families with evidence that is neither a comment nor a ban."""
    return {f["algorithm"] for f in findings
            if f.get("evidence_kind") not in {"comment", "ban"}}


# A Go function signature names the types it takes and returns; it calls nothing. `func
# demo(pub *rsa.PublicKey) {` was a `call`, and 9 of 0.36.0's 32 rows off Cryben's reference
# were such lines, one above the call they introduce (qrp-pokazateli 02-tochnost). Only a
# signature whose line opens no body with code in it: `func f() { rsa.Sign(...) }` calls.
_GO_SIGNATURE = re.compile(r"^\s*func\s*(?:\([^)]*\)\s*)?\w+\s*(?:\[[^\]]*\]\s*)?\(")
_GO_BODY_CODE = re.compile(r"\{\s*\S")
# Families one call and one type of the same library name differently: ecdsa.PublicKey in
# the signature, elliptic.P256() in the body.
_FAMILY_GROUP = {"ECDSA": "EC", "ECDH": "EC", "3DES": "DES", "EdDSA": "Ed25519",
                 "Ed448": "Ed25519"}
_SIGNATURE_REACH = 2


def _drop_signatures_covered_by_a_call(findings: list[dict[str, Any]],
                                       signature_lines: set[int]) -> list[dict[str, Any]]:
    """A Go signature is not a second row when a call of the same family group follows
    within two lines (the reach measured on Cryben: -8 rows off the reference, none on it)."""
    if not signature_lines:
        return findings
    calls = [(f["line"], _FAMILY_GROUP.get(f["algorithm"], f["algorithm"]))
             for f in findings if f.get("evidence_kind") == "call"]
    return [f for f in findings
            if not (f["line"] in signature_lines and f.get("evidence_kind") == "reference"
                    and any(0 < line - f["line"] <= _SIGNATURE_REACH
                            and group == _FAMILY_GROUP.get(f["algorithm"], f["algorithm"])
                            for line, group in calls))]


# A classical elliptic-curve group among a group setting's values (or the classical half of a
# hybrid's name): what makes the setting ECDH.
_CLASSICAL_EC_VALUE = re.compile(r"x25519|x448|secp|sect|p-?256|p-?384|p-?521|prime\d|brainpool|"
                                 r"curvep|curvesm2", re.IGNORECASE)


_PQ_GROUP_VALUE = re.compile(r"mlkem|ml-kem|kyber|frodo|hqc|bike|mceliece", re.IGNORECASE)
# The classical values that are ECDH in the classifier's families (X25519, X448 and SM2 are
# families of their own), and the start of a value list (not a table's `': [`).
_ECDH_GROUP_VALUE = re.compile(r"secp|sect|p-?256|p-?384|p-?521|prime\d|brainpool|curvep",
                               re.IGNORECASE)
_GROUP_LIST_START = re.compile(r"\s*[\"']?[?*]?[A-Za-z]")


def _drop_ecdh_named_only_by_the_setting(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """ZA-OPRAVYANE row 172(a): `ssl_ecdh_curve MLKEM768` named ECDH by the directive alone.
    On a group setting whose values name no classical EC group, the ECDH rows go. A line
    longer than the excerpt keeps them: its values were not all seen."""
    def named_only_by_setting(f: dict[str, Any]) -> bool:
        excerpt = str(f.get("excerpt") or "")
        if f.get("algorithm") != "ECDH" or len(excerpt) >= 200:
            return False
        setting = _group_setting(excerpt)
        if not setting:
            return False
        values = excerpt[setting.end():]
        # Only where the values are there and are post-quantum: a table that names the
        # directive (crossplane's `'ssl_ecdh_curve': [`) has no values and keeps its row.
        if bool(_PQ_GROUP_VALUE.search(values)) and not _CLASSICAL_EC_VALUE.search(values):
            return True
        # Row 492: the same where the values are a group list whose classical groups are all of
        # other families -- X25519, X448, curveSM2 -- as in `ssl_ecdh_curve X25519MLKEM768;`:
        # the ECDH came from the directive's name. A NIST, SEC, Brainpool or Go curve keeps it.
        return (bool(_GROUP_LIST_START.match(values)) and _CLASSICAL_EC_VALUE.search(values) is not None
                and not _ECDH_GROUP_VALUE.search(values))
    return [f for f in findings if not named_only_by_setting(f)]


def _drop_imports_covered_by_a_call(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """An import is not a second row when the call it enables is in the file.

    Measured on Cryben: 20 of 24 rows the reference did not place were import
    lines within two lines of the call. An import on its own is kept -- a module
    in the build is evidence, and dropping it would trade a duplicate for a miss.
    """
    called = {f["algorithm"] for f in findings if f.get("evidence_kind") == "call"}
    # Row 1044: a pairing curve imported and not called keeps its import row beside another's call.
    curves = {f.get("curve") for f in findings
              if f.get("evidence_kind") == "call" and f["algorithm"] == "Pairing"}
    return [f for f in findings
            if not (f.get("evidence_kind") == "import" and f["algorithm"] in called)
            or (f["algorithm"] == "Pairing" and f.get("curve") and f["curve"] not in curves)]


# Which module implements the algorithm, where a line names it unambiguously. For a
# FIPS reader the module is the question -- validation belongs to a module, not to an
# algorithm -- and until 0.28.0 `@noble/post-quantum` and Go's `crypto/mlkem` gave
# identical findings (Jesone Sam, 6 Oct 2026). What is named is the API: a fork that
# keeps it reads the same. Nothing here says anything about CMVP validation. A header
# such as <openssl/evp.h> is shared by OpenSSL, BoringSSL and LibreSSL, so it names no
# one; only identifiers one of them alone carries are listed.
PROVIDER_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("@noble/post-quantum", re.compile(r"@noble/post-quantum")),
    ("Go standard library", re.compile(r"[\"'`]crypto/(?:mlkem|internal/fips140/mlkem)[\"'`]")),
    ("Cloudflare CIRCL", re.compile(r"github\.com/cloudflare/circl/(?:kem|sign|dh|pke)/")),
    ("liboqs", re.compile(
        r"\bOQS_(?:KEM|SIG)_|\boqs\s*(?:\.|::)\s*(?:KeyEncapsulation|Signature|kem|sig)\b")),
    ("pqcrypto", re.compile(
        r"\bpqcrypto(?:\.(?:kem|sign)\b|[-_](?:kyber|mlkem|dilithium|mldsa|falcon|"
        r"sphincsplus|hqc|classicmceliece|frodo))", re.IGNORECASE)),
    ("PQClean", re.compile(r"\bPQCLEAN_[A-Z0-9]+_")),
    ("pq-crystals reference", re.compile(r"\bpqcrystals_(?:kyber|dilithium)")),
    ("Bouncy Castle", re.compile(
        r"\b[Oo]rg\.[Bb]ouncy[Cc]astle\.|getInstance\([^)\n]*,\s*\"BC(?:PQC)?\"\s*\)")),
    ("BoringSSL", re.compile(
        r"\b(?:MLKEM(?:768|1024)|MLDSA(?:44|65|87)|KYBER)_(?:generate_key|encap|decap|"
        r"public_from_private|parse_public_key|marshal_public_key|private_key_from_seed|"
        r"sign|verify)\b")),
    ("OpenSSL 3", re.compile(
        r"\bEVP_PKEY_Q_keygen\b|\bEVP_PKEY_CTX_new_from_name\b|"
        r"\bEVP_(?:KEM|SIGNATURE|KEYMGMT)_fetch\b")),
    # Python's cryptography, by its own module path (ZA-OPRAVYANE row 35).
    ("pyca/cryptography", re.compile(r"\b(?:from|import)\s+cryptography\.hazmat\b")),
    # Row 488: Rust crates by their paths. RustCrypto's ml-kem (RustCrypto/KEMs), ml-dsa and
    # slh-dsa (RustCrypto/signatures); never inside a longer name (liboqs `OQS_KEM_ml_kem_768`).
    ("RustCrypto", re.compile(r"(?<![\w:])(?:ml_kem|ml_dsa|slh_dsa)::")),
    # Cryspen's libcrux: the Rust paths and the C names extracted from them (OpenSSH vendors
    # `libcrux_ml_kem_mlkem768_portable_generate_key_pair`).
    ("libcrux", re.compile(r"\blibcrux_ml_(?:kem|dsa)(?:::|_)")),
]

# The manifest package a provider is installed as, so a version pinned for it can be
# named beside it (row 24a/35). The Go standard library and OpenSSL are not packages
# in a manifest, and are not here.
PROVIDER_PACKAGES = {
    "pyca/cryptography": ("pypi", "cryptography"),
    "Cloudflare CIRCL": ("go", "github.com/cloudflare/circl"),
    "pqcrypto": ("pypi", "pqcrypto"),
}


def _package_key(ecosystem: str, name: str) -> tuple[str, str]:
    return (ecosystem, re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name)


def _join_pins(items: list[dict[str, Any]],
               pins: list[tuple[str, str, str, str, int]]) -> None:
    """The version pinned for a provider's package, from the nearest manifest above the
    file that uses it. Two pins that disagree there, or none, give nothing."""
    by_package: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
    for ecosystem, package, version, path, line in pins:
        by_package.setdefault(_package_key(ecosystem, package), []).append(
            (posixpath.dirname(path), package, version, f"{path}:{line}"))
    for item in items:
        package = PROVIDER_PACKAGES.get(item.get("provider", ""))
        if not package:
            continue
        here = posixpath.dirname(item["path"])
        above = [p for p in by_package.get(_package_key(*package), [])
                 if p[0] == "" or here == p[0] or here.startswith(p[0] + "/")]
        if not above:
            continue
        deepest = max(len(p[0]) for p in above)
        nearest = [p for p in above if len(p[0]) == deepest]
        if len({p[2] for p in nearest}) != 1:
            continue
        _, name, version, pinned_in = nearest[0]
        item["provider_pin"] = {"package": name, "version": version, "pinned_in": pinned_in}


def _join_fips(items: list[dict[str, Any]], fips: list[dict[str, Any]]) -> None:
    """Name the FIPS activation beside every finding whose provider is OpenSSL 3."""
    where = [f"{f['path']}:{f['line']}" for f in fips
             if f["activation"] in {"loads_fips_provider", "fips_default_property"}]
    if not where:
        return
    for item in items:
        if item.get("provider") == "OpenSSL 3":
            item["fips_provider_configured_in"] = where


_PROVIDER_GROUP = {"ECDSA": "EC", "ECDH": "EC", "EdDSA": "Ed25519", "Ed448": "Ed25519"}


def _attach_providers(findings: list[dict[str, Any]], lines: list[str]) -> None:
    """Name the provider on each finding of a family whose module this file names.

    Collected before imports covered by a call are dropped: the import is usually the
    only line that names the module (`import "crypto/mlkem"`, then `mlkem.Generate...`),
    and dropping it first left the call with nothing to say. A line that names a
    provider itself gets that one; otherwise the file's, if it names exactly one for
    the family. Two in one file and none on the line: absent, not guessed. Comments
    and bans neither give nor get a provider.
    """
    named_on: dict[int, list[str]] = {}

    def on(line_no: int) -> list[str]:
        # Asked twice per finding and once per finding on the same line: once per line
        # (release 3c; a tenth of libcrux_internal.h's time).
        if line_no not in named_on:
            text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            named_on[line_no] = [name for name, pattern in PROVIDER_PATTERNS
                                 if pattern.search(text)]
        return named_on[line_no]

    used = [f for f in findings if f.get("evidence_kind") not in {"comment", "ban"}]
    # Row 678 (b): pooled by family group -- pyca's `ec` module named on the import (an EC row)
    # is the provider of `ec.ECDSA(...)` on the signing line (an ECDSA row).
    group = lambda family: _PROVIDER_GROUP.get(family, family)  # noqa: E731
    in_file: dict[str, set[str]] = {}
    for f in used:
        in_file.setdefault(group(f["algorithm"]), set()).update(on(f["line"]))
    for f in used:
        own = on(f["line"])
        names = own if own else sorted(in_file.get(group(f["algorithm"]), ()))
        if len(names) == 1:
            f["provider"] = names[0]


# Java .properties and getProperty (ZA-OPRAVYANE rows 145, 149). OWASP Benchmark's 40 hash
# misses were all `getProperty("hashAlg1", "SHA512")` in the code and `hashAlg1=MD5` in
# benchmark.properties. A property is an algorithm setting when its key says so and its
# value is an algorithm; the line of code that reads it names the same algorithm.
_PROPERTY_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(\S+?)\s*$")
_ALGORITHM_SETTING_KEY = re.compile(
    r"(?i:alg|cipher|hash|digest|crypto|transformation|signature|key[._-]?type)")
_VALUE_FAMILY = {"MD5": "MD5", "MD2": "MD2", "MD4": "MD4", "SHA1": "SHA1", "SHA-1": "SHA1",
                 "SHA": "SHA1", "DES": "DES", "DESEDE": "3DES", "TRIPLEDES": "3DES",
                 "3DES": "3DES", "RC4": "RC4", "ARCFOUR": "RC4", "RC2": "RC2", "RSA": "RSA",
                 "DSA": "DSA", "DH": "DH", "DIFFIEHELLMAN": "DH", "EC": "EC", "ECDSA": "ECDSA",
                 "ECDH": "ECDH"}
_GET_PROPERTY = re.compile(r"\bgetProperty\s*\(\s*\"([^\"]+)\"\s*(?:,\s*\"([^\"]*)\"\s*)?\)")


def _algorithm_value(value: str) -> str | None:
    """The family a JCA-style value names: `MD5`, `DESede/ECB/PKCS5Padding`, `AES/ECB/...`."""
    head, _, rest = value.strip().strip("\"'").partition("/")
    if head.upper() == "AES" and rest.upper().startswith("ECB"):
        return "AES-ECB"
    return _VALUE_FAMILY.get(head.upper())


def property_assignments(lines: list[str]) -> list[tuple[str, str, int, int]]:
    """(key, value, line, position of the value) for every `key=value` of a .properties file."""
    out = []
    for number, text in enumerate(lines, 1):
        if text.lstrip().startswith(("#", "!")):
            continue
        match = _PROPERTY_LINE.match(text)
        if match:
            out.append((match.group(1), match.group(2), number, match.start(2)))
    return out


def _property_settings(line: str) -> list[tuple[str, int, str]]:
    """(family, position, key) where this .properties line sets an algorithm."""
    out = []
    for key, value, _, pos in property_assignments([line]):
        family = _algorithm_value(value)
        if family and _ALGORITHM_SETTING_KEY.search(key):
            out.append((family, pos, key))
    return out


def getproperty_reads(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Each `getProperty("key"[, "default"])` in code, for the tree-wide join below."""
    out = []
    for number, text in enumerate(lines, 1):
        if "getProperty" not in text or _COMMENT_LINE.match(text):
            continue
        for match in _GET_PROPERTY.finditer(text):
            out.append({"path": rel_path, "line": number, "key": match.group(1),
                        "default": match.group(2), "excerpt": text.strip()[:200],
                        "evidence_kind": _evidence_kind(text, False)})
    return out


def _join_properties(reads: list[dict[str, Any]],
                     settings: dict[str, list[tuple[str, str, int]]],
                     findings: list[dict[str, Any]]) -> None:
    """A read whose key a .properties file in the tree sets gets that file's algorithm. The
    join is by key across the tree (src/main/resources is no ancestor of src/main/java), and
    a key set to different values is not guessed between. Only a key no file sets runs on
    its default, so only then is the default literal read."""
    have = {(f["path"], f["line"], f["algorithm"]) for f in findings}
    for read in reads:
        entries = settings.get(read["key"])
        if entries:
            if len({value for value, _, _ in entries}) != 1:
                continue
            value, where, line = entries[0]
            family = _algorithm_value(value)
            said = (f"{family} named by the property {read['key']} ({where}:{line}), "
                    f"read here with getProperty")
        else:
            family = _algorithm_value(read["default"] or "")
            said = (f"{family} named as the default of getProperty(\"{read['key']}\"); no "
                    f"properties file in the tree sets {read['key']}")
        if not family or (read["path"], read["line"], family) in have:
            continue
        have.add((read["path"], read["line"], family))
        findings.append({
            "path": read["path"], "line": read["line"], "algorithm": family,
            "description": said, "excerpt": read["excerpt"],
            "evidence_kind": read["evidence_kind"],
            "in_test_code": in_test_code(read["path"]),
        })


# Python 3.9+ `hashlib.md5(data, usedforsecurity=False)`: the code declares the digest is
# not a security use (ZA-OPRAVYANE row 147). The row keeps its family and severity -- the
# flag is the developer's statement, and dropping the row would let it silence the scan --
# and gets the role that says so. On the call's own line only.
_NOT_FOR_SECURITY = re.compile(r"\busedforsecurity\s*=\s*False\b")
_HASH_FAMILIES = {"MD5", "SHA1", "MD4", "MD2", "SHA224", "SHA3-224"}


def _mark_non_security_use(findings: list[dict[str, Any]], lines: list[str]) -> None:
    for f in findings:
        if (f["algorithm"] in _HASH_FAMILIES and f.get("evidence_kind") not in {"ban", "comment"}
                and _NOT_FOR_SECURITY.search(lines[f["line"] - 1])):
            f["role"] = "non_security_use"


_IDENTIFIER_END = re.compile(r"\w*")
# The patterns after row 131's MAC and KDF names: rows 136-143 and the list's tail.
_NAMES_A_PIECE = frozenset(f[2] for f in ALGORITHM_PATTERNS[
    max(i for i, f in enumerate(ALGORITHM_PATTERNS) if components.MAC_OR_KDF_NOTE in f[1]) + 1:])


def _lines_to_visit(lines: list[str], ext: str, *marked_sets: set[int]) -> list[int]:
    """The lines scan_source_file must visit: the gate's, and every line holding `/*` or
    `*/` (or, in a file with docstrings, a triple quote; in Go, a backtick), ascending."""
    marked: set[int] = set().union(*marked_sets)
    text = "\n".join(lines)
    starts: list[int] | None = None
    for needle in ("/*", "*/", *(_TRIPLE if ext in _DOCSTRING_EXT else ()),
                   *(("`",) if ext == ".go" else ())):
        at = text.find(needle)
        if at == -1:
            continue
        if starts is None:
            starts = list(accumulate((len(line) + 1 for line in lines), initial=0))
        while at != -1:
            i = bisect.bisect_right(starts, at) - 1
            marked.add(i)
            at = text.find(needle, starts[i + 1])
    return sorted(marked)


# Release R4: the elliptic-curve side of a key exchange. ECDH code names its own values `dh_*`
# (OpenSSH kexecdh.c: `EC_POINT *dh_pub`, `sshbuf_get_ec(buf, dh_pub, group)`,
# `ECDH_compute_key(kbuf, klen, dh_pub, key, NULL)`): a DH read from a `dh` component of an
# identifier on a line that names the curve side is ECDH's Diffie-Hellman, not finite-field DH.
_CURVE_SIDE = {"EC", "ECDH", "ECDHE", "X25519", "X448", "CURVE25519"}


def _names_the_curve(bare: str) -> bool:
    """Whether a line (code only, strings blanked) names the elliptic-curve side of a key
    exchange: an identifier with such a component."""
    return any(_CURVE_SIDE.intersection(components.components(m.group(0)))
               for m in registry._MEMBER.finditer(bare))


def _hot_again(hot: linegate.Hot | None, lines: list[str], whole: list[str], ext: str) -> linegate.Hot | None:
    """hot_lines(whole, ext), asked only of the lines that are not those of `lines`: the gate marks
    a line for what is on it."""
    changed = [i for i, (a, b) in enumerate(zip(lines, whole)) if a is not b]
    new = hot_lines([whole[i] for i in changed], ext) if hot is not None else None
    if new is None:
        return None
    gone = set(changed)

    def both(held, found) -> set[int]:
        return {i for i in held if i not in gone} | {changed[i] for i in found}
    return linegate.Hot(
        both(hot.lines, new.lines), both(hot.patterns, new.patterns),
        None if hot.allowed is None or new.allowed is None else {
            **{i: k for i, k in hot.allowed.items() if i not in gone},
            **{changed[i]: k for i, k in new.allowed.items()}},
        both(hot.state, new.state))


def scan_source_file(path: Path, rel_path: str,
                     lines: list[str] | None = None,
                     cipher_exclusions: bool = False,
                     hot: Any = _ALL_LINES_UNKNOWN,
                     statements_too: bool = True,
                     quiet: dict[int, Any] | None = None) -> list[dict[str, Any]]:
    # `quiet`: the lines no rule matched when the file was read as written, each with what
    # its reading depends on (its text and the comment, docstring or raw string open before it) and
    # what that reading gave. Where the statements of several lines are read (row 1016) such a line
    # is not read again.
    quiet = {} if quiet is None else quiet
    findings: list[dict[str, Any]] = []
    lines = (_read_lines(path) or []) if lines is None else lines
    ext = pathname.suffix(path).lower()
    if hot is _ALL_LINES_UNKNOWN:
        hot = hot_lines(lines, ext)
    read, patterns, allowed = (None, None, None) if hot is None else hot[:3]
    # Lines read for the denial block they may open, by no rule (linegate.Hot.state).
    state_only = getattr(hot, "state", frozenset())
    opened = _opened(lines, ext)        # rows 1136, 1137
    told = _told(lines, ext)   # the comments are looked for here: what a literal holds opens none
    inside_block = False
    inside_doc = ""
    inside_raw = False  # a Go raw string (`...`) still open (release 3d)
    denial_block_indent: int | None = None
    denial_block_calls = False
    signature_lines: set[int] = set()
    # Release 3b: rows from identifiers alone. Until 0.64.0 most were kept only where the file held other crypto, so a list of
    # names at its end decided whether a call above it was seen (row 1163).
    by_identifier: list[dict[str, Any]] = []
    docstring_tests = _rejection_tests(lines) if ext in _DOCSTRING_EXT else set()
    helpers = _helpers_in_rejection_tests(lines, docstring_tests) if docstring_tests else {}
    rejection_tests = (docstring_tests | _rejection_blocks(lines)
                       if ext in _DOCSTRING_EXT else set())
    defined: list[frozenset[str]] = []  # row 463: the file's defined names, read on first need
    yaml_prose = _yaml_prose(lines) if ext in (".yaml", ".yml") else {}
    denial_lines: set[int] = set()      # row 473: lines a denial block or rejection test governs
    # The lines visited: with a gate, those it marked and those a comment, docstring or Go
    # raw string opens or closes on, and the rejection tests' `def` lines; the others change
    # nothing below but the end of a denial block, which is looked for among them where one
    # is open (release 3c: the walk over every line was 8% of a curl scan).
    visited = (range(len(lines)) if read is None else
               _lines_to_visit(lines, ext, read, patterns, state_only, rejection_tests))
    previous = -1
    for index in visited:
        line_no, line = index + 1, lines[index]
        if denial_block_indent is not None and index > previous + 1:
            for passed in range(previous + 1, index):
                text = lines[passed]
                if text.strip() and len(text) - len(text.lstrip()) <= denial_block_indent:
                    denial_block_indent = None
                    break
        previous = index
        if read is not None and line_no - 1 not in read and not (
                line_no - 1 in patterns and quiet.get(~index) != line
                and _a_pattern_matches(line, allowed.get(line_no - 1) if allowed else None)):
            if statements_too and index in patterns:
                quiet[~index] = line        # under a key of its own: no pattern matches it
            if line_no - 1 in state_only:
                # Only a denial word: the steps below that move state -- Go raw strings,
                # comments, docstrings, the denial block ending and opening, a rejection
                # test -- and no rule.
                if ext == ".go" and (inside_raw or "`" in line):
                    inside_raw = _go_raw_spans(line, inside_raw, inside_block)[1]
                spans, inside_block = _comment_spans(told[index], ext, inside_block)
                if ext in _DOCSTRING_EXT:
                    doc_spans, inside_doc = _docstring_spans(line, inside_doc)
                    spans = spans + doc_spans
                code = _code_only(line, spans)
                indent = len(line) - len(line.lstrip())
                if (denial_block_indent is not None and line.strip()
                        and indent <= denial_block_indent):
                    denial_block_indent = None
                if _opens_a_denial_block(code):
                    denial_block_indent = indent
                    denial_block_calls = bool(_REJECTION_TEST.search(code))
                if line_no - 1 in rejection_tests:
                    denial_block_indent, denial_block_calls = indent, True
                continue
            # No rule can match this line (linegate). Only what a later line reads moves:
            # a block comment, docstring or Go raw string opening or closing, a denial
            # block ending.
            if ext == ".go" and (inside_raw or "`" in line):
                inside_raw = _go_raw_spans(line, inside_raw, inside_block)[1]
            if "/*" in told[index] or "*/" in told[index]:
                inside_block = _comment_spans(told[index], ext, inside_block)[1]
            if ext in _DOCSTRING_EXT and ('"""' in line or "'''" in line):
                inside_doc = _docstring_spans(line, inside_doc)[1]
            if (denial_block_indent is not None and line.strip()
                    and len(line) - len(line.lstrip()) <= denial_block_indent):
                denial_block_indent = None
            if line_no - 1 in rejection_tests:
                denial_block_indent, denial_block_calls = len(line) - len(line.lstrip()), True
            continue
        before = (line, told[index], inside_block, inside_doc, inside_raw)
        held = quiet.get(index) if not statements_too else None
        if held and held[0] == before:
            _, (inside_block, inside_doc, inside_raw), code, kind, signature = held
            if signature:
                signature_lines.add(line_no)
        else:
            held = None
            was_inside = inside_block or (bool(inside_doc) and not inside_doc.startswith("v"))
            raw: list[tuple[int, int]] = []
            if ext == ".go" and (inside_raw or "`" in line):
                raw, inside_raw = _go_raw_spans(line, inside_raw, inside_block)
            spans, inside_block = _comment_spans(told[index], ext, inside_block)
            if ext in _DOCSTRING_EXT:
                doc_spans, inside_doc = _docstring_spans(line, inside_doc)
                spans = spans + doc_spans
            code = _code_only(line, spans)
            kind = _evidence_kind(opened[index], was_inside and opened[index] is line, code)
            if kind == "declaration" and _LEGACY_LIST.match(code):
                kind = "identifier"
            if (kind == "call" and ext == ".go" and _GO_SIGNATURE.match(code)
                    and not _GO_BODY_CODE.search(code)):
                kind = "reference"
                signature_lines.add(line_no)
        indent = len(line) - len(line.lstrip())
        if denial_block_indent is not None and line.strip() and indent <= denial_block_indent:
            denial_block_indent = None
        # The block governs list entries and declarations, never a call. `if (err.code
        # === 'ERR_UNSUPPORTED') {` opened one, and the classical fallback generated
        # inside it read as a ban (ZA-OPRAVYANE row 54).
        in_denial = denial_block_indent is not None and (kind != "call" or denial_block_calls)
        if _opens_a_denial_block(code):
            denial_block_indent = indent
            denial_block_calls = bool(_REJECTION_TEST.search(code))
        if line_no - 1 in rejection_tests:
            in_denial, denial_block_indent, denial_block_calls = True, indent, True
        if in_denial and helpers.get(index, -1) == denial_block_indent:
            in_denial = False
        if in_denial:
            denial_lines.add(line_no)
        if held:
            continue
        matched = False
        # One line, one finding per algorithm. Several patterns can carry the same
        # name -- ECDSA is matched both by its own name and by secp256k1, X448 by
        # its upper and lower case forms -- and counting each pattern separately
        # inflates the headline number by however many ways the line could be
        # spotted, which is not a property of the code being scanned.
        seen_on_line: set[str] = set()
        ec_rule_spans: list[tuple[int, int]] = []
        first_on_line = len(findings)
        prose = ((_prose_spans(code) + (_message_spans(code) if ext in _DOCSTRING_EXT else [])
                  + _logged_spans(code))
                 if ('"' in code or "'" in code or "`" in code) else [])
        if line_no - 1 in yaml_prose:
            prose = prose + [yaml_prose[line_no - 1]]
        key_paths = (_key_file_path_spans(code)
                     if ext in SOURCE_EXTENSIONS and ('"' in code or "'" in code) else [])
        # S2 (0.63.0): the families only a comment, a sentence in a string or a file's name says, with
        # the place of their row. A word in the code found by a later rule is the line's evidence and
        # takes the row's place: `SigningKey.generate(curve=SECP256k1)  # ECDSA key` was a comment.
        only_said: dict[str, int] = {}

        def _taken(family: str, pos: int) -> bool:
            return family in seen_on_line and not (
                family in only_said and not _in_spans(pos, spans) and not _in_spans(pos, prose)
                and not _in_spans(pos, key_paths))

        def _put(item: dict[str, Any]) -> None:
            family = item["algorithm"]
            seen_on_line.add(family)
            if family in only_said:
                if item["evidence_kind"] in ("comment", "ban", "identifier"):
                    return
                by_pattern.pop(family, None)
                findings[only_said.pop(family)] = item
            else:
                findings.append(item)
        # The finding a row 136-143 pattern made, with where it matched (see components below).
        by_pattern: dict[str, tuple[dict[str, Any], list[tuple[int, int]]]] = {}
        experimental: list[tuple[int, int]] = []
        blobs = _blob_spans(line)
        searched = _masked(line, blobs)
        # The literals are ASCII. These four are the characters outside it that match an ASCII letter
        # (k, s, i) in another case: without them a rule needs its literal on any line. A minified file
        # is one line, and one character of another alphabet in it had every rule search all of it.
        lowered = searched.lower() if searched.isascii() or _FOLDS_TO_ASCII.search(searched) is None else None
        candidates = _candidate_patterns(lowered, allowed.get(line_no - 1) if allowed else None)
        for algorithm, description, pattern, literals in candidates:
            if ((algorithm in seen_on_line and algorithm not in only_said)
                    or (description in RUST_ONLY and ext != ".rs")
                    or (description in CONFIG_ONLY and not cipher_exclusions)):
                continue
            # "ML-KEM (Kyber)": the line names the standard and gives its old name.
            if description == KYBER_BY_NAME_ONLY and "ML-KEM" in seen_on_line:
                continue
            if algorithm == "XMSS" and "Generalized XMSS" in seen_on_line:
                continue
            if lowered is not None and literals and not any(s in lowered for s in literals):
                continue
            # Every match on the line, not the first: a cipher string can both ban
            # and allow the same family -- "ALL:!ECDH:ECDHE-RSA-AES256" -- and
            # judging the line by its first match would throw the real use away
            # along with the exclusion.
            matches = [m for m in pattern.finditer(searched) if not _in_blob(m.start(), blobs)]
            if description in (EXPERIMENTAL_SSH_MLDSA, PRE_STANDARD_DILITHIUM,
                               PRE_STANDARD_SPHINCS):
                experimental += [(m.start(), m.end()) for m in matches]
            elif algorithm in ("ML-DSA", "SLH-DSA"):
                # The experimental key type's own "mldsa", and the round-3 names' own
                # "dilithium" and "sphincs", are not a second, standard key.
                matches = [m for m in matches
                           if not any(s <= m.start() < e for s, e in experimental)]
            if algorithm == "Pairing":
                # `Kzg` inside a base64 run (a JWS in a fixture, a certificate bundle): not a name.
                matches = [m for m in matches if not _in_base64_run(searched, m)]
            if matches:
                matches = [m for m in matches if not _names_an_owner(searched, m.start(), m.end())]
            if algorithm in only_said:
                matches = [m for m in matches if not _taken(algorithm, m.start())]
            if not matches:
                continue
            matched = True
            if algorithm in ("ECDSA", "ECDH"):
                ec_rule_spans.extend((m.start(), m.end()) for m in matches)
            # Per match, not per line: a hardened configuration bans one algorithm
            # and enables another on the same line, and reading the whole line as a
            # ban would hide the live one.
            # Row 961: in a configuration, `!MD5` in a cipher list bans MD5 (it was dropped).
            banned = all((cipher_exclusions and _is_excluded(line, m.start()))
                         or _is_banned_here(line, m.start(), in_denial, code) for m in matches)
            # Position decides, not the line. A match that sits inside a comment is
            # comment evidence even where the code around it is a call, and a match
            # in the code is not a comment merely because the line ends in one.
            in_comment = all(_in_spans(m.start(), spans) or _in_spans(m.start(), prose)
                             for m in matches)
            in_a_path = bool(key_paths) and not in_comment and all(
                _in_spans(m.start(), spans) or _in_spans(m.start(), prose)
                or _in_spans(m.start(), key_paths) for m in matches)
            if banned:
                evidence = "ban"
            elif in_comment or in_a_path:
                evidence = "comment"
            elif (description == SHA1_COMPOUND_NAME
                  and all(_names_an_assigned_variable(searched, m) for m in matches)):
                # Row 368: `implicitSha1 = new Rfc2898DeriveBytes(..., SHA256)` -- the name
                # the result is stored under, not what the call does.
                evidence = "identifier"
            elif (kind in ("declaration", "reference") and ext in SOURCE_EXTENSIONS
                  and _only_names_the_assigned_variable(searched, matches)):
                # Code only: in Terraform or a config file the key is the setting's name
                # (`ecdsa_curve = "P256"` chooses the curve), not a variable's.
                evidence = "identifier"
            else:
                evidence = kind
            # Row 463: provisionally an identifier; settled per family after the walk.
            named_here_only = (evidence not in ("ban", "comment", "identifier")
                               and algorithm in _pqc_names() and ext in SOURCE_EXTENSIONS
                               and _only_names_defined_here(
                                   searched, matches, code,
                                   defined[0] if defined else
                                   defined.append(names_defined_in(lines)) or defined[0]))
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": algorithm,
                "description": description,
                "excerpt": line.strip()[:200],
                "evidence_kind": "identifier" if named_here_only else evidence,
                # Named, not judged -- see TEST_PATH_RULE. A fixture's RSA is real RSA.
                "in_test_code": in_test_code(rel_path),
            }
            if named_here_only:
                item["_kind_if_used"] = evidence
            if in_a_path and not banned:
                item["not_a_use_rule"] = FILE_NAME_IN_A_STRING
            size = key_size_on_line(line, algorithm) if algorithm in ("RSA", "DSA", "DH") else None
            if size:
                item["key_size"] = size
            if description in DNSSEC_CURVES:
                item["curve"], item["key_size"] = DNSSEC_CURVES[description]
            if description in PAIRING_CURVES:
                item["curve"] = PAIRING_CURVES[description]
            _put(item)
            # A whole line that is a comment (`#   `ssh-rsa`` of an authorized_keys file) has no code
            # another rule could find its word in.
            if evidence == "comment" and kind != "comment" and algorithm not in only_said:
                only_said[algorithm] = len(findings) - 1
            if pattern in _NAMES_A_PIECE and (algorithm not in only_said or findings[only_said[algorithm]] is item):
                by_pattern[algorithm] = (item, [(m.start(), m.end()) for m in matches])
        for family, pos in scan_openssl3_names(line):
            matched = True
            if _taken(family, pos) or _in_blob(pos, blobs):
                continue
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} named in an OpenSSL 3 fetch or keygen call",
                "excerpt": line.strip()[:200],
                "evidence_kind": "ban" if _is_banned_here(line, pos, in_denial) else kind,
            }
            # Row 394: `EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072)`.
            size = key_size_on_line(line, family) if family in ("RSA", "DSA", "DH") else None
            if size:
                item["key_size"] = size
            _put(item)

        for family, pos, name in scan_cose_algorithms(line):
            matched = True
            if _taken(family, pos) or _in_blob(pos, blobs):
                continue
            _put({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} named by the COSE algorithm identifier {name}",
                "excerpt": line.strip()[:200],
                "evidence_kind": "comment" if _in_spans(pos, spans) else kind,
                "in_test_code": in_test_code(rel_path),
            })
        for family, pos, name in scan_jca_names(line):
            matched = True
            if _taken(family, pos) or _in_blob(pos, blobs) or _in_spans(pos, spans):
                continue
            said = (" (XDH, which generates X25519 unless initialised for X448)"
                    if name.upper() == "XDH" else f" ({name})")
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} named in a JCA getInstance call{said}",
                "excerpt": line.strip()[:200],
                "evidence_kind": "ban" if _is_banned_here(line, pos, in_denial, code) else kind,
                "in_test_code": in_test_code(rel_path),
            }
            # `getInstance("DH"); g.initialize(512);` on one line: the size rules already
            # read `.initialize(N)`, and this branch never asked them (ZA-OPRAVYANE row 180).
            size = key_size_on_line(line, family) if family in ("RSA", "DSA", "DH") else None
            if size:
                item["key_size"] = size
            _put(item)

        # Names that stand for a configuration of several algorithms: an OPC UA
        # SecurityPolicy and an AWS load-balancer TLS policy. Each policy's families come
        # from its own table, with the policy named in the evidence.
        named_by_policy = (
            [(fam, pos, opcua.describe(policy)[2]) for policy, pos in opcua.scan(line)
             for fam in opcua.describe(policy)[0]]
            + [(fam, pos, aws_tls.describe(policy)) for policy, pos in aws_tls.scan(line)
               for fam in aws_tls.families(policy)])
        # FortiOS names additional key exchanges by number; configuration only.
        if cipher_exclusions:
            named_by_policy += [(fam, pos, f"{fam} named by FortiOS additional key exchange id")
                                for fam, pos in ike.fortios_addke(line)]
        for family, pos, said in named_by_policy:
            matched = True
            if family in seen_on_line or _in_blob(pos, blobs):
                continue
            seen_on_line.add(family)
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": said,
                "excerpt": line.strip()[:200],
                "evidence_kind": ("comment" if _in_spans(pos, spans) else kind),
                "in_test_code": in_test_code(rel_path),
            })
        # A classical group offered in a TLS group setting is a use of its family, as
        # evidence.tls_groups already says. Lowercase `x448` -- OpenSSL's group name --
        # reached tls_groups and never became a finding, because the X448 rule is
        # case-sensitive to keep Bitcoin's `x448` service flag out (ZA-OPRAVYANE row 83).
        # Not a second family where the line already named the curve (prime256v1 is EC).
        for group in scan_tls_groups(opened[index]):
            matched = True
            family = group["family"]
            if family in seen_on_line or (family == "ECDH" and "EC" in seen_on_line):
                continue
            seen_on_line.add(family)
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} offered as the TLS group {group['group']}",
                "excerpt": line.strip()[:200],
                "evidence_kind": kind,
                "in_test_code": in_test_code(rel_path),
            })
        for family, pos in _key_type_values(searched):
            matched = True
            if _taken(family, pos) or _in_blob(pos, blobs):
                continue
            _put({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} named as a key-type value",
                "excerpt": line.strip()[:200],
                "evidence_kind": ("ban" if _is_banned_here(line, pos, in_denial, code) else
                                  "comment" if _in_spans(pos, spans) or _in_spans(pos, prose)
                                  else kind),
                "in_test_code": in_test_code(rel_path),
            })
        for family, pos, key in (_property_settings(line) if ext == ".properties" else []):
            matched = True
            if family in seen_on_line:
                continue
            seen_on_line.add(family)
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} set as the value of the property {key}",
                "excerpt": line.strip()[:200],
                "evidence_kind": "ban" if _is_banned_here(line, pos, in_denial, code) else kind,
                "in_test_code": in_test_code(rel_path),
            })
        # DNSSEC algorithm numbers, in the shape of a DNSKEY, DS or RRSIG record.
        for family, pos, said, curve in dnssec.scan_records(line):
            matched = True
            if family in seen_on_line or _in_blob(pos, blobs):
                continue
            seen_on_line.add(family)
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": said,
                "excerpt": line.strip()[:200],
                "evidence_kind": ("comment" if _in_spans(pos, spans) else kind),
                "in_test_code": in_test_code(rel_path),
            }
            if curve in ("P-256", "P-384"):
                item["curve"], item["key_size"] = curve, int(curve[2:])
            findings.append(item)

        # Suite names appear in configuration and in code alike: OpenSSL's headers
        # define them as C constants. Row 961: an entry struck out with `!` or `-` bans its
        # families (it was dropped); the uses on the line are taken first, so
        # `!aRSA:ECDHE-RSA-AES128-GCM-SHA256` keeps its RSA use.
        suites = [(family, pos, _struck_out(line, pos) or _is_banned_here(line, pos, in_denial))
                  for family, pos in _with_opened(scan_cipher_suites, line, opened[index])]
        for family, pos, struck in sorted(suites, key=lambda suite: suite[2]):
            matched = True
            if family in seen_on_line or _in_blob(pos, blobs):
                continue
            seen_on_line.add(family)
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": f"{family} named in a cipher suite",
                "excerpt": line.strip()[:200],
                "evidence_kind": ("ban" if struck else
                                  "comment" if _in_spans(pos, spans) or _in_spans(pos, prose)
                                  else kind),
            })
        # A suite whose OpenSSL name carries no key-exchange word is RSA key exchange
        # (AES256-SHA is TLS_RSA_WITH_AES_256_CBC_SHA); see assets.STATIC_RSA_SUITES.
        for suite, pos in _with_opened(static_rsa_positions, line, opened[index]):
            matched = True
            if "RSA" in seen_on_line or _in_blob(pos, blobs) or _in_spans(pos, spans):
                continue
            seen_on_line.add("RSA")
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": "RSA",
                "description": f"RSA key exchange named by the cipher suite {suite}",
                "excerpt": line.strip()[:200],
                "evidence_kind": "ban" if _is_banned_here(line, pos, in_denial) else kind,
                "in_test_code": in_test_code(rel_path),
            })
        # The algorithm as a component of a library's own name: GNUTLS_SIGN_DSA_SHA256,
        # d2i_DSAPublicKey, CKK_RSA, "sha1WithRSAEncryption"; and its OID as a number
        # (ZA-OPRAVYANE rows 132-135; see components.py and oids.py).
        for family, pos, said, by_oid in (
                [(*hit, False) for hit in components.scan(searched)]
                + [(*hit, True) for hit in oids.scan(searched)]):
            matched = True
            if _in_blob(pos, blobs) or _names_an_owner(searched, pos, pos + 1):
                continue
            # Rows 136-143 name a piece; rows 131-135 read the identifier whole. Where the
            # piece lies inside it -- curve448 in wc_curve448_make_key, SHA_1 in
            # CKM_SHA_1_HMAC_GENERAL -- the finding stays, with this description, which
            # names the identifier and the MAC or KDF use. The rules before row 131 keep
            # theirs (merge of rows 131-143).
            if family in by_pattern and _taken(family, pos):
                end = _IDENTIFIER_END.match(searched, pos).end()
                item, spans_found = by_pattern[family]
                if all(pos <= a and b <= end for a, b in spans_found):
                    item["description"] = said
                    del by_pattern[family]
                continue
            if _taken(family, pos):
                # Row 477: `ML_DSA_65 = "2.16.840.1.101.3.4.3.18"` -- the OID names the
                # algorithm, so the name beside it is not all the line says (row 463's settle).
                # An OID only: a library identifier is a name as the other is.
                for held in (findings[first_on_line:] if by_oid else []):
                    if (held["algorithm"] == family and "_kind_if_used" in held
                            and not _in_spans(pos, spans)):
                        held["evidence_kind"] = held.pop("_kind_if_used")
                continue
            _put({
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": said,
                "excerpt": line.strip()[:200],
                "evidence_kind": ("ban" if _is_banned_here(line, pos, in_denial, code) else
                                  "comment" if _in_spans(pos, spans) or _in_spans(pos, prose)
                                  else kind),
                "in_test_code": in_test_code(rel_path),
            })
        # Registry names, command lines and PEM labels (release 3b, registry.py). Where an
        # earlier rule already named the family, the size or curve the name implies is added
        # to that row instead.
        on_line = {f["algorithm"]: f for f in findings[first_on_line:]}
        for family, pos, said, params in registry.scan(searched):
            matched = True
            if _in_blob(pos, blobs) or _names_an_owner(searched, pos, pos + 1):
                continue
            if family == "ECDSA" and _CREATE_ECDH.search(searched[max(0, pos - 16):pos]):
                # Row 413: the curve of an ECDH object, not a signature; its size goes to ECDH.
                if "ECDH" in on_line and params and "key_size" not in on_line["ECDH"]:
                    on_line["ECDH"].update(params)
                continue
            if _taken(family, pos):
                held = on_line.get(family)
                if (held is not None and params and "key_size" not in held
                        and "curve" not in held):
                    held.update(params)
                continue
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": said,
                "excerpt": line.strip()[:200],
                "evidence_kind": ("ban" if _is_banned_here(line, pos, in_denial, code) else
                                  "comment" if _in_spans(pos, spans) or _in_spans(pos, prose)
                                  else "registry_name"),
                "in_test_code": in_test_code(rel_path),
                **params,
            }
            _put(item)
            on_line[family] = item
        # Identifiers carrying a family (registry.identifiers): code only, strings blanked --
        # Go raw strings too, which span lines (help text, release 3d).
        bare = (_STRING_LITERAL.sub(lambda m: " " * len(m.group(0)),
                                    _code_only(_masked(code, blobs), raw))
                if registry.might_carry_a_family(code) else "")
        carried = registry.identifiers(bare, members=not cipher_exclusions)
        if any(family == "DH" for family, _, _ in carried) and _names_the_curve(bare):
            carried = [hit for hit in carried if hit[0] != "DH" or "DH" not in components.components(
                registry._MEMBER.match(bare, hit[1]).group(0))]
        for family, pos, said in carried:
            matched = True
            # Row 528 (audit #11): EC carried by a name an ECDSA or ECDH rule read on this line
            # (Google Cloud KMS's `...Algorithm.EC_SIGN_P256_SHA256`) is that row, not a note.
            if family == "EC" and any(s <= pos < e for s, e in ec_rule_spans):
                continue
            if family in seen_on_line:
                continue
            seen_on_line.add(family)
            item = {
                "path": rel_path,
                "line": line_no,
                "algorithm": family,
                "description": said,
                "excerpt": line.strip()[:200],
                "evidence_kind": ("ban" if _is_banned_here(line, pos, in_denial, code)
                                  else "identifier"),
                "in_test_code": in_test_code(rel_path),
            }
            # Row 205: `CONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN=2048` names the size with the name.
            size = key_size_on_line(line, family) if family in ("RSA", "DSA", "DH") else None
            if size:
                item["key_size"] = size
            by_identifier.append(item)
        if cipher_exclusions and "PPK" not in seen_on_line and PPK_CONFIG_ASSIGN.search(line):
            matched = True
            findings.append({
                "path": rel_path,
                "line": line_no,
                "algorithm": "PPK",
                "description": "RFC 8784 postquantum preshared key",
                "excerpt": line.strip()[:200],
            })
        if statements_too and not matched:
            quiet[index] = (before, (inside_block, inside_doc, inside_raw), code, kind,
                            line_no in signature_lines)
    if by_identifier:
        findings = sorted(findings + by_identifier, key=lambda f: f["line"])
    _settle_names_defined_here(findings)
    _kconfig_help_text(findings, lines, rel_path)  # batch 0.59.0 K1
    _name_not_a_use_rules(findings, lines, denial_lines)
    _contract_function_names(findings, lines, ext)
    findings = _sodium_signatures(findings, opened, rel_path)
    findings = _nist_sign_api(findings, lines)
    _kyber_names_in_ml_kem_code(findings, lines, rel_path)
    findings = _capi_provider_type_alone(findings, lines)
    findings = _des_names_shared_with_3des(findings, lines)
    _detection_rule_file(findings, lines, ext)
    _own_package_name(findings, lines, path.name)
    if path.name.endswith((".d.ts", ".d.mts", ".d.cts")):
        # Row 782: a declaration file holds no code that runs.
        for f in findings:
            if f.get("evidence_kind") == "call":
                f["evidence_kind"] = "declaration"
    findings = _sage_elliptic_curve(findings, lines, ext)
    findings = _own_ec_names(findings)
    findings = _pq_operations(findings, opened, rel_path)
    findings = _vrf_calls(findings, opened, rel_path)
    findings = libcalls.calls(findings, opened, rel_path, ext, in_test_code)
    findings = filecalls.calls(findings, opened, rel_path, ext, in_test_code)  # S4 (0.63.0)
    findings = plain.templates(findings, lines, rel_path, ext, in_test_code)  # W14
    findings = _pairing_curve_or_signature(findings)  # row 1044
    findings = rubypkey.digests(findings, lines, rel_path, ext, in_test_code)  # row 1056
    findings = rubypkey.calls(findings, lines, rel_path, ext, in_test_code)  # row 1018
    findings = keycalls.read(findings, lines, rel_path, ext, in_test_code,   # row 1018
                             lambda text: scan_source_file(path, rel_path, [text], cipher_exclusions))
    if ext in _NODE_EXT:
        findings = jskeys.read(findings, lines, rel_path, in_test_code,  # row 1015
                               lambda text: scan_source_file(path, rel_path, [text], cipher_exclusions))
    findings = _schnorr_not_ecdsa(findings, lines, rel_path)
    if ext == ".go":
        findings = _secp256k1_agreement_in_go(findings, lines)  # row 1114
    if ext in _NODE_EXT:
        findings = _node_ec_keys(findings, lines)
    _pyspx_alias(findings, lines)
    if ext == ".sol":
        findings = _evm_precompiles(findings, lines, rel_path)
        findings = _solidity_signatures(findings, lines, rel_path)
    if ext == ".vy":
        findings = _vyper_curve_builtins(findings, lines, rel_path)
    if ext == ".circom":
        findings = _circom_templates(findings, lines, rel_path)
    _android_keystore_spec(findings, lines)
    _dotnet_key_size_property(findings, lines)
    _cng_key_pair_size(findings, lines)
    _powershell_statement_size(findings, lines, rel_path)
    _size_through_a_name(findings, lines)
    _jca_initialised_later(findings, lines)
    findings = _psa_key_bits(findings, lines, rel_path)
    findings = _ossl_param_size(findings, lines, rel_path)
    _wolfcrypt_ecc_bytes(findings, lines)
    findings = _dotnet_signing_receivers(findings, lines, rel_path)
    findings = _dotnet_aes_ecb(findings, lines, rel_path)
    findings = _rfc2898_default_sha1(findings, lines, rel_path)
    findings = _powershell_continued_hash(findings, lines, rel_path)
    findings = _certreq_request_hash(findings, lines, rel_path)
    findings = _python_key_generation(findings, lines, rel_path)  # keysize/Py
    findings = _gpg_key_generation(findings, lines, rel_path)  # keysize/CI, row 557
    findings = _tool_key_generation(findings, lines, rel_path)  # row 675
    findings = _jose_unverified(findings, opened, rel_path)  # row 594
    findings = _schannel_min_key_length(findings, lines, rel_path)
    _wrapped_key(findings, lines)
    _attach_providers(findings, lines)
    findings = _go_ecdh_point_validation(findings, lines, rel_path)  # row 703
    _mark_non_security_use(findings, lines)
    findings = _drop_ecdh_named_only_by_the_setting(findings)
    findings = _drop_signatures_covered_by_a_call(_drop_imports_covered_by_a_call(findings),
                                                  signature_lines)
    findings = _own_excerpts(findings, opened, lines)
    if len(lines) > 1:
        findings = _split_call_names(path, rel_path, lines, findings, cipher_exclusions)
        if statements_too:  # row 1016
            findings = statements.read(findings, lines, ext, lambda whole: scan_source_file(
                path, rel_path, whole, cipher_exclusions, _hot_again(hot, lines, whole, ext),
                statements_too=False, quiet=quiet))
    return _kzg_word_one_per_file(findings)  # row 597: last, after imports covered by a call go


# Row 494 (Keyber, IACR ePrint 2026/2766): where a post-quantum key is generated, apart from
# where it is used. The NIST API of pqm4, PQClean and SUPERCOP (`crypto_kem_keypair/enc/dec`,
# `crypto_sign_keypair/signature/verify`, `crypto_sign`/`crypto_sign_open`, also namespaced
# `PQCLEAN_..._crypto_kem_keypair`), liboqs (`OQS_KEM_keypair/encaps/decaps`, `OQS_SIG_keypair/
# sign/verify`, and the per-scheme `OQS_KEM_ml_kem_768_keypair`), and mlkem-native's namespaced
# functions (`PQCP_MLKEM_NATIVE_MLKEM768_C_keypair/enc/dec`, liboqs kem_ml_kem_768.c). Calls
# only: a line with a type before the name, or a typed argument, is a declaration.
_KEM_SCHEMES = frozenset({"ML-KEM", "Kyber", "FrodoKEM", "Classic McEliece", "NTRU", "BIKE",
                          "HQC", "SIKE", "SMAUG-T", "CSIDH/CTIDH", "MIKE"})
_SIG_SCHEMES = frozenset(_PQC_SCHEMES) - _KEM_SCHEMES
PQ_OPERATION_FAMILIES = _KEM_SCHEMES | _SIG_SCHEMES
_PQ_OPERATION_CALLS: list[tuple[re.Pattern[str], frozenset[str]]] = [
    (re.compile(r"\b\w*?crypto_kem_(keypair|enc|dec)(?:_derand)?\s*\("), _KEM_SCHEMES),
    (re.compile(r"\bOQS_KEM_(?:\w+?_)?(keypair|encaps|decaps)(?:_derand)?\s*\("), _KEM_SCHEMES),
    (re.compile(r"\b\w*?MLKEM(?:512|768|1024)(?:_\w+?)?_(keypair|enc|dec)(?:_derand)?\s*\(",
                re.IGNORECASE), _KEM_SCHEMES),
    (re.compile(r"\b\w*?crypto_sign(?:_(keypair|signature|verify|open))?\s*\("), _SIG_SCHEMES),
    (re.compile(r"\bOQS_SIG_(?:\w+?_)?(keypair|sign|verify)(?:_with_ctx_str)?\s*\("),
     _SIG_SCHEMES),
]
_PQ_OPERATION_ANY = re.compile(r"crypto_kem_|crypto_sign|OQS_KEM_|OQS_SIG_|mlkem(?:512|768|1024)",
                               re.IGNORECASE)
_PQ_OPERATION_WORDS = ("crypto_kem_", "crypto_sign", "oqs_kem_", "oqs_sig_", "mlkem")
_PQ_OPERATION_NAME = {None: "sign", "keypair": "keygen", "enc": "encapsulate",
                      "encaps": "encapsulate", "dec": "decapsulate", "decaps": "decapsulate",
                      "signature": "sign", "sign": "sign", "verify": "verify", "open": "verify"}
# What may stand before a call: nothing, an operator, `return`, or a cast (`(OQS_STATUS)`).
_CALL_BEFORE = re.compile(r"(?:^|[=(,!{;?:&|.]|->|\breturn|\(\s*\w+\s*\**\s*\))$")
# A parameter: a type, then a name (`uint8_t *pk,`); a cast (`(const unsigned char *)m`) has none.
_TYPED_ARGUMENT = re.compile(r"\b(?:u?int\d+_t|size_t|char|void|OQS_KEM|OQS_SIG|unsigned)\b"
                             r"[\s*]*\w+\s*[,)\[]|\b\w+\s+\*+\s*\w+\s*[,)]")


# Row 1044: the curve BLS12-381 beside a BLS signature. On a line that signs, the curve is the
# signature's; in a file that signs, so are the import and the types it names. A call that does
# not sign (`bls12_381.pairing(p, q)`) keeps its own row.
def _pairing_curve_or_signature(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rule = PAIRING_CURVE_RULE % "BLS12-381"

    def is_curve(f):
        return f["algorithm"] == "Pairing" and (
            f.get("description") == rule or libcalls.NOBLE_BLS12 in f.get("description", ""))

    if not any(is_curve(f) for f in findings):
        return findings
    signed = {f["line"]: f for f in findings if f["algorithm"] == "BLS"}
    signs = any(f["algorithm"] == "BLS" and f.get("evidence_kind") == "call" for f in findings)
    out = []
    for f in findings:
        if is_curve(f):
            held = signed.get(f["line"])
            if held is not None:
                held.setdefault("curve", "BLS12-381")
                continue
            if signs and f.get("evidence_kind") in ("import", "declaration", "reference"):
                f["algorithm"], f["description"] = "BLS", "BLS signature usage"
        out.append(f)
    return out


# Libsodium's crypto_sign, crypto_sign_keypair and crypto_sign_open are Ed25519 ("Single-part
# signature: Ed25519", Public-key signatures), but the same three names are the NIST signature
# API of every post-quantum reference implementation, so the Ed25519 rule leaves them out. In a
# file that includes sodium.h ("the only header that has to be included", Usage) and names no
# post-quantum signature, they are libsodium's.
_SODIUM_HEADER = re.compile(r"^\s*#\s*include\s*[<\"]sodium\.h[>\"]", re.MULTILINE)
_OTHER_SIGN_API = re.compile(r"\b(?:OQS_|EVP_|MLDSA\d|mldsa_native|wc_)")
_SODIUM_SIGN_CALL = re.compile(r"(?<![\w.>])crypto_sign(?:_keypair|_open)?\s*\(")


def _sodium_signatures(findings: list[dict[str, Any]], lines: list[str],
                       rel_path: str) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    # S2 (0.63.0): a post-quantum name in a comment, or a call of another library, says nothing of
    # these three; a post-quantum name in the code's own words still leaves them unsettled.
    if not _SODIUM_HEADER.search(text) or any(
            f["algorithm"] in _SIG_SCHEMES and f.get("evidence_kind") not in ("comment", "ban")
            and "crypto_sign" not in f.get("excerpt", "") and not _OTHER_SIGN_API.search(f.get("excerpt", ""))
            for f in findings):
        return findings
    have = {f["line"] for f in findings if f["algorithm"] == "Ed25519"}
    added = [{"path": rel_path, "line": n, "algorithm": "Ed25519",
              "description": "Ed25519 usage (libsodium crypto_sign)",
              "excerpt": line.strip()[:200], "evidence_kind": "call",
              "in_test_code": in_test_code(rel_path)}
             for n, line in enumerate(lines, 1)
             if n not in have and _SODIUM_SIGN_CALL.search(line.split("//", 1)[0])
             and not line.lstrip().startswith(("/*", "*"))]
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 982: the bare libsodium names the Ed25519 rule reads are also the NIST/SUPERCOP signature
# API's (PQClean's SPHINCS+ defines `crypto_sign_seed_keypair` in sign.c and nistapi.h). A file
# that defines, declares or #defines one of them implements a signature API itself, which a
# libsodium caller never does; in that file the bare names are not Ed25519.
_BARE_SODIUM_SIGN = (r"crypto_sign_(?:detached|verify_detached|seed_keypair|init|update|"
                     r"final_create|final_verify|state|statebytes)\b")
_BARE_SODIUM_SIGN_RE = re.compile(r"(?<![\w.])" + _BARE_SODIUM_SIGN)
_DEFINES_BARE_SODIUM_SIGN = re.compile(
    r"^\s*(?:#\s*define\s+" + _BARE_SODIUM_SIGN + r"|(?:(?:static|extern|inline|const|unsigned|"
    r"signed|struct)\s+)*(?!(?:return|else|case|goto|sizeof)\b)[A-Za-z_]\w*(?:[ \t]*\*+[ \t]*|"
    r"[ \t]+|[ \t]*\*?[ \t]*\n)" + _BARE_SODIUM_SIGN + r"\s*\()", re.MULTILINE)
_ED25519_RULE = next(p for fam, desc, p in ALGORITHM_PATTERNS if desc == "Ed25519 usage")


def _nist_sign_api(findings: list[dict[str, Any]], lines: list[str]) -> list[dict[str, Any]]:
    if not any(f["algorithm"] == "Ed25519" for f in findings):
        return findings
    if not _DEFINES_BARE_SODIUM_SIGN.search("\n".join(lines)):
        return findings
    return [f for f in findings if f["algorithm"] != "Ed25519" or not 0 < f["line"] <= len(lines)
            or _ED25519_RULE.search(_BARE_SODIUM_SIGN_RE.sub(" ", lines[f["line"] - 1]))]


# Row 535: the calls of a VRF library, read only in a file that imports it, under the name it is
# imported as. coname's package functions; go-ecvrf's and keytransparency p256's constructors, and
# their methods (Prove/Verify, Evaluate/ProofToHash) only on a variable the file declares as their
# key -- `cert.Verify(...)`, `policy.Evaluate(...)` and `ed25519.Verify(...)` are not the VRF's
# (independent reviews of 0.51.0, 19.11). The import line is a row of its own: a long path such as
# keytransparency's is read as a blob by the patterns and gave none.
_VRF_LIBRARIES = (
    ("github.com/yahoo/coname/vrf", "vrf", r"\b{pkg}\.(?:Prove|Verify|GenerateKey|Compute)\s*\(", None),
    ("github.com/ProtonMail/go-ecvrf/ecvrf", "ecvrf",
     r"\b{pkg}\.(?:GenerateKey|NewPrivateKey|NewPublicKey)\s*\(", r"(?:Prove|Verify)"),
    ("github.com/google/keytransparency/core/crypto/vrf/p256", "p256", r"\b{pkg}\.GenerateKey\s*\(",
     r"(?:Evaluate|ProofToHash)"),
)
_VRF_ANY = ("coname/vrf", "go-ecvrf", "crypto/vrf/p256")


def _vrf_calls(findings: list[dict[str, Any]], lines: list[str],
               rel_path: str) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    if not any(word in text for word in _VRF_ANY):
        return findings
    calls: list[re.Pattern[str]] = []
    methods: list[str] = []
    keys: set[str] = set()
    imports: list[int] = []
    for path, default, call, method in _VRF_LIBRARIES:
        imported = re.search(r"(?m)^[ \t]*(?:import[ \t]+)?(?:(?!import\b)(\w+)[ \t]+)?[\"`]"
                             + re.escape(path) + r"[\"`]", text)
        if not imported:
            continue
        pkg = imported.group(1) or default
        imports.append(text.count("\n", 0, imported.end()) + 1)
        calls.append(re.compile(call.format(pkg=re.escape(pkg))))
        if method:
            methods.append(method)
            # `a, b *ecvrf.PublicKey` declares both (row 540, 24.11.2026: only `b` was taken).
            for names in re.findall(r"\b((?:\w+\s*,\s*)*\w+)\s+\*?" + re.escape(pkg)
                                    + r"\.(?:PrivateKey|PublicKey)\b", text):
                keys |= {n.strip() for n in names.split(",")}
            for names in re.findall(r"((?:\w+\s*,\s*)*\w+)\s*:?=\s*" + re.escape(pkg)
                                    + r"\.(?:GenerateKey|NewPrivateKey|NewPublicKey)\s*\(", text):
                keys |= {n.strip() for n in names.split(",")}
    if not imports:
        return findings
    keys.discard("_")
    # A key derived from one the file declares: `pk := sk.Public()` (row 540).
    while keys:
        derived = {m for m in re.findall(r"\b(\w+)(?:\s*,\s*\w+)?\s*:?=\s*(\w+)\.Public\(\s*\)", text)
                   if m[1] in keys and m[0] not in keys}
        if not derived:
            break
        keys |= {name for name, _ in derived}
    if methods and keys:
        # The method called, or taken as a value (`prove := sk.Prove`, row 540).
        calls.append(re.compile(r"\b(?:" + "|".join(re.escape(k) for k in sorted(keys))
                                + r")\.(?:" + "|".join(methods) + r")\b(?!\s*=[^=])"))
    rows = {f["line"]: f for f in findings if f["algorithm"] == "ECVRF"}
    added = []
    for n, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        code = line.split("//", 1)[0]
        kind = "import" if n in imports else "call" if any(c.search(code) for c in calls) else None
        if not kind:
            continue
        if n in rows:
            if kind == "call":
                rows[n]["evidence_kind"] = "call"
            continue
        added.append({"path": rel_path, "line": n, "algorithm": "ECVRF",
                      "description": ("ECVRF usage (the VRF library this file imports)" if kind == "import"
                                      else "ECVRF usage (a call into the VRF library this file imports)"),
                      "excerpt": line.strip()[:200], "evidence_kind": kind,
                      "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 580 (owner's exception to rule 132, 25.11.2026): the name of a contract function is an
# identifier, never algorithm evidence, whatever family it names. go-ethereum's 4-byte selector
# database (`signer/fourbyte/4byte.json`: `"4fb7db3f": "KYBER_PROXY()"`) named Kyber Network's
# contracts, a DeFi exchange, and its ten lines made a tree `hybrid_pre_standard`. Read so: in JSON, a
# string that is a function signature (`name(types)`) -- a selector's value or an array entry -- and
# the `"name"` of an ABI entry in a file that is an ABI (it holds "stateMutability" or a "type" of
# function/event); in a Solidity source, a Kyber name (a KEM is not run in a contract).
_SIGNATURE_STRING = re.compile(r'^\s*(?:"(?:0x)?[0-9A-Fa-f]{8}"\s*:\s*)?"[A-Za-z_$][\w$]*\([\w\[\],() ]*\)"\s*,?\s*$')
_ABI_NAME = re.compile(r'^\s*"name"\s*:\s*"[A-Za-z_$][\w$]*"\s*,?\s*$')
_ABI_FILE = re.compile(r'"stateMutability"|"type"\s*:\s*"(?:function|event|constructor)"')
_CONTRACT_NAME_RULE = "contract function name"


def _contract_function_names(findings: list[dict[str, Any]], lines: list[str], ext: str) -> None:
    if ext == ".sol":
        hits = [f for f in findings if f["algorithm"] == "Kyber"]
    elif ext == ".json" and findings:
        abi = None
        hits = []
        for f in findings:
            line = lines[f["line"] - 1] if 0 < f.get("line", 0) <= len(lines) else ""
            if _SIGNATURE_STRING.match(line):
                hits.append(f)
                continue
            if abi is None:
                abi = bool(_ABI_FILE.search("\n".join(lines)))
            if abi and (_ABI_NAME.match(line) or _ABI_FILE.search(line)):
                hits.append(f)
    else:
        return
    for f in hits:
        if f.get("evidence_kind") not in ("comment", "ban", "identifier"):
            f["evidence_kind"] = "identifier"
            f["not_a_use_rule"] = _CONTRACT_NAME_RULE
            f.pop("_kind_if_used", None)


# Row 599 (Juice Shop's passkey tests), Node's crypto (nodejs.org/api/crypto.html):
# - `dsaEncoding` "For DSA and ECDSA, this option specifies the format of the generated signature":
#   it names no family. In a file whose keys are EC (an `'ec'` key type, createECDH) and none DSA, it
#   is ECDSA; otherwise the identifier gives nothing.
# - `createECDH(curve)` makes "an Elliptic Curve Diffie-Hellman (ECDH) key exchange object"; the
#   exchange is `computeSecret`. In a file that never calls it, an object whose private key is set
#   or read is an EC key pair: its lines are EC, not ECDH.
_NODE_EXT = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"})
_DSA_ENCODING = re.compile(r"\bdsaEncoding\b")
_NODE_EC_KEY = re.compile(r"""\b(?:generateKeyPair(?:Sync)?|createECDH)\s*\(\s*(?:['"]ec['"]|['"](?:prime256v1|secp\w+)['"])""")
_NODE_DSA_KEY = re.compile(r"""\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]dsa['"]""")
_CREATE_ECDH_BIND = re.compile(r"\b(\w+)\s*=\s*(?:\w+\.)?createECDH\s*\(")


def _node_ec_keys(findings: list[dict[str, Any]], lines: list[str]) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    has_ecdh = "createECDH" in text
    if not (has_ecdh or "dsaEncoding" in text):
        return findings
    ec_keys = bool(_NODE_EC_KEY.search(text)) and not _NODE_DSA_KEY.search(text)
    # Only an object whose private key is set or read (a key pair made from a seed); a createECDH
    # alone stays ECDH (row 413).
    bound = ({v for v in _CREATE_ECDH_BIND.findall(text)
              if re.search(rf"\b{re.escape(v)}\s*\.\s*(?:setPrivateKey|getPrivateKey)\s*\(", text)}
             if has_ecdh and "computeSecret" not in text else set())
    bound_re = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(bound))) + r")\s*\.") if bound else None
    out = []
    for f in findings:
        n = f.get("line", 0)
        line = lines[n - 1] if 0 < n <= len(lines) else ""
        same_line = {g["algorithm"] for g in findings if g.get("line") == n}
        if f["algorithm"] == "DSA" and _DSA_ENCODING.search(line) and not re.search(
                r"(?<![A-Za-z])dsa(?![A-Za-z])", _DSA_ENCODING.sub("", line), re.IGNORECASE):
            if ec_keys and "ECDSA" not in same_line:
                f = {**f, "algorithm": "ECDSA", "evidence_kind": "call",
                     "description": "ECDSA: crypto.sign with dsaEncoding (DSA and ECDSA only) and "
                                    "the file's keys are EC"}
                f.pop("not_a_use_rule", None)
                out.append(f)
            continue
        if (f["algorithm"] == "ECDH" and bound_re is not None
                and ("createECDH" in line or bound_re.search(line))):
            if "EC" not in same_line:
                f = {**f, "algorithm": "EC",
                     "description": "EC key pair made through createECDH (the file never calls "
                                    "computeSecret)"}
                out.append(f)
                same_line.add("EC")
            continue
        out.append(f)
    return out


# Row 577: `import pyspx.shake_128f as sphincs` -- the alias's word made the calls SLH-DSA. In a
# Python file that imports pyspx and names no FIPS 205 spelling, an SLH-DSA row is round-3 SPHINCS+.
_PYSPX_IMPORT = re.compile(r"(?m)^[ \t]*(?:import|from)[ \t]+pyspx\b")
_FIPS205_WORD = re.compile(r"slh[-_]?dsa", re.IGNORECASE)


def _pyspx_alias(findings: list[dict[str, Any]], lines: list[str]) -> None:
    if not any(f["algorithm"] == "SLH-DSA" for f in findings):
        return
    text = "\n".join(lines)
    if not _PYSPX_IMPORT.search(text):
        return
    # S2 (0.63.0): asked of the row's own line; a FIPS 205 word elsewhere in the file (a comment) is
    # not what names this call.
    for f in findings:
        if (f["algorithm"] == "SLH-DSA" and 0 < f["line"] <= len(lines)
                and not _FIPS205_WORD.search(lines[f["line"] - 1])):
            f["algorithm"] = "SPHINCS+ round 3"
            f["description"] = PRE_STANDARD_SPHINCS


# Row 573: libsecp256k1's BIP-340 Schnorr, extrakeys and MuSig2 functions carry the curve's name
# (`secp256k1_schnorrsig_sign32`) and were read as ECDSA by it; `frost_secp256k1` likewise (row 588).
# On a line naming one of them and no ECDSA word, the line's ECDSA row is a Schnorr row.
# libsecp256k1's names in C only: in Rust `secp256k1_keypair` is a variable's name (lighthouse).
_SCHNORR_SECP_C = re.compile(
    r"\bsecp256k1_(?:schnorrsig_\w+|musig_\w+|keypair_\w+|keypair\b|xonly_pubkey\w*)|"
    r"[<\"]secp256k1_(?:schnorrsig|musig|extrakeys)\.h[>\"]")
_SCHNORR_FROST = re.compile(
    r"(?<![A-Za-z0-9])frost[-_](?:secp256k1(?:[-_]tr)?|p256|ristretto255|ed448)(?![A-Za-z0-9])")
# W23: the ciphersuites of FROST over secp256k1 (RFC 9591, Schnorr; `...TR` is Taproot).
# A line that has its Schnorr row keeps both here: `proven` says which one is the wrong family.
_SCHNORR_NAMED = re.compile(r"\b(?:Secp256K1Sha256(?:TR)?\b|frost_core::)")
_C_EXT = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"})
_ECDSA_WORD = re.compile(r"ecdsa|ecrecover", re.IGNORECASE)
# Row 1106: mpt-crypto's `secp256k1_elgamal_encrypt`, `_add`, `_subtract`: encryption, and no signature.
_ELGAMAL_SECP = re.compile(r"(?<![A-Za-z0-9])secp256k1_elgamal_\w|[<\"]secp256k1_mpt\.h[>\"]")


def _schnorr_not_ecdsa(findings: list[dict[str, Any]], lines: list[str],
                       rel_path: str) -> list[dict[str, Any]]:
    if not any(f["algorithm"] == "ECDSA" for f in findings):
        return findings
    out = []
    schnorr_lines = {f["line"] for f in findings if f["algorithm"] == "Schnorr"}
    elgamal_lines = {f["line"] for f in findings if f["algorithm"] == "ElGamal"}
    for f in findings:
        n = f.get("line", 0)
        line = lines[n - 1] if 0 < n <= len(lines) else ""
        if f["algorithm"] == "ECDSA" and _ELGAMAL_SECP.search(line) and not _ECDSA_WORD.search(line):
            # Row 1106: the size goes with the signature's table, which is not ElGamal's.
            if n not in elgamal_lines:
                f = {**f, "algorithm": "ElGamal", "description": "ElGamal over secp256k1 usage", "curve": "secp256k1"}
                f.pop("key_size", None)
                elgamal_lines.add(n)
                out.append(f)
            continue
        named = n not in schnorr_lines and bool(_SCHNORR_NAMED.search(line))
        if (f["algorithm"] == "ECDSA"
                and (named or _SCHNORR_FROST.search(line)
                     or (rel_path.lower().endswith(tuple(_C_EXT)) and _SCHNORR_SECP_C.search(line)))
                and not _ECDSA_WORD.search(line)):
            if n not in schnorr_lines:
                frost = _SCHNORR_FROST.search(line)
                curve = ("secp256k1" if frost and "secp256k1" in frost.group(0) or not frost and not named
                         or named and "secp256k1" in line.lower() else None)
                f = {**f, "algorithm": "Schnorr",
                     "description": "Schnorr usage (BIP-340 / MuSig2 / FROST)"}
                f.pop("curve", None)
                if curve:
                    f["curve"] = curve
                f.pop("key_size", None)
                schnorr_lines.add(n)
                out.append(f)
            continue
        out.append(f)
    return out


# Row 1114: the curve's name made a multiplication of a point (`crypto.S256().ScalarMult(...)`) and btcec's and dcrec's
# ECDH (`secp256k1.GenerateSharedSecret(...)`) a signature. The first says the curve alone, as `elliptic.P256()` does.
_GO_K1_MULT = re.compile(r"\bS256\(\)\s*\.\s*Scalar(?:Base)?Mult\(")
_GO_K1_SHARED = re.compile(r"\.\s*GenerateSharedSecret\(")


def _secp256k1_agreement_in_go(findings: list[dict[str, Any]], lines: list[str]) -> list[dict[str, Any]]:
    out = []
    held = {(f["line"], f["algorithm"]) for f in findings}
    for f in findings:
        n = f["line"]
        line = lines[n - 1] if 0 < n <= len(lines) else ""
        if f["algorithm"] == "ECDSA" and not _ECDSA_WORD.search(line):
            if (n, "ECDH") in held and _GO_K1_SHARED.search(line):
                continue
            if _GO_K1_MULT.search(line):
                if (n, "EC") in held:
                    continue
                f = {**f, "algorithm": "EC", "description": "Elliptic curve usage", "curve": "secp256k1"}
        out.append(f)
    return out


# Rows 562-564: a Solidity contract reaches the EVM's precompiled contracts by address, with no
# name on the line: `staticcall(gas(), 0x08, ...)` in assembly, `address(0x0a).staticcall(...)`.
# Read on the address argument of a staticcall only -- a byte 0x08 elsewhere is no address.
# EIP-196 ("Address of ADD: 0x6", "Address for MUL: 0x7") and EIP-197 ("Address: 0x8"): BN254;
# EIP-4844 POINT_EVALUATION_PRECOMPILE_ADDRESS `Bytes20(0x0A)`: a KZG proof over BLS12-381;
# EIP-2537 0x0b-0x11 (BLS12_G1ADD ... BLS12_MAP_FP2_TO_G2): BLS12-381; RIP-7212 P256VERIFY at
# `0x100`: ECDSA over secp256r1.
_PRECOMPILES = {
    6: ("Pairing", "BN254", "the BN254 ECADD precompile (EIP-196, 0x06)"),
    7: ("Pairing", "BN254", "the BN254 ECMUL precompile (EIP-196, 0x07)"),
    8: ("Pairing", "BN254", "the BN254 pairing check precompile (EIP-197, 0x08)"),
    10: ("Pairing", "BLS12-381", "the KZG point evaluation precompile (EIP-4844, 0x0a)"),
    **{n: ("Pairing", "BLS12-381", f"the BLS12-381 precompile {name} (EIP-2537, {n:#04x})")
       for n, name in ((0x0b, "BLS12_G1ADD"), (0x0c, "BLS12_G1MSM"), (0x0d, "BLS12_G2ADD"),
                       (0x0e, "BLS12_G2MSM"), (0x0f, "BLS12_PAIRING_CHECK"),
                       (0x10, "BLS12_MAP_FP_TO_G1"), (0x11, "BLS12_MAP_FP2_TO_G2"))},
    0x100: ("ECDSA", "P-256", "the P256VERIFY precompile (RIP-7212, 0x100)"),
}
_ADDRESS = r"(0x[0-9A-Fa-f]{1,40}|\d{1,3})"
# Yul `staticcall(gas, address, ...)`: the gas is a word, a call (`gas()`, `sub(gas(), 2000)`) or a
# number; Solidity `address(N).staticcall(` and `IPrecompile(address(N))`-free forms only.
_PRECOMPILE_CALL = re.compile(
    r"\bstaticcall\(\s*(?:\w+\((?:[^()]|\([^()]*\))*\)|\w+)\s*,\s*" + _ADDRESS + r"\s*,"
    r"|\baddress\(\s*" + _ADDRESS + r"\s*\)\s*\.\s*staticcall\b")


# Rows 564-566: OpenZeppelin's signature libraries in Solidity (contracts/utils/cryptography/*.sol).
# P256 ("secp256r1 (P-256)"), WebAuthn and the P-256 signers are ECDSA over P-256; RSA.pkcs1Sha256 and
# the RSA signers are RSA; ECDSA and SignatureChecker are the EVM's ECDSA, secp256k1 only (ecrecover).
# The using-for spelling `h.recover(sig)` only in a file that says `using ECDSA for`.
_SOL_SIGNATURES = (
    (re.compile(r"\b(?:P256\.(?:verify|verifyNative|verifySolidity|recovery|isValidPublicKey)|"
                r"WebAuthn\.(?:verify|tryDecodeAuth)|ERC7913P256Verifier|SignerP256|SignerWebAuthn)\b"),
     "ECDSA", "P-256", "OpenZeppelin's P256 / WebAuthn (secp256r1)"),
    (re.compile(r"\b(?:RSA\.pkcs1Sha256|SignerRSA|ERC7913RSAVerifier)\b"),
     "RSA", None, "OpenZeppelin's RSA (PKCS#1 v1.5)"),
    (re.compile(r"\b(?:ECDSA\.(?:recover|tryRecover|recoverCalldata|tryRecoverCalldata)|"
                r"SignatureChecker\.(?:isValidSignatureNow|isValidSignatureNowCalldata|"
                r"isValidERC1271SignatureNow|areValidSignaturesNow)|SignerECDSA)\b"),
     "ECDSA", "secp256k1", "OpenZeppelin's ECDSA / SignatureChecker (secp256k1)"),
)
_SOL_USING_ECDSA = re.compile(r"\busing\s+ECDSA\s+for\b")
_SOL_RECOVER_METHOD = re.compile(r"\.\s*(?:recover|tryRecover|recoverCalldata|tryRecoverCalldata)\s*\(")


def _solidity_signatures(findings: list[dict[str, Any]], lines: list[str],
                         rel_path: str) -> list[dict[str, Any]]:
    using = bool(_SOL_USING_ECDSA.search("\n".join(lines)))
    rules = _SOL_SIGNATURES + (((_SOL_RECOVER_METHOD, "ECDSA", "secp256k1",
                                 "OpenZeppelin's ECDSA through `using ECDSA for` (secp256k1)"),)
                               if using else ())
    added = []
    inside = False
    for n, line in enumerate(lines, 1):
        spans, inside = _comment_spans(line, ".sol", inside)
        code = _code_only(line, spans)
        if code.lstrip().startswith("import "):
            continue
        for pattern, family, curve, said in rules:
            if not pattern.search(code):
                continue
            held = next((f for f in findings + added if f["line"] == n and f["algorithm"] == family), None)
            if held is not None:
                if held.get("evidence_kind") not in ("ban",):
                    held["evidence_kind"] = "call"
                    held.pop("not_a_use_rule", None)
                if curve:
                    held["curve"] = curve
                continue
            item = {"path": rel_path, "line": n, "algorithm": family,
                    "description": f"{family} usage ({said})", "excerpt": line.strip()[:200],
                    "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            if curve:
                item["curve"] = curve
            added.append(item)
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 567: Vyper's built-ins `ecadd` and `ecmul` "Take two points on the Alt-BN128 curve" / "a point
# on the Alt-BN128 curve" (docs/built-in-functions.rst); `ecrecover` is read by the secp256k1 rule.
_VYPER_EC = re.compile(r"(?<![\w.])ec(?:add|mul)\s*\(")


def _vyper_curve_builtins(findings: list[dict[str, Any]], lines: list[str],
                          rel_path: str) -> list[dict[str, Any]]:
    added = []
    inside_doc = ""
    for n, line in enumerate(lines, 1):
        was_doc = bool(inside_doc)
        spans, _ = _comment_spans(line, ".vy", False)
        doc_spans, inside_doc = _docstring_spans(line, inside_doc)
        code = _code_only(line, spans + doc_spans)
        if was_doc or not _VYPER_EC.search(code):
            continue
        if any(f["line"] == n and f["algorithm"] == "Pairing" for f in findings):
            continue
        added.append({"path": rel_path, "line": n, "algorithm": "Pairing", "curve": "BN254",
                      "description": "Pairing usage (Vyper's ecadd / ecmul on Alt-BN128)",
                      "excerpt": line.strip()[:200], "evidence_kind": "call",
                      "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 590: circomlib's templates over Baby Jubjub (iden3/circomlib circuits/, 8852c3bc): the EdDSA
# verifiers of eddsa.circom, eddsamimc.circom, eddsamimcsponge.circom and eddsaposeidon.circom; the
# curve arithmetic of babyjub.circom ("Arithmetic on Baby Jubjub elliptic curve"), escalarmul*.circom
# and montgomery.circom. A template is used where it is instantiated -- `component x = T(...)`, an
# array element `xs[i] = T(...)`, or circom 2.1's anonymous `T(...)(...)` -- not on its `include`
# line nor in a `template T(...)` definition. Pedersen and Poseidon (hashes) are not read.
_CIRCOM_EDDSA = ("EdDSAVerifier", "EdDSAMiMCVerifier", "EdDSAMiMCSpongeVerifier",
                 "EdDSAPoseidonVerifier")
_CIRCOM_EC = ("BabyAdd", "BabyDbl", "BabyCheck", "BabyPbk", "EscalarMul", "EscalarMulAny",
              "EscalarMulFix", "Edwards2Montgomery", "Montgomery2Edwards", "MontgomeryAdd",
              "MontgomeryDouble")
_CIRCOM_TEMPLATE = re.compile(r"(?<![\w.])(" + "|".join(sorted(_CIRCOM_EDDSA + _CIRCOM_EC, key=len,
                                                                reverse=True)) + r")\s*\(")
_CIRCOM_NOT_A_USE = re.compile(r"^\s*(?:include|template|pragma)\b")


def _circom_templates(findings: list[dict[str, Any]], lines: list[str],
                      rel_path: str) -> list[dict[str, Any]]:
    kept = []
    added = []
    inside = False
    called: dict[int, str] = {}
    for n, line in enumerate(lines, 1):
        spans, inside = _comment_spans(line, ".circom", inside)
        code = _code_only(line, spans)
        if _CIRCOM_NOT_A_USE.match(code):
            continue
        m = _CIRCOM_TEMPLATE.search(code)
        if m:
            called[n] = m.group(1)
    for f in findings:
        # The generic rules read the template's name as a word (EdDSA, EC, ...): on a line of a
        # circomlib template the template says what it is.
        if f["line"] in called and f.get("evidence_kind") != "comment":
            continue
        kept.append(f)
    for n, name in called.items():
        eddsa = name in _CIRCOM_EDDSA
        item = {"path": rel_path, "line": n, "algorithm": "EdDSA" if eddsa else "EC",
                "curve": "BabyJubJub",
                "description": ("EdDSA usage (circomlib's " + name + ": a signature check over "
                                "Baby Jubjub)") if eddsa else
                               ("EC usage (circomlib's " + name + ": arithmetic on Baby Jubjub)"),
                "excerpt": lines[n - 1].strip()[:200], "evidence_kind": "call",
                "in_test_code": in_test_code(rel_path)}
        if eddsa:
            item["role"] = "signature"
            item["operation"] = "verify"
        added.append(item)
    return sorted(kept + added, key=lambda f: f["line"])


# Row 597 (decision of 25.11.2026): the word `kzg` in names -- a field `kzg_commitment`, its reads, a
# type `KzgSettings` -- gave a Pairing row on every line, hundreds in lighthouse. True, and noise:
# the rows of the word rule are one finding per file, on the first line, keeping the other lines.
# A call of c-kzg-4844 or rust_eth_kzg is another rule (PAIRING_EIP4844_KZG) and keeps its row.
# Uses and non-uses (a comment, a ban list, an import) are grouped apart, so a comment never stands
# for a use.
_KZG_NOT_A_USE = ("comment", "ban", "import")


def _kzg_word_one_per_file(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    word = [f for f in findings if f["algorithm"] == "Pairing"
            and f.get("description") == PAIRING_KZG_WORD]
    if len(word) < 2:
        return findings
    drop: set[int] = set()
    for use in (True, False):
        group = [f for f in word if (f.get("evidence_kind") not in _KZG_NOT_A_USE
                                     and not f.get("not_a_use_rule")) == use]
        if len(group) < 2:
            continue
        first = min(group, key=lambda f: f["line"])
        lines = sorted({f["line"] for f in group})
        first["same_name_lines"] = lines
        first["same_name_count"] = len(lines)
        drop.update(id(f) for f in group if f is not first)
    return [f for f in findings if id(f) not in drop]


def _evm_precompiles(findings: list[dict[str, Any]], lines: list[str],
                     rel_path: str) -> list[dict[str, Any]]:
    if "staticcall" not in "\n".join(lines):
        return findings
    added = []
    inside = False
    for n, line in enumerate(lines, 1):
        spans, inside_after = _comment_spans(line, ".sol", inside)
        code = _code_only(line, spans)
        inside = inside_after
        for m in _PRECOMPILE_CALL.finditer(code):
            raw = m.group(1) or m.group(2)
            number = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
            if number not in _PRECOMPILES:
                continue
            family, curve, said = _PRECOMPILES[number]
            if any(f["line"] == n and f["algorithm"] == family for f in findings + added):
                continue
            added.append({"path": rel_path, "line": n, "algorithm": family,
                          "description": f"{family} usage ({said})", "curve": curve,
                          "excerpt": line.strip()[:200], "evidence_kind": "call",
                          "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 983: a CryptoAPI provider type (Microsoft Learn, "Cryptographic Provider Types") names the
# family a CSP's key operations would use. `CryptAcquireContext(..., PROV_RSA_FULL,
# CRYPT_VERIFYCONTEXT)` only to call CryptGenRandom (PQClean, MAYO-C, SQIsign randombytes) uses
# no RSA; in a file with no key operation the provider type is not a use. Row 373's CryptGenKey
# with CALG_* carries its own family.
_CAPI_PROVIDER_TYPE = re.compile(
    r"carried by the identifier PROV_(?:RSA_FULL|RSA_AES|RSA_SIG|RSA_SCHANNEL|DSS|DSS_DH|DH_SCHANNEL|"
    r"EC_ECDSA_SIG|EC_ECNRA_SIG|EC_ECDSA_FULL|EC_ECNRA_FULL)$")
_CAPI_KEY_OPERATION = re.compile(
    r"\bCrypt(?:GenKey|ImportKey|ExportKey|GetUserKey|SignHash[AW]?|VerifySignature[AW]?|Encrypt|"
    r"Decrypt)\b")


def _capi_provider_type_alone(findings: list[dict[str, Any]],
                              lines: list[str]) -> list[dict[str, Any]]:
    if not any(_CAPI_PROVIDER_TYPE.search(f.get("description") or "") for f in findings):
        return findings
    if _CAPI_KEY_OPERATION.search("\n".join(lines)):
        return findings
    return [f for f in findings if not _CAPI_PROVIDER_TYPE.search(f.get("description") or "")]


# Row 980: Go's crypto/des holds DES and triple DES, and `des.BlockSize` / `des.KeySizeError` are
# the package's, as is its import path; so is RustCrypto des's WeakKeyError (Des and the Tdes* ciphers). In a file that
# constructs triple DES and never single DES, those shared names are not DES.
_DES_SHARED_NAME = re.compile(r"\bdes\.(?:BlockSize|KeySizeError)\b|\bdes::WeakKeyError\b|crypto/des\b|"
                              r"(?<![\w:])WeakKeyError\b")
_TRIPLE_DES_BUILT = re.compile(r"\bdes\.NewTripleDESCipher\b|\bTdes(?:Ede|Eee)[23]\b")
_SINGLE_DES_BUILT = re.compile(r"\bdes\.NewCipher\b|\bdes::Des\b|(?<![\w:])Des::new")


def _des_names_shared_with_3des(findings: list[dict[str, Any]],
                                lines: list[str]) -> list[dict[str, Any]]:
    if not any(f["algorithm"] == "DES" for f in findings):
        return findings
    text = "\n".join(lines)
    if not _TRIPLE_DES_BUILT.search(text) or _SINGLE_DES_BUILT.search(text):
        return findings
    rules = [p for fam, desc, p in ALGORITHM_PATTERNS if fam == "DES"]
    return [f for f in findings if not (
        f["algorithm"] == "DES" and f.get("evidence_kind") != "identifier"
        and 0 < f["line"] <= len(lines) and _DES_SHARED_NAME.search(lines[f["line"] - 1])
        and not any(r.search(_DES_SHARED_NAME.sub(" ", lines[f["line"] - 1])) for r in rules))]


# Rows 985 and 778: another scanner's detection rules (Semgrep `pattern*:`, a `match:` list of
# `call:`/`ref:` entries as ciphersift writes them, gitleaks/trufflehog `[[rules]]` + `regex`,
# `stopwords`, `keywords`) name every algorithm they look for and use none. Decided by the file's
# shape, never by its directory: a TLS setting under rules/ is still a setting.
_RULE_FILE_SHAPES = {
    ".yaml": ((r"^\s*(?:-\s+)?id\s*:", r"^\s*(?:-\s+)?pattern(?:s|-either|-inside|-not|-not-inside|"
               r"-regex|-sources|-sinks)?\s*:"),
              (r"^match\s*:\s*$", r"^\s*-\s*(?:call|ref|import|new|api)\s*:"),
              (r"^detectors\s*:", r"^\s*(?:regex|keywords)\s*:")),
    ".toml": ((r"^\[\[rules\]\]", r"^\s*regex\s*="),
              (r"^\[(?:rules\.)?allowlists?\]", r"^\s*stopwords\s*=")),
}
_RULE_FILE_SHAPES[".yml"] = _RULE_FILE_SHAPES[".yaml"]
_RULE_FILE_RES = {ext: [tuple(re.compile(p, re.MULTILINE) for p in shape) for shape in shapes]
                  for ext, shapes in _RULE_FILE_SHAPES.items()}
DETECTION_RULE = "detection_rule"


def _detection_rule_file(findings: list[dict[str, Any]], lines: list[str], ext: str) -> None:
    shapes = _RULE_FILE_RES.get(ext)
    if not shapes or not any(f.get("evidence_kind") not in ("comment", "ban") for f in findings):
        return
    text = "\n".join(lines)
    if not any(all(p.search(text) for p in shape) for shape in shapes):
        return
    for f in findings:
        if f.get("evidence_kind") not in ("comment", "ban"):
            f["evidence_kind"] = "comment"
            f["not_a_use_rule"] = DETECTION_RULE


# Row 984: in Python, `EllipticCurve(Fp2, [1, 0])` is SageMath's constructor (curve arithmetic,
# as in SQIsign's precomputation scripts), not the Java class java.security.spec.EllipticCurve this
# rule names; pyca's `ec.EllipticCurve` has its own rule.
_JAVA_EC_CLASS = "EC named by a Java/Bouncy Castle class"
_SAGE_EXT = frozenset({".py", ".sage", ".pyx", ".ipynb"})


def _sage_elliptic_curve(findings: list[dict[str, Any]], lines: list[str],
                         ext: str) -> list[dict[str, Any]]:
    # pyca's class is EllipticCurve too (`curve: type[EllipticCurve]`, certbot-ci): a file that
    # imports from cryptography keeps it.
    if ext not in _SAGE_EXT or "cryptography" in "\n".join(lines):
        return findings
    return [f for f in findings if not (
        f["description"] == _JAVA_EC_CLASS and 0 < f["line"] <= len(lines)
        and not re.search(r"\bECKey(?:PairGenerator)?\b", lines[f["line"] - 1]))]


# Row 984: a lower-case `ec_` name (`ec_curve_t`, `ec_copy_point`; SQIsign's isogeny arithmetic) is
# a project's own curve code. It carries EC only in a file that uses EC by some other evidence (an
# OpenSSL call beside OpenSSL's internal `ec_key_*` helpers); otherwise it is not EC at all.
_OWN_EC_NAME = re.compile(r"^EC carried by the identifier ec_")


def _own_ec_names(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not any(f["algorithm"] == "EC" and _OWN_EC_NAME.match(f["description"]) for f in findings):
        return findings
    if any(f["algorithm"] in ("EC", "ECDSA", "ECDH") and not _OWN_EC_NAME.match(f["description"])
           and f.get("evidence_kind") not in ("identifier", "comment", "ban") for f in findings):
        return findings
    return [f for f in findings if not (f["algorithm"] == "EC" and _OWN_EC_NAME.match(f["description"]))]


# Row 781: a package's own manifest names the package itself -- its `name`, its repository,
# homepage or bugs URL, a dependency on itself (`"bitcoinjs-lib": "."`). That is not a use of what
# the name carries (bitcoinjs-lib -> secp256k1); a dependent declaring it still is.
_OWN_MANIFESTS = frozenset({"package.json", "package-lock.json", "typedoc.json", "jsr.json",
                            "bower.json"})
_MANIFEST_NAME = re.compile(r'^\s*"name"\s*:\s*"([^"]+)"')
_SELF_LINK = re.compile(r'^\s*"([^"]+)"\s*:\s*"(?:\.|\./|file:\.?/?|link:\.?/?|workspace:\*?)"\s*,?\s*$')
_OWN_URL_KEYS = re.compile(r'^\s*"(?:url|homepage|bugs|repository)"\s*:')
OWN_PACKAGE_NAME = "own_package_name"
# `crypto_kem_keypair(pk, sk)` under `/* Kyber */`: the line is a call and not the comment that names its family.
FAMILY_NOT_PROVEN = "call_of_unproven_family"


def _own_package_name(findings: list[dict[str, Any]], lines: list[str], name: str) -> None:
    if name not in _OWN_MANIFESTS or not findings:
        return
    own = next((m.group(1) for m in map(_MANIFEST_NAME.match, lines[:40]) if m), None)
    if not own:
        return
    for f in findings:
        if f.get("evidence_kind") in ("comment", "ban") or not 0 < f["line"] <= len(lines):
            continue
        line = lines[f["line"] - 1]
        if own not in line:
            continue
        self_link = _SELF_LINK.match(line)
        if (_MANIFEST_NAME.match(line) or _OWN_URL_KEYS.match(line)
                or (self_link and self_link.group(1) == own)):
            f["evidence_kind"] = "comment"
            f["not_a_use_rule"] = OWN_PACKAGE_NAME


# Row 987: ML-KEM code keeps the reference implementation's internal names (`#define KYBER_N 256`,
# KYBER_SYMBYTES; PQClean crypto_kem/ml-kem-768). A bare Kyber name in a file under an ml-kem
# directory, or in PQClean's ML-KEM namespace, is ML-KEM under its old name. A round-3 Kyber
# identifier (pqcrystals_kyber, PQCLEAN_KYBER, OQS_KEM_alg_kyber, the draft TLS groups) has its own
# description and stays Kyber (row 8).
_ML_KEM_DIRECTORY = re.compile(r"(?:^|/)ml[-_]?kem[^/]*/", re.IGNORECASE)
_ML_KEM_NAMESPACE = re.compile(r"\bPQCLEAN_MLKEM\d")
KYBER_NAME_IN_ML_KEM = ("ML-KEM under its round-3 name Kyber (ML-KEM code, by its directory or "
                        "namespace)")


def _kyber_names_in_ml_kem_code(findings: list[dict[str, Any]], lines: list[str],
                                rel_path: str) -> None:
    if not any(f["algorithm"] == "Kyber" and f["description"] == KYBER_BY_NAME_ONLY for f in findings):
        return
    if not (_ML_KEM_DIRECTORY.search(rel_path) or _ML_KEM_NAMESPACE.search("\n".join(lines))):
        return
    for f in findings:
        if f["algorithm"] == "Kyber" and f["description"] == KYBER_BY_NAME_ONLY:
            f["algorithm"] = "ML-KEM"
            f["description"] = KYBER_NAME_IN_ML_KEM


def _pq_operations(findings: list[dict[str, Any]], lines: list[str],
                   rel_path: str) -> list[dict[str, Any]]:
    """Row 494: `operation` (keygen, encapsulate, decapsulate, sign, verify) on a call into a
    post-quantum KEM or signature API. The row of the line's family gets it; a line with none
    gets a row of the one KEM (or signature) family the file names elsewhere, with
    `family_named_at`. A file naming none or two gives nothing: not guessed."""
    text = "\n".join(lines)
    if names_none_of(text, _PQ_OPERATION_WORDS) or not _PQ_OPERATION_ANY.search(text):
        return findings
    added: list[dict[str, Any]] = []
    sodium = _SODIUM_HEADER.search(text)
    shown = without_comments(text, pathname.suffix(rel_path).lower()).split("\n")
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if not _PQ_OPERATION_ANY.search(shown[index]) or stripped.startswith(("//", "/*", "*", "#")):
            continue
        code = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group(0)), shown[index]).split("//")[0]
        for pattern, schemes in _PQ_OPERATION_CALLS:
            match = pattern.search(code)
            if not match:
                continue
            if (not _CALL_BEFORE.search(code[:match.start()].rstrip())
                    or _TYPED_ARGUMENT.search(code[match.end():])):
                break
            operation = _PQ_OPERATION_NAME[match.group(1)]
            line_no = index + 1
            here = [f for f in findings if f["line"] == line_no and f["algorithm"] in schemes
                    and f.get("evidence_kind") not in ("comment", "ban")]
            if here:
                for f in here:
                    f.setdefault("operation", operation)
                break
            named = {}
            for f in findings:
                if f["algorithm"] in schemes and f.get("evidence_kind") != "ban":
                    named.setdefault(f["algorithm"], []).append(f)
            if len(named) != 1:
                break
            family, rows = next(iter(named.items()))
            # The call runs, whatever names its family. Where only a comment (or an identifier) does,
            # the family is not proven: `family_named_by`, which notuse.py reads as not established.
            uses = [f for f in rows if f.get("evidence_kind") not in ("comment", "identifier")]
            basis = uses[0] if uses else rows[0]
            item = {"path": rel_path, "line": line_no, "algorithm": family,
                    "description": f"{family} {operation} call",
                    "excerpt": line.strip()[:200],
                    "evidence_kind": "call" if uses else basis["evidence_kind"],
                    "in_test_code": in_test_code(rel_path), "operation": operation,
                    "family_named_at": f"{rel_path}:{basis['line']}"}
            if not uses:
                item["not_a_use_rule"] = basis.get("not_a_use_rule", basis["evidence_kind"])
                if not (sodium and _SODIUM_SIGN_CALL.search(code)):     # libsodium's Ed25519: _sodium_signatures
                    item["family_named_by"] = basis["evidence_kind"]
                    item["not_a_use_rule"] = FAMILY_NOT_PROVEN
            # The set the naming lines give, read as _tag_parameter_sets reads a line.
            rule = _PARAMETER_SETS.get(family)
            sets = {rule[1](m) for f in rows for m in rule[0].finditer(f.get("excerpt") or "")
                    } if rule else set()
            if len(sets) == 1:
                item["parameter_set"] = sets.pop()
            added.append(item)
            break
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 484: an Android Keystore key's use and curve are in the KeyGenParameterSpec.Builder that
# initialises its generator, not on the getInstance line. Paired only where the file holds one
# builder. With no curve or size written, the Keystore's default EC size is 256 bits: AOSP
# AndroidKeyStoreKeyPairGeneratorSpi.java `EC_DEFAULT_KEY_SIZE = 256` (frameworks/base, main,
# read 15.11.2026); the developer documentation says only "an algorithm-specific default".
_KEYSTORE_GENERATOR = re.compile(r"\bgetInstance\([^)]*[\"']AndroidKeyStore[\"']\s*\)")
_KEYGEN_SPEC_BUILDER = re.compile(r"\bKeyGenParameterSpec\.Builder\s*\(")
_KEYSTORE_PURPOSE_USE = {"SIGN": "sign", "VERIFY": "sign", "ATTEST_KEY": "sign",
                         "AGREE_KEY": "key agreement", "ENCRYPT": "encrypt",
                         "DECRYPT": "encrypt", "WRAP_KEY": "encrypt"}
_KEYSTORE_PURPOSE = re.compile(r"\bPURPOSE_(SIGN|VERIFY|ATTEST_KEY|AGREE_KEY|ENCRYPT|DECRYPT|WRAP_KEY)\b")
_KEYSTORE_KEY_SIZE = re.compile(r"\.setKeySize\s*\(\s*(\d+)\s*\)")
_KEYSTORE_EC_DEFAULT = ("default: no curve or key size in the KeyGenParameterSpec, and the "
                        "Android Keystore's default EC key size is 256 bits (AOSP "
                        "AndroidKeyStoreKeyPairGeneratorSpi.java, EC_DEFAULT_KEY_SIZE = 256); "
                        "not written in the file")


def _android_keystore_spec(findings: list[dict[str, Any]], lines: list[str]) -> None:
    builders = [i for i, line in enumerate(lines) if _KEYGEN_SPEC_BUILDER.search(line)]
    if len(builders) != 1:
        return
    start = builders[0]
    end = next((i for i in range(start, min(start + 20, len(lines)))
                if re.search(r"\bbuild\s*\(\s*\)", lines[i])), None)
    if end is None:
        return
    spec = "\n".join(lines[start:end + 1])
    uses = {_KEYSTORE_PURPOSE_USE[p] for p in _KEYSTORE_PURPOSE.findall(spec)}
    curves = {f"P-{next(g for g in m.groups() if g)}" for m in _NIST_CURVE.finditer(spec)}
    sizes = {int(n) for n in _KEYSTORE_KEY_SIZE.findall(spec) if len(n) < 10}
    for f in findings:
        # The call may be split over lines, as in the developer documentation's examples.
        around = "\n".join(lines[max(f["line"] - 2, 0):f["line"] + 2])
        if (f.get("algorithm") not in ("EC", "RSA") or f.get("evidence_kind") in ("comment", "ban")
                or not _KEYSTORE_GENERATOR.search(around)):
            continue
        if uses and "key_use_in_block" not in f:
            f["key_use_in_block"] = " ".join(sorted(uses))
        # keysize/Java closure (zatv-a): an RSA key's modulus, "for RSA keys this sets the
        # modulus size" (KeyGenParameterSpec.Builder.setKeySize).
        if (f["algorithm"] == "RSA" and len(sizes) == 1 and f.get("key_size") in (None, "undetermined")
                and next(iter(sizes)) in registry._SIZES):
            f["key_size"] = next(iter(sizes))
        if f["algorithm"] != "EC" or f.get("curve"):
            continue
        if len(curves) == 1:
            f["curve"] = curves.pop()
        elif not curves and len(sizes) == 1 and sizes <= {224, 256, 384, 521}:
            f["curve"] = f"P-{sizes.pop()}"
        elif not re.search(r"\.set(?:AlgorithmParameterSpec|KeySize)\s*\(", spec):
            f["curve"], f["key_size"], f["curve_basis"] = "P-256", 256, _KEYSTORE_EC_DEFAULT


# BCryptGenerateKeyPair's dwLength, "The length, in bits, of the key" (Learn), for the key of the
# provider the file opened by its macro (CNG_MACRO_RULE). The handle is not followed: a file
# that opens one such provider and calls BCryptGenerateKeyPair once with a number gives that
# number to the provider's row; two of either give nothing.
_CNG_KEY_PAIR = re.compile(r"\bBCryptGenerateKeyPair\s*\([^,]*,[^,]*,\s*(\d{3,5})\s*,")


def _cng_key_pair_size(findings: list[dict[str, Any]], lines: list[str]) -> None:
    sizes = [int(m.group(1)) for line in lines if "BCryptGenerateKeyPair" in line
             for m in _CNG_KEY_PAIR.finditer(line)]
    providers = sum(line.count("BCryptOpenAlgorithmProvider(") for line in lines)
    opened = [f for f in findings if f.get("description") in
              {CNG_MACRO_RULE % fam for fam in ("RSA", "DSA", "DH")}]
    # one provider of any kind opened in the file, by macro or by string: else the handle the
    # call takes may be another's
    if (len(sizes) == 1 and len(opened) == 1 and providers == 1 and sizes[0] in registry._SIZES
            and "key_size" not in opened[0]):
        opened[0]["key_size"] = sizes[0]


# Rows 374, 375: a PowerShell statement over several lines. A line that ends in a backtick
# continues on the next (about_Parsing, "Line continuation"), and a hashtable splatted into a
# command holds its parameters one per line (New-SelfSignedCertificate's examples:
# `KeyAlgorithm = 'RSA'` and `KeyLength = 2048` inside `$params = @{ ... }`). An RSA, DSA or DH
# row with no size gets the size the whole statement or hashtable names. PowerShell files only:
# elsewhere a backtick at the end of a line is a Go raw string or a template literal.
_POWERSHELL_FILE = (".ps1", ".psm1", ".psd1")
_SPLAT_KEY_LENGTH = re.compile(r"^\s*KeyLength\s*=\s*(\d{3,5})\s*$", re.IGNORECASE)


def _powershell_statement_size(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> None:
    if not rel_path.lower().endswith(_POWERSHELL_FILE):
        return
    for f in findings:
        if (f.get("algorithm") not in ("RSA", "DSA", "DH") or f.get("key_size") not in (None, "undetermined")
                or f.get("evidence_kind") in ("comment", "ban")):
            continue
        first = last = f["line"] - 1
        while first > 0 and lines[first - 1].rstrip().endswith("`"):
            first -= 1
        while last + 1 < len(lines) and lines[last].rstrip().endswith("`"):
            last += 1
        size = key_size_on_line(" ".join(l.rstrip().rstrip("`") for l in lines[first:last + 1]), f["algorithm"])
        if size is None:
            # the @{ ... } the row's line is in
            start = next((i for i in range(f["line"] - 1, max(f["line"] - 30, -1), -1) if "@{" in lines[i]), None)
            # the hashtable's end is the first lone `}` after its `@{`; the row must be inside
            end = (next((i for i in range(start, min(start + 30, len(lines))) if lines[i].strip() == "}"), None)
                   if start is not None else None)
            if end is not None and start <= f["line"] - 1 <= end:
                found = {int(m.group(1)) for line in lines[start:end] for m in [_SPLAT_KEY_LENGTH.match(line)] if m}
                size = found.pop() if len(found) == 1 else None
        if size in registry._SIZES:
            f["key_size"] = size


# Row 376: Schannel's minimum key length for the TLS client, a DWORD under
# SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman (DH) or \PKCS (RSA): "To specify a minimum
# supported range of ... key bit length for the TLS client, create a ClientMinKeyBitLength
# entry" (Learn, TLS registry settings). In a .reg export, the value line is a row of that family
# with the length as its size: the weakest key the client accepts. ServerMinKeyBitLength is not
# on that page and is not read.
_REG_SECTION = re.compile(r"^\s*\[")
_SCHANNEL_KEX_SECTION = re.compile(r"\\SCHANNEL\\KeyExchangeAlgorithms\\(Diffie-Hellman|PKCS)\]\s*$", re.IGNORECASE)
_CLIENT_MIN_KEY_LENGTH = re.compile(r"^\s*\"ClientMinKeyBitLength\"\s*=\s*dword:([0-9A-Fa-f]{8})\s*$")


def _schannel_min_key_length(findings: list[dict[str, Any]], lines: list[str],
                             rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith(".reg"):
        return findings
    added, family = [], None
    for n, line in enumerate(lines, 1):
        if _REG_SECTION.match(line):
            section = _SCHANNEL_KEX_SECTION.search(line)
            family = ({"diffie-hellman": "DH", "pkcs": "RSA"}[section.group(1).lower()] if section else None)
            continue
        m = _CLIENT_MIN_KEY_LENGTH.match(line) if family else None
        if m and int(m.group(1), 16) in registry._SIZES:
            added.append({"path": rel_path, "line": n, "algorithm": family,
                          "description": f"{family} minimum key length of the Schannel TLS client",
                          "excerpt": line.strip()[:200], "evidence_kind": "declaration",
                          "key_size": int(m.group(1), 16), "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 371: .NET's AsymmetricAlgorithm.KeySize ("Gets or sets the size, in bits, of the key
# modulus"), set on a later line than the one that makes the key: `var rsa = RSA.Create();` then
# `rsa.KeySize = 1024;`. The size goes to the RSA or DSA row of the line that assigned that
# name, up to ten lines above, when that row has none.
_KEY_SIZE_PROPERTY = re.compile(r"\b([A-Za-z_]\w*)\.KeySize\s*=\s*(\d{3,5})\s*;")


def _dotnet_key_size_property(findings: list[dict[str, Any]], lines: list[str]) -> None:
    for index, line in enumerate(lines):
        m = _KEY_SIZE_PROPERTY.search(fold_sizes(line)) if "KeySize" in line else None
        if not m or int(m.group(2)) not in registry._SIZES:
            continue
        assigned = re.compile(rf"\b{re.escape(m.group(1))}\s*=(?!=)")
        for f in findings:
            if (f.get("algorithm") in ("RSA", "DSA") and 0 < index + 1 - f["line"] <= 10
                    and f.get("key_size") in (None, "undetermined")
                    and f.get("evidence_kind") not in ("comment", "ban")
                    and assigned.search(lines[f["line"] - 1])):
                f["key_size"] = int(m.group(2))


# keysize/C, keysize/Java (closure zatv-a, rows 393, 395): the size argument written as a name the
# file gives one number -- `int bits = 2048;`, `#define KEY_BITS 2048`, `static final int
# KEY_SIZE = 2048;`, `val bits = 2048` -- read as that number, on the line of the call; and the
# size rules asked again for every RSA, DSA or DH row still without a size, whatever rule made it
# (`EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, 1024)` came from one that never asked them). A name
# assigned twice, declared as a parameter, or set to something else stays unread.
_SIZE_CONSTANT = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*(\d{3,5})\s*\)?\s*(?://.*|/\*.*)?$|"
    r"(?:^|[\s(;{])(?:(?:static|final|const|constexpr|private|public|protected|internal|unsigned|signed|"
    r"long|short|int|Int|Long|size_t|uint32_t|uint16_t|word32|var|val|let|auto)\s+)+"
    r"([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*\(?\s*(\d{3,5})\s*\)?\s*;?\s*(?://.*)?$")


def size_constants(lines: list[str]) -> dict[str, int]:
    """The names this file gives one key size: assigned exactly once, to a number a key can
    have (a modulus, or the field of an EC curve), never assigned again or declared otherwise
    (a method's `int bits` parameter)."""
    found: dict[str, list[int]] = {}
    for line in lines:
        m = _SIZE_CONSTANT.search(fold_sizes(line)) if ("=" in line or "define" in line) else None
        if m:
            name, value = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            found.setdefault(name, []).append(int(value))
    text = "\n".join(lines)
    out = {}
    for name, values in found.items():
        if len(values) != 1 or values[0] not in registry._SIZES | _EC_FIELD_SIZES:
            continue
        assigned = len(re.findall(rf"(?<![\w.]){re.escape(name)}\s*=(?!=)", text))
        declared = len(re.findall(rf"\b(?:int|Int|long|Long|size_t|unsigned|short|uint32_t|word32)\s+{re.escape(name)}\b"
                                  rf"|\b{re.escape(name)}\s*:\s*(?:Int|Long)\b", text))
        defined = len(re.findall(rf"#\s*define\s+{re.escape(name)}\b", text))
        if assigned + defined == 1 and declared <= 1 and not _changed_later(name, text):
            out[name] = values[0]
    return out


def _changed_later(name: str, text: str) -> bool:
    """The name is changed after it is set -- `bits *= 2`, `bits += 1024`, `bits++` -- or its
    address goes to a call that may write it (`scanf("%d", &bits)`). OpenSSL's
    OSSL_PARAM_construct_*(key, &bits) only reads it (closure keysize/C, zatv-a)."""
    n = re.escape(name)
    if re.search(rf"(?<![\w.]){n}\s*(?:[-+*/%&|^]|<<|>>)=|(?:\+\+|--)\s*{n}\b|(?<![\w.]){n}\s*(?:\+\+|--)", text):
        return True
    for m in re.finditer(rf"&\s*{n}\b", text):
        call = re.search(r"(\w+)\s*\([^()]*$", text[max(0, m.start() - 200):m.start()])
        if not call or not call.group(1).startswith("OSSL_PARAM_construct_"):
            return True
    return False


def resolve_size_names(line: str, constants: dict[str, int]) -> str:
    """The line with each name of `constants` replaced by its number, where it is an argument
    (not a member, not a call, not the target of an assignment)."""
    if not constants:
        return line
    pattern = re.compile(r"(?<![\w.&])(" + "|".join(map(re.escape, constants)) + r")\b(?!\s*[(=.])")
    return pattern.sub(lambda m: str(constants[m.group(1)]), line)


def _size_through_a_name(findings: list[dict[str, Any]], lines: list[str]) -> None:
    constants = None
    for f in findings:
        if (f.get("algorithm") not in ("RSA", "DSA", "DH") or f.get("key_size") not in (None, "undetermined")
                or f.get("evidence_kind") in ("comment", "ban") or not 0 < f["line"] <= len(lines)):
            continue
        if constants is None:
            constants = size_constants(lines)
        size = key_size_on_line(resolve_size_names(lines[f["line"] - 1], constants), f["algorithm"])
        if size:
            f["key_size"] = size


# keysize/Java (closure zatv-a; rows 180, 395): the size a JCA generator is initialised with on a
# later line -- the KeyPairGenerator javadoc's own example, `keyGen = getInstance("DSA", "SUN");`
# then `keyGen.initialize(1024, random);` -- and AlgorithmParameterGenerator's `init(int size)`.
# The size goes to the row of the getInstance that assigned the name (or the line above it, a
# call split over two), when that name is initialised once before it is assigned again. EC's
# `initialize(256)` is the field size of the curve the provider picks: the size, not the curve.
_JCA_GENERATOR = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?=\s*(?:new\s+)?(?:java\.security\.)?"
    r"(KeyPairGenerator|AlgorithmParameterGenerator)\.getInstance\s*\(")
_EC_FIELD_SIZES = {160, 163, 192, 193, 224, 233, 239, 256, 283, 384, 409, 521, 571}


def _jca_initialised_later(findings: list[dict[str, Any]], lines: list[str]) -> None:
    constants = None
    for f in findings:
        if (f.get("algorithm") not in ("RSA", "DSA", "DH", "EC") or f.get("key_size") not in (None, "undetermined")
                or f.get("evidence_kind") in ("comment", "ban") or not 0 < f["line"] <= len(lines)):
            continue
        at = f["line"] - 1
        m = _JCA_GENERATOR.search(lines[at]) or (at > 0 and not lines[at - 1].rstrip().endswith(";")
                                                  and _JCA_GENERATOR.search(lines[at - 1]))
        if not m:
            continue
        name, engine = m.group(1), m.group(2)
        verb = "initialize" if engine == "KeyPairGenerator" else "init"
        call = re.compile(rf"(?<![\w.]){re.escape(name)}\.{verb}\s*\(\s*(\w+)\s*[,)]")
        again = re.compile(rf"(?<![\w.]){re.escape(name)}\s*=(?!=)")
        start = at if _JCA_GENERATOR.search(lines[at]) else at - 1
        calls = []
        for i in range(start, min(start + 40, len(lines))):
            text = lines[i][m.end():] if i == start else lines[i]
            if i > start and again.search(text):
                break
            calls += [c.group(1) for c in call.finditer(fold_sizes(text))]
        if len(calls) != 1:
            continue
        if constants is None:
            constants = size_constants(lines)
        value = calls[0] if calls[0].isdecimal() else str(constants.get(calls[0], ""))
        if not value.isdecimal() or len(value) >= 10:
            continue
        size = int(value)
        if size in (_EC_FIELD_SIZES if f["algorithm"] == "EC" else registry._SIZES):
            f["key_size"] = size


# keysize/C (closure zatv-a, row 400: "psa_set_key_bits lines have no evidence"): PSA Crypto sets
# a key's type and size on two lines of the same attributes, `psa_set_key_type(&attributes,
# PSA_KEY_TYPE_RSA_KEY_PAIR)` and `psa_set_key_bits(&attributes, 2048)` (psa/crypto.h). The bits
# line becomes a row of the type's family with that size, when the file sets that attributes
# variable's type once and its bits once. ECC: the curve where the family and size name one
# (SECP_R1 with 256/384/521).
_PSA_SET_TYPE = re.compile(
    r"\bpsa_set_key_type\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,\s*PSA_KEY_TYPE_(RSA|ECC|DH)_(?:KEY_PAIR|PUBLIC_KEY)\b"
    r"(?:\s*\(\s*(PSA_(?:ECC|DH)_FAMILY_\w+)\s*\))?")
_PSA_SET_BITS = re.compile(r"\bpsa_set_key_bits\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,\s*(?:\(\s*size_t\s*\)\s*)?(\w+)\s*\)")
_PSA_FAMILY = {"RSA": "RSA", "ECC": "EC", "DH": "DH"}


def _psa_key_bits(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not any("psa_set_key_bits" in line for line in lines):
        return findings
    types: dict[str, list[tuple[int, str, str | None]]] = {}
    bits: dict[str, list[tuple[int, str]]] = {}
    for n, line in enumerate(lines, 1):
        for m in _PSA_SET_TYPE.finditer(line):
            types.setdefault(m.group(1), []).append((n, _PSA_FAMILY[m.group(2)], m.group(3)))
        for m in _PSA_SET_BITS.finditer(line):
            bits.setdefault(m.group(1), []).append((n, m.group(2)))
    constants = size_constants(lines)
    added = []
    for name, set_bits in bits.items():
        if len(set_bits) != 1 or len(types.get(name, [])) != 1:
            continue
        (line_no, value), (type_line, family, ecc_family) = set_bits[0], types[name][0]
        size = int(value) if value.isdecimal() and len(value) < 10 else constants.get(value)
        if size not in (_EC_FIELD_SIZES if family == "EC" else registry._SIZES):
            continue
        if any(f["line"] == line_no and f.get("algorithm") == family for f in findings):
            continue
        item = {"path": rel_path, "line": line_no, "algorithm": family,
                "description": (f"{family} key size set by psa_set_key_bits, for the key type "
                                f"psa_set_key_type gives at line {type_line}"),
                "excerpt": lines[line_no - 1].strip()[:200], "evidence_kind": "call",
                "key_size": size, "in_test_code": in_test_code(rel_path)}
        if family == "EC" and ecc_family == "PSA_ECC_FAMILY_SECP_R1" and size in (256, 384, 521):
            item["curve"] = f"P-{size}"
        added.append(item)
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# keysize/C (closure zatv-a, row 400): wolfCrypt's wc_ecc_make_key(rng, keysize, key) and
# wc_ecc_make_key_ex(rng, keysize, key, curve_id) take the size in bytes ("keysize size of key to
# be created in bytes", wolfSSL manual, ECC): 32 is a 256-bit key. A literal, or a local the file
# assigns once.
_WC_ECC_MAKE_KEY = re.compile(r"\bwc_ecc_make_key(?:_ex)?\s*\(\s*[^,]*,\s*([A-Za-z_]\w*|\d+)\s*,")
_ECC_BYTES = {20: 160, 24: 192, 28: 224, 32: 256, 48: 384, 66: 521}


# sign/NET (closure zatv-a): a .NET sign or verify call on a key whose type is written where the
# name is made -- a parameter or local `ECDsa key`, `var signer = ECDsa.Create()`, `new DSACng()`,
# `cert.GetECDsaPrivateKey()`, a signature formatter `new RSAPKCS1SignatureFormatter(rsa)` -- and
# not on the call's line (Learn: RSA/ECDsa/DSA SignData, SignHash, VerifyData, VerifyHash,
# CreateSignature, VerifySignature; the formatters' CreateSignature/VerifySignature). The call
# line becomes a signature row of that family. A name given two families stays unread; so does a
# key passed to CertificateRequest, which signs the request with it.
_DOTNET_KEY_TYPE = {"RSA": "RSA", "RSACng": "RSA", "RSACryptoServiceProvider": "RSA", "RSAOpenSsl": "RSA",
                    "ECDsa": "ECDSA", "ECDsaCng": "ECDSA", "ECDsaOpenSsl": "ECDSA",
                    "DSA": "DSA", "DSACng": "DSA", "DSACryptoServiceProvider": "DSA", "DSAOpenSsl": "DSA",
                    "RSAPKCS1SignatureFormatter": "RSA", "RSAPKCS1SignatureDeformatter": "RSA",
                    "DSASignatureFormatter": "DSA", "DSASignatureDeformatter": "DSA"}
_DOTNET_KEY_TYPES = "|".join(sorted(_DOTNET_KEY_TYPE, key=len, reverse=True))
_DOTNET_KEY_NAMED = re.compile(
    rf"\b({_DOTNET_KEY_TYPES})\??\s+([A-Za-z_]\w*)\s*(?=[,)=;]|$)|"                       # typed
    rf"\b(?:var|Dim)\s+([A-Za-z_]\w*)\s*(?:As\s+New\s+|=\s*(?:new\s+)?)(?:System\.Security\.Cryptography\.)?"
    rf"({_DOTNET_KEY_TYPES})\s*(?:\.Create\s*)?\(|"                                            # made
    r"\b([A-Za-z_]\w*)\s*=\s*\w+\??\.Get(RSA|ECDsa|DSA)PrivateKey\s*\(")                      # a certificate's
_DOTNET_SIGN_CALL = re.compile(
    r"\b([A-Za-z_]\w*)!?\.(SignData|SignHash|VerifyData|VerifyHash|TrySignData|TrySignHash|CreateSignature|"
    r"VerifySignature)\s*\(")
_CERTIFICATE_REQUEST_KEY = re.compile(r"\b(?:new\s+CertificateRequest|CertificateRequest\s+\w+\s*=\s*new)\s*\([^,]*,\s*([A-Za-z_]\w*)\s*,")


def _dotnet_signing_receivers(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith((".cs", ".vb")) or not any(
            "Sign" in line or "Verify" in line or "CertificateRequest" in line for line in lines):
        return findings
    named: dict[str, set[tuple[str, int]]] = {}
    for n, line in enumerate(lines, 1):
        for m in _DOTNET_KEY_NAMED.finditer(line):
            if m.group(1):
                name, family = m.group(2), _DOTNET_KEY_TYPE[m.group(1)]
            elif m.group(3):
                name, family = m.group(3), _DOTNET_KEY_TYPE[m.group(4)]
            else:
                name, family = m.group(5), {"RSA": "RSA", "ECDsa": "ECDSA", "DSA": "DSA"}[m.group(6)]
            named.setdefault(name, set()).add((family, n))
    added = []
    for n, line in enumerate(lines, 1):
        calls = [(m.group(1), m.group(2)) for m in _DOTNET_SIGN_CALL.finditer(line)]
        calls += [(m.group(1), "CertificateRequest") for m in _CERTIFICATE_REQUEST_KEY.finditer(line)]
        for name, verb in calls:
            families = {f for f, _ in named.get(name, ())}
            if len(families) != 1:
                continue
            family = families.pop()
            at = min(k for f, k in named[name])
            row = next((f for f in findings + added if f["line"] == n and f.get("algorithm") == family), None)
            if row is not None:
                if family == "RSA" and row.get("role") in (None, "undetermined"):
                    row["role"] = "signature"
                continue
            item = {"path": rel_path, "line": n, "algorithm": family,
                    "description": f"{family} {'request signed with' if verb == 'CertificateRequest' else verb + ' on'} "
                                   f"the key {name}, of the type written at line {at}",
                    "excerpt": line.strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            if family == "RSA":
                item["role"] = "signature"
            added.append(item)
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 381 (symhash/NET closure, zatv-a): ECB mode on an AES object whatever its name -- the rule
# above reads only a receiver with "aes" in it. A name whose type is written where it is made
# (`Aes cipher`, `var alg = new AesManaged()`, `Aes.Create()`) and then `.Mode =
# [System.Security.Cryptography.]CipherMode.ECB` or `.EncryptEcb(` / `.DecryptEcb(` (Learn,
# CipherMode.ECB, SymmetricAlgorithm.EncryptEcb).
_DOTNET_AES_TYPES = r"Aes|AesManaged|AesCng|AesCryptoServiceProvider|Rijndael|RijndaelManaged"
_DOTNET_AES_NAMED = re.compile(
    rf"\b(?:{_DOTNET_AES_TYPES})\??\s+([A-Za-z_]\w*)\s*(?=[,)=;]|$)|"
    rf"\b(?:var|Dim)\s+([A-Za-z_]\w*)\s*(?:As\s+New\s+|=\s*(?:new\s+)?)(?:System\.Security\.Cryptography\.)?"
    rf"(?:{_DOTNET_AES_TYPES})\s*(?:\.Create\s*)?\(")
_DOTNET_ECB_USE = re.compile(
    r"\b([A-Za-z_]\w*)\.(?:Mode\s*=\s*(?:System\.Security\.Cryptography\.)?CipherMode\.ECB\b|(?:En|De)cryptEcb\s*\()")


def _dotnet_aes_ecb(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith((".cs", ".vb")) or not any("Ecb" in l or "ECB" in l for l in lines):
        return findings
    names = {m.group(1) or m.group(2) for line in lines for m in _DOTNET_AES_NAMED.finditer(line)}
    added = []
    for n, line in enumerate(lines, 1):
        if any(m.group(1) in names for m in _DOTNET_ECB_USE.finditer(line)) and not any(
                f["line"] == n and f.get("algorithm") == "AES-ECB" for f in findings):
            added.append({"path": rel_path, "line": n, "algorithm": "AES-ECB",
                          "description": "AES in ECB mode (.NET CipherMode.ECB or EncryptEcb) on an AES object",
                          "excerpt": line.strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 380 (symhash/NET closure, zatv-a): Rfc2898DeriveBytes without a HashAlgorithmName is
# PBKDF2 with SHA-1 -- also where the rule above, which wants the statement's `);` on the line,
# does not see it: `using (var k = new Rfc2898DeriveBytes(password, salt))` and a constructor
# whose arguments run over several lines. The arguments are read to the closing parenthesis.
_RFC2898_NEW = re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\(")


def _rfc2898_default_sha1(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith((".cs", ".vb")) or not any("Rfc2898DeriveBytes" in l for l in lines):
        return findings
    added = []
    for n, line in enumerate(lines, 1):
        for m in _RFC2898_NEW.finditer(line):
            depth, args = 1, ""
            text = "\n".join([line[m.end():]] + lines[n:n + 7])
            for ch in text:
                depth += ch == "("
                depth -= ch == ")"
                if depth == 0:
                    break
                args += ch
            if depth != 0 or "HashAlgorithmName" in args or any(
                    f["line"] == n and f.get("algorithm") == "SHA1" for f in findings + added):
                continue
            added.append({"path": rel_path, "line": n, "algorithm": "SHA1",
                          "description": "SHA-1 as the default hash of Rfc2898DeriveBytes (no HashAlgorithmName given)",
                          "excerpt": line.strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 379 (its note: "the backtick lines not"; symhash/NET closure, zatv-a): a PowerShell
# New-SelfSignedCertificate or Set-AuthenticodeSignature continued with backticks
# (about_Parsing, "Line continuation") whose -HashAlgorithm SHA1/MD5 is on a later line of the
# statement: a row of that hash on the -HashAlgorithm line.
_PS_TOOL_START = re.compile(r"\b(?:New-SelfSignedCertificate|Set-AuthenticodeSignature)\b", re.IGNORECASE)
_PS_HASH_ARGUMENT = re.compile(r"(?:^|\s)-HashAlgorithm\s+[\"']?(sha-?1|md5)\b", re.IGNORECASE)


def _powershell_continued_hash(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith(_POWERSHELL_FILE):
        return findings
    added = []
    for i, line in enumerate(lines):
        if not _PS_TOOL_START.search(line) or not line.rstrip().endswith("`"):
            continue
        j = i
        while j + 1 < len(lines) and lines[j].rstrip().endswith("`"):
            j += 1
            m = _PS_HASH_ARGUMENT.search(lines[j])
            family = ("MD5" if m.group(1).lower() == "md5" else "SHA1") if m else None
            if family and not any(f["line"] == j + 1 and f.get("algorithm") == family for f in findings + added):
                added.append({"path": rel_path, "line": j + 1, "algorithm": family,
                              "description": f"{family} named as the digest of a Windows signing or hashing tool",
                              "excerpt": lines[j].strip()[:200], "evidence_kind": "reference",
                              "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 379 (its note: "certreq .inf HashAlgorithm ... not"; symhash/NET closure, zatv-a): a certreq
# request file's [NewRequest] HashAlgorithm, the "Hash Algorithm to be used for this request"
# (Learn, certreq: sha256, sha384, sha512, sha1, md5, md4, md2). Only inside [NewRequest] of an
# .inf file.
_INF_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_INF_HASH = re.compile(r"^\s*HashAlgorithm\s*=\s*\"?(sha-?1|md5|md4|md2)\"?\s*(?:;.*)?$", re.IGNORECASE)
_INF_HASH_FAMILY = {"sha1": "SHA1", "sha-1": "SHA1", "md5": "MD5", "md4": "MD4", "md2": "MD2"}


def _certreq_request_hash(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.lower().endswith(".inf"):
        return findings
    added, section = [], None
    for n, line in enumerate(lines, 1):
        s = _INF_SECTION.match(line)
        if s:
            section = s.group(1).strip().lower()
            continue
        m = _INF_HASH.match(line) if section == "newrequest" else None
        if m:
            family = _INF_HASH_FAMILY[m.group(1).lower()]
            if not any(f["line"] == n and f.get("algorithm") == family for f in findings):
                added.append({"path": rel_path, "line": n, "algorithm": family,
                              "description": f"{family} as the hash of a certreq request ([NewRequest] HashAlgorithm)",
                              "excerpt": line.strip()[:200], "evidence_kind": "declaration",
                              "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


def _wolfcrypt_ecc_bytes(findings: list[dict[str, Any]], lines: list[str]) -> None:
    for f in findings:
        if (f.get("algorithm") != "EC" or f.get("key_size") not in (None, "undetermined")
                or f.get("evidence_kind") in ("comment", "ban") or not 0 < f["line"] <= len(lines)):
            continue
        m = _WC_ECC_MAKE_KEY.search(lines[f["line"] - 1])
        if not m:
            continue
        value = m.group(1)
        if not value.isdecimal():
            once = [a.group(1) for line in lines
                    for a in re.finditer(rf"(?<![\w.]){re.escape(value)}\s*=(?!=)\s*(\w+)", line)]
            value = once[0] if len(once) == 1 and not _changed_later(value, "\n".join(lines)) else ""
        if value.isdecimal() and len(value) < 10 and int(value) in _ECC_BYTES:
            f["key_size"] = _ECC_BYTES[int(value)]


# keysize/C (closure zatv-a, row 394): OpenSSL 3's key generation parameters, as the man7 pages'
# examples write them -- `OSSL_PARAM_construct_uint("bits", &bits)` (EVP_PKEY-RSA(7), "bits"
# (OSSL_PKEY_PARAM_RSA_BITS)) and `("pbits", &pbits)` (EVP_PKEY-DSA(7), EVP_PKEY-DH(7),
# OSSL_PKEY_PARAM_FFC_PBITS), the number in a local the file assigns once. The family is the
# macro's, or for the strings the one family the file's EVP_PKEY_CTX_new_from_name names.
_OSSL_SIZE_PARAM = re.compile(
    r"\bOSSL_PARAM_construct_u?int(?:32|64)?\s*\(\s*(\"bits\"|OSSL_PKEY_PARAM_RSA_BITS|\"pbits\"|"
    r"OSSL_PKEY_PARAM_FFC_PBITS)\s*,\s*&\s*([A-Za-z_]\w*)\s*\)")
_EVP_CTX_FAMILY = re.compile(r"\bEVP_PKEY_CTX_new_from_name\s*\([^,]*,\s*\"(RSA|RSA-PSS|DSA|DH|DHX|EC)\"")


def _ossl_param_size(findings: list[dict[str, Any]], lines: list[str], rel_path: str) -> list[dict[str, Any]]:
    if not any("OSSL_PARAM_construct_u" in line for line in lines):
        return findings
    named = {{"RSA-PSS": "RSA", "DHX": "DH"}.get(m.group(1), m.group(1))
             for line in lines for m in _EVP_CTX_FAMILY.finditer(line)}
    constants = size_constants(lines)
    added = []
    for n, line in enumerate(lines, 1):
        for m in _OSSL_SIZE_PARAM.finditer(line):
            key, size = m.group(1), constants.get(m.group(2))
            if key == "OSSL_PKEY_PARAM_RSA_BITS":
                family = "RSA"
            elif key == '"bits"':
                family = "RSA" if named == {"RSA"} else None
            else:
                ffc = named & {"DSA", "DH"}
                family = ffc.pop() if len(ffc) == 1 and len(named) == 1 else None
            if family is None or size not in registry._SIZES:
                continue
            row = next((f for f in findings if f["line"] == n and f.get("algorithm") == family), None)
            if row is not None:
                if row.get("key_size") in (None, "undetermined"):
                    row["key_size"] = size
                continue
            added.append({"path": rel_path, "line": n, "algorithm": family,
                          "description": f"{family} key size given as the OpenSSL key generation parameter {key}",
                          "excerpt": line.strip()[:200], "evidence_kind": "call", "key_size": size,
                          "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# keysize/Py (24.11.2026): the size or curve a Python library is asked for when it makes a key, read
# from the call's own arguments -- keyword or positional, the call over several lines, the value a
# literal or a name the file assigns one literal (every assignment of it the same). A name the file
# does not fix (a parameter) leaves the size undetermined. The pages read: cryptography.io (rsa
# generate_private_key(public_exponent, key_size), dsa generate_private_key(key_size) and
# generate_parameters(key_size), dh generate_parameters(generator, key_size), ec
# generate_private_key(curve) and derive_private_key(private_value, curve)); PyCryptodome
# RSA.generate(bits), DSA.generate(bits), ECC.generate(curve=); paramiko RSAKey.generate(bits),
# ECDSAKey.generate(curve=, bits=); pyOpenSSL PKey.generate_key(type, bits); M2Crypto
# RSA.gen_key(bits, e), DSA.gen_params(bits), DH.gen_params(plen, g), EC.gen_params(curve nid).
# A line with no row of the family gets one (`dsa.generate_parameters`, a bare imported
# generate_private_key, M2Crypto's calls were silent).
_PY_KEYGEN_CALLS = (
    # (call, family, size keyword, size position, curve keyword, curve position, what, needs)
    (r"\brsa\.generate_private_key", "RSA", "key_size", 1, None, None, "pyca rsa.generate_private_key", None),
    (r"\bdsa\.generate_(?:private_key|parameters)", "DSA", "key_size", 0, None, None,
     "pyca dsa.generate_private_key/generate_parameters", None),
    (r"\bdh\.generate_parameters", "DH", "key_size", 1, None, None, "pyca dh.generate_parameters", None),
    (r"\bec\.generate_private_key", "EC", None, None, "curve", 0, "pyca ec.generate_private_key", None),
    (r"\bec\.derive_private_key", "EC", None, None, "curve", 1, "pyca ec.derive_private_key", None),
    (r"(?<![\w.])RSA\.generate", "RSA", "bits", 0, None, None, "PyCryptodome RSA.generate",
     r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bRSA\b"),
    (r"(?<![\w.])DSA\.generate", "DSA", "bits", 0, None, None, "PyCryptodome DSA.generate",
     r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bDSA\b"),
    (r"(?<![\w.])ECC\.generate", "EC", None, None, "curve", None, "PyCryptodome ECC.generate",
     r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bECC\b"),
    (r"\bRSAKey\.generate", "RSA", "bits", 0, None, None, "paramiko RSAKey.generate", r"\bparamiko\b"),
    (r"\bECDSAKey\.generate", "ECDSA", "bits", None, "curve", None, "paramiko ECDSAKey.generate",
     r"\bparamiko\b"),
    (r"\.generate_key(?=\s*\((?:[^)]*?)\bTYPE_RSA\b)", "RSA", "bits", 1, None, None,
     "pyOpenSSL PKey.generate_key", r"\bOpenSSL\b"),
    (r"\.generate_key(?=\s*\((?:[^)]*?)\bTYPE_DSA\b)", "DSA", "bits", 1, None, None,
     "pyOpenSSL PKey.generate_key", r"\bOpenSSL\b"),
    (r"(?<![\w.])(?<!def )(?:rsa\.(?:key\.)?)?newkeys(?=\s*\()", "RSA", "nbits", 0, None, None, "python-rsa rsa.newkeys",
     r"(?m)^[ \t]*(?:import[ \t]+rsa\b|from[ \t]+rsa[ \t]+import\b)"),
    (r"\bRSA\.gen_key", "RSA", "bits", 0, None, None, "M2Crypto RSA.gen_key", r"\bM2Crypto\b"),
    (r"\bDSA\.gen_params", "DSA", "bits", 0, None, None, "M2Crypto DSA.gen_params", r"\bM2Crypto\b"),
    (r"\bDH\.gen_params", "DH", "plen", 0, None, None, "M2Crypto DH.gen_params", r"\bM2Crypto\b"),
    (r"\bEC\.gen_params", "EC", None, None, "curve", 0, "M2Crypto EC.gen_params", r"\bM2Crypto\b"),
)
# pyca's curve classes (cryptography.io, Elliptic Curves), PyCryptodome's ECC table names of the
# NIST curves, OpenSSL's NIDs as M2Crypto names them: (curve, size).
_PY_CURVES = {
    "SECP192R1": ("P-192", 192), "SECP224R1": ("P-224", 224), "SECP256R1": ("P-256", 256),
    "SECP384R1": ("P-384", 384), "SECP521R1": ("P-521", 521), "SECP256K1": ("secp256k1", 256),
    "BrainpoolP256R1": ("brainpoolP256r1", 256), "BrainpoolP320R1": ("brainpoolP320r1", 320),
    "BrainpoolP384R1": ("brainpoolP384r1", 384), "BrainpoolP512R1": ("brainpoolP512r1", 512),
    "NID_X9_62_prime192v1": ("P-192", 192), "NID_secp224r1": ("P-224", 224),
    "NID_X9_62_prime256v1": ("P-256", 256), "NID_secp384r1": ("P-384", 384),
    "NID_secp521r1": ("P-521", 521), "NID_secp256k1": ("secp256k1", 256),
}
_PYCRYPTODOME_CURVES = {name.lower(): curve for curve, names in (
    (("P-192", 192), ("NIST P-192", "p192", "P-192", "prime192v1", "secp192r1")),
    (("P-224", 224), ("NIST P-224", "p224", "P-224", "prime224v1", "secp224r1")),
    (("P-256", 256), ("NIST P-256", "p256", "P-256", "prime256v1", "secp256r1")),
    (("P-384", 384), ("NIST P-384", "p384", "P-384", "prime384v1", "secp384r1")),
    (("P-521", 521), ("NIST P-521", "p521", "P-521", "prime521v1", "secp521r1")),
) for name in names}
_PY_PYCA_BARE = re.compile(
    r"^\s*from\s+cryptography\.hazmat\.primitives\.asymmetric\.(rsa|dsa|dh|ec)\s+import\s+([^#\n]+)")
# A module-level assignment only (column 0): a local of another function, or a keyword line of an
# unrelated call (`    bits=1024`), is not the name a call reads (review, 24.11.2026).
_PY_LITERAL_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(.+?)\s*(?:#.*)?$")
_PY_DEF_PARAMS = re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)")


def _py_call_arguments(lines: list[str], index: int, start: int) -> list[str] | None:
    """The top-level arguments of the call whose `(` is at or after `start` on lines[index],
    read over up to six lines; None when it does not close."""
    text = lines[index][start:]
    for extra in lines[index + 1:index + 7]:
        if text.count("(") <= text.count(")") and "(" in text:
            break
        text += " " + extra.strip()
    open_at = text.find("(")
    if open_at < 0:
        return None
    depth, args, current = 0, [], ""
    for ch in text[open_at + 1:]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append(current.strip())
                return [a for a in args if a]
            depth -= 1
        if ch == "," and depth == 0:
            args.append(current.strip())
            current = ""
            continue
        current += ch
    return None


def _py_argument(args: list[str], keyword: str | None, position: int | None) -> str | None:
    if keyword:
        for a in args:
            m = re.match(rf"{keyword}\s*=(?!=)\s*(.+)$", a)
            if m:
                return m.group(1).strip()
    positional = [a for a in args if not re.match(r"[A-Za-z_]\w*\s*=(?!=)", a)]
    if position is not None and position < len(positional):
        return positional[position]
    return None


# Row 557 (25.11.2026): `gpg --batch --quick-gen-key ops@bank.example rsa3072 encrypt never` gave
# nothing, while openssl genrsa and ssh-keygen on the same file were read. The algorithm a GnuPG key
# generation names, as the GnuPG manual documents it (gnupg.org/documentation/manuals/gnupg, read
# 25.11.2026): `--quick-generate-key user-id [algo [usage [expire]]]` and `--quick-gen-key`, and
# `--quick-add-key fpr [algo ...]` (OpenPGP Key Management: "Supported algorithms are “rsa”, “dsa”,
# “elg”, “ed25519”, “cv25519”, and other ECC curves ... a string “rsa4096” requests that the key
# length is 4096 bits", the curves "in the format as used by key listings"); `--default-new-key-algo`
# "rsa2048/cert,sign+rsa2048/encr" (Esoteric Options); and the parameter file of `--generate-key
# --batch` (Unattended key generation: `Key-Type:` / `Subkey-Type:` "an OpenPGP algorithm number or
# a string with the algorithm name" -- "RSA=1, DSA=17" --, `Key-Length:` / `Subkey-Length:` in bits,
# `Key-Curve:` / `Subkey-Curve:`). "default", "future-default", "-" and "pqc" name what the gpg that
# runs chooses and are no family here. A row an earlier rule already made for the family on the
# line is given the size or curve, not a second row.
_GPG_QUICK = re.compile(
    r"\bgpg2?\b[^|;&\n]*?\s--quick-(?:gen(?:erate)?|add)-key\s+"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)\s+[\"']?([A-Za-z][\w-]*)")
_GPG_DEFAULT_ALGO = re.compile(r"(?:^|\s)(?:--)?default-new-key-algo\s+[\"']?([\w/,+-]+)")
_GPG_BATCH = re.compile(r"^\s*(Key|Subkey)-(Type|Length|Curve):\s*(\S+)")
_GPG_BATCH_TYPE = {"rsa": "RSA", "1": "RSA", "dsa": "DSA", "17": "DSA", "elg": "ElGamal",
                   "elg-e": "ElGamal", "16": "ElGamal", "ecdsa": "ECDSA", "19": "ECDSA",
                   "ecdh": "ECDH", "18": "ECDH", "eddsa": "EdDSA", "22": "EdDSA"}
# The curve names gpg's key listings use (`gpg --with-colons --list-config curve`).
_GPG_CURVES = {"ed25519": ("Ed25519", None, None), "ed448": ("Ed448", None, None),
               "cv25519": ("X25519", None, None), "cv448": ("X448", None, None),
               "nistp256": ("EC", 256, "P-256"), "nistp384": ("EC", 384, "P-384"),
               "nistp521": ("EC", 521, "P-521"),
               "brainpoolp256r1": ("EC", 256, "brainpoolP256r1"),
               "brainpoolp384r1": ("EC", 384, "brainpoolP384r1"),
               "brainpoolp512r1": ("EC", 512, "brainpoolP512r1"),
               "secp256k1": ("ECDSA", 256, "secp256k1")}
_GPG_ALGO = re.compile(r"^(rsa|dsa|elg)(\d{3,5})?$")
_SAME_FAMILY = {"EC": {"EC", "ECDSA", "ECDH"}, "ECDSA": {"EC", "ECDSA", "ECDH"},
                "ECDH": {"EC", "ECDSA", "ECDH"}, "Ed25519": {"Ed25519", "EdDSA"},
                "Ed448": {"Ed448", "EdDSA"}}


def _gpg_algo(word: str) -> tuple[str, int | None, str | None] | None:
    low = word.lower()
    m = _GPG_ALGO.match(low)
    if m:
        family = {"rsa": "RSA", "dsa": "DSA", "elg": "ElGamal"}[m.group(1)]
        return family, int(m.group(2)) if m.group(2) else None, None
    return _GPG_CURVES.get(low)


def _gpg_key_generation(findings: list[dict[str, Any]], lines: list[str],
                        rel_path: str) -> list[dict[str, Any]]:
    if not any("gpg" in line or "-key-algo" in line or "ey-Type:" in line for line in lines):
        return findings
    # (line, family, size, curve, what, the Key-Curve line of an ECC key in a parameter file)
    wanted: list[list[Any]] = []
    batch: dict[str, Any] | None = None
    # A parameter file is read as one where the file says it is gpg's (a control statement, a
    # name parameter, or the command that takes it).
    parameter_file = any(w in line for line in lines for w in (
        "%commit", "Name-Real:", "Name-Email:", "--generate-key", "--gen-key"))
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        m = _GPG_QUICK.search(line)
        algo = _gpg_algo(m.group(1)) if m else None
        if algo:
            wanted.append([n, *algo, "the algorithm of a gpg key generation "
                                     "(--quick-generate-key / --quick-add-key)", None])
        m = _GPG_DEFAULT_ALGO.search(line)
        for part in m.group(1).split("+") if m else ():
            algo = _gpg_algo(part.split("/", 1)[0])
            if algo:
                wanted.append([n, *algo, "the algorithm of gpg's new keys "
                                         "(--default-new-key-algo)", None])
        m = _GPG_BATCH.match(line) if parameter_file else None
        if not m:
            continue
        which, field, value = m.group(1), m.group(2), m.group(3).lower()
        if field == "Type":
            family = _GPG_BATCH_TYPE.get(value)
            batch = {"which": which, "row": None}
            if family:
                batch["row"] = [n, family, None, None, f"the {which.lower()} type of a gpg key "
                                f"generation parameter file ({which}-Type)", None]
                wanted.append(batch["row"])
        elif batch and batch["which"] == which and batch["row"]:
            row = batch["row"]
            if field == "Length" and value.isdecimal() and len(value) < 10 and row[1] in ("RSA", "DSA"):
                row[2] = int(value)
            elif field == "Curve" and value in _GPG_CURVES and row[1] in ("ECDSA", "ECDH", "EdDSA"):
                family, row[2], row[3] = _GPG_CURVES[value]
                # The curve names the family where the type does not: EdDSA on ed25519 is
                # Ed25519, ECDH on cv25519 is X25519; ECDSA and ECDH on a NIST curve stay so.
                if family not in ("EC", "ECDSA"):
                    row[1] = family
                row[5] = n
    # The key of a parameter file is one row on its Type line: the generic rows its type and curve
    # words made on the two lines are that key, and are replaced by it.
    ecc = {"EC", "ECDSA", "ECDH", "EdDSA", "Ed25519", "Ed448", "X25519", "X448"}
    replaced = {(row[0], f) for row in wanted if row[5] for f in ecc} | {
        (row[5], f) for row in wanted if row[5] for f in ecc}
    if replaced:
        findings = [f for f in findings if (f["line"], f.get("algorithm")) not in replaced]
    added: list[dict[str, Any]] = []
    for n, family, size, curve, said, curve_line in wanted:
        held = [] if curve_line else [f for f in findings if f["line"] == n and f.get(
            "algorithm") in _SAME_FAMILY.get(family, {family})]
        for f in held:
            if size and f.get("key_size") in (None, "undetermined"):
                f["key_size"] = size
            if curve and not f.get("curve"):
                f["curve"] = curve
        if held or any(a["line"] == n and a["algorithm"] == family for a in added):
            continue
        added.append({"path": rel_path, "line": n, "algorithm": family,
                      "description": f"{family} as {said}",
                      "excerpt": lines[n - 1].strip()[:200], "evidence_kind": "declaration",
                      "in_test_code": in_test_code(rel_path),
                      **({"key_size": size} if size else {}), **({"curve": curve} if curve else {})})
    return sorted(findings + added, key=lambda f: f["line"]) if added or replaced else findings


# Row 703: Go's crypto/ecdh (go doc, go 1.22.2): a Curve's GenerateKey "generates a random
# PrivateKey", NewPrivateKey and NewPublicKey "check that key is valid", and the exchange is
# (*PrivateKey).ECDH(remote). A Go file that names an ecdh curve and never generates or takes a
# private key nor calls ECDH validates public keys (Boulder's linters check an ECDSA
# certificate key with NewPublicKey): its rows on the ecdh lines are EC, with no exchange.
_GO_ECDH_LINE = re.compile(r"\becdh\.(?:P256|P384|P521|X25519)\s*\(\s*\)|\becdh\.Curve\b|"
                           r"\.NewPublicKey\s*\(|\"crypto/ecdh\"")
_GO_ECDH_EXCHANGE = re.compile(r"\.(?:GenerateKey|NewPrivateKey|ECDH)\s*\(|\becdh\.PrivateKey\b")
GO_ECDH_VALIDATION = ("EC public key validated with Go crypto/ecdh (NewPublicKey; the file "
                      "generates no key and calls no ECDH)")


def _go_ecdh_point_validation(findings: list[dict[str, Any]], lines: list[str],
                              rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.endswith(".go") or not any("ecdh." in line for line in lines):
        return findings
    text = "\n".join(lines)
    if '"crypto/ecdh"' not in text or _GO_ECDH_EXCHANGE.search(text):
        return findings
    marked = {n for n, line in enumerate(lines, 1) if _GO_ECDH_LINE.search(line)}
    out: list[dict[str, Any]] = []
    kept: set[int] = set()
    for f in findings:
        if (f["line"] in marked and f.get("algorithm") in ("EC", "ECDH")
                and f.get("evidence_kind") not in ("comment", "ban", "identifier")):
            if f["line"] in kept:
                continue
            kept.add(f["line"])
            f = {**f, "algorithm": "EC", "description": GO_ECDH_VALIDATION}
        out.append(f)
    return out


def _tool_key_generation(findings: list[dict[str, Any]], lines: list[str],
                         rel_path: str) -> list[dict[str, Any]]:
    """Row 675: keytool -genkeypair and cosign generate-key-pair, one row each, as gpg's are."""
    if not any("keytool" in line or "generate-key-pair" in line for line in lines):
        return findings
    added: list[dict[str, Any]] = []
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        k = _keytool_generation(line)
        got = ((k[0], k[1], k[2], "the algorithm of a keytool key generation (-genkeypair -keyalg)")
               if k else ("ECDSA", 256, "P-256", "a cosign key generation (generate-key-pair: "
                                                 "ECDSA P-256 by default)")
               if _COSIGN_GEN.search(line) and _cosign_generation(line) else None)
        if not got:
            continue
        family, size, curve, said = got
        held = [f for f in findings if f["line"] == n and f.get("algorithm") in
                _SAME_FAMILY.get(family, {family})]
        for f in held:
            if size and f.get("key_size") in (None, "undetermined"):
                f["key_size"] = size
            if curve and not f.get("curve"):
                f["curve"] = curve
        if held:
            continue
        added.append({"path": rel_path, "line": n, "algorithm": family,
                      "description": f"{family} as {said}",
                      "excerpt": line.strip()[:200], "evidence_kind": "declaration",
                      "in_test_code": in_test_code(rel_path),
                      **({"key_size": size} if size else {}), **({"curve": curve} if curve else {})})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 594 (25.11.2026): a JOSE token accepted or made with no verified signature. PyJWT's
# `options={"verify_signature": False}` gave nothing, `algorithms=["none", "RS256"]` named only RSA,
# jsonwebtoken's `algorithms: ['none']` and `{algorithm: 'none'}` and YAML `algorithm: none` gave
# nothing. "An Unsecured JWS uses the "alg" value "none"" (RFC 7518 section 3.6). Each library's
# documented spelling (pages read 25.11.2026): PyJWT ("you can set the verify_signature option to
# False"; python-jose takes the same options and has get_unverified_claims), jsonwebtoken ("none |
# No digital signature or MAC value included"; decode "Returns the decoded payload without
# verifying"), jose by panva (UnsecuredJWT, decodeJwt "without validating its JWS Signature"),
# Nimbus (Algorithm.NONE, PlainJWT), jjwt (unsecured(), parseUnsecuredClaims/-Content and the
# deprecated parseClaimsJwt/parseContentJwt, Jwts.SIG.NONE), golang-jwt (SigningMethodNone,
# UnsafeAllowNoneSignatureType, ParseUnverified). "none" is read only inside an algorithm setting or
# argument, never as any string. The family JWT-unverified is classified deprecated_weak: there is
# no signature for a quantum computer to break, and anyone can make a token this accepts.
_JOSE_NONE_LIST = re.compile(r"\balgorithms\s*[=:]\s*\[[^\]]*[\"']none[\"']")
_JOSE_NONE_ONE = re.compile(r"\balgorithm\s*[=:]\s*[\"']none[\"']")
_JOSE_UNVERIFIED = re.compile(
    r"\boptions\s*=\s*\{[^}]*[\"']verify_signature[\"']\s*:\s*False\b|"
    r"\bget_unverified_claims\s*\(|"
    r"\bjwt\.(?:SigningMethodNone|UnsafeAllowNoneSignatureType)\b|\.ParseUnverified\s*\(")
# jose by panva, read in a JS/TS file that imports it (auth0's java-jwt has its own decodeJwt, and
# the library's own sources define these names).
_JOSE_PANVA = re.compile(r"\bUnsecuredJWT\b|\bdecodeJwt\s*\(")
_JS_IMPORTS_JOSE = re.compile(r"""from\s+['"]jose(?:/[^'"]*)?['"]|require\(\s*['"]jose(?:/[^'"]*)?['"]\s*\)""")
# "none" and verify_signature are read only in a file that imports a JOSE library.
_IMPORTS_A_JOSE_LIBRARY = re.compile(
    r"^\s*(?:import|from)\s+(?:jwt|jose|jwcrypto|authlib|josepy)\b|"
    r"""from\s+['"](?:jsonwebtoken|jose|jws|express-jwt)(?:/[^'"]*)?['"]|"""
    r"""require\(\s*['"](?:jsonwebtoken|jose|jws|express-jwt)(?:/[^'"]*)?['"]\s*\)""", re.M)
# The guard: a file none of whose text could match any spelling is passed over in one search.
_JOSE_GUARD = re.compile(
    r"""['"]none['"]|[:=]\s*['"]?none\b|verify_signature|[Uu]nverified|[Uu]nsecured|decodeJwt|"""
    r"""PlainJWT|\.NONE\b|ClaimsJwt|ContentJwt|SigningMethodNone|AllowNone|jsonwebtoken|['"]jws['"]""")
# Every alternative holds one of these, in some case.
_JOSE_GUARD_WORDS = ("none", "verify_signature", "nverified", "nsecured", "decodejwt", "plainjwt", "claimsjwt",
                     "contentjwt", "jsonwebtoken", "jws")
# Names other APIs could share, read only in a file of that library: Nimbus (com.nimbusds), jjwt
# (io.jsonwebtoken, Jwts).
_JOSE_NIMBUS = re.compile(r"\bAlgorithm\.NONE\b|\bPlainJWT\b")
_JOSE_JJWT = re.compile(r"\.unsecured\(\s*\)|"
                        r"\.parse(?:Unsecured(?:Claims|Content)|ClaimsJwt|ContentJwt)\s*\(|"
                        r"\bJwts\.SIG\.NONE\b")
_JS_REQUIRE_LINE = re.compile(r"(?:const|let|var)\s+[\w{}\s,:]+=\s*require\(")
_JOSE_CALL = re.compile(r"\b(?:jwt|jws|jose)\.(?:encode|decode|sign|verify)\s*\(")
_JOSE_SETTING_NONE = re.compile(
    r"^\s*([\w.-]*?alg(?:orithm)?s?)\s*[:=]\s*[\"']?none[\"']?\s*(?:#.*)?$", re.IGNORECASE)
_JOSE_CONTEXT = re.compile(r"jwt|jws|jose|token|oidc|oauth", re.IGNORECASE)
# The names a file binds jsonwebtoken and jws to (the positive control on OWASP Juice Shop,
# 25.11.2026: `import { decode } from 'jsonwebtoken'` and `jws.decode(...)` were missed): a default or
# namespace import, a named import (`{ decode as peek }`), a require, destructured or not.
_JS_IMPORT_BINDING = re.compile(r"""^\s*import\s+(.+?)\s+from\s+['"](jsonwebtoken|jws)['"]""")
_JS_REQUIRE_BINDING = re.compile(
    r"""^\s*(?:const|let|var)\s+(.+?)\s*=\s*require\(\s*['"](jsonwebtoken|jws)['"]\s*\)""")
# Python: `import jwt as x`, `from jose import jwt as x`, `from jwt import encode`; Go: an import alias of
# golang-jwt (or its predecessor dgrijalva/jwt-go).
_PY_MODULE_ALIAS = re.compile(r"^\s*import\s+(?:jwt|jose\.jwt|jose\.jws)\s+as\s+(\w+)")
_PY_FROM_JOSE = re.compile(r"^\s*from\s+jose\s+import\s+(.+)")
_PY_FROM_NAMES = re.compile(r"^\s*from\s+(?:jwt|jose\.jwt|jose\.jws)\s+import\s+(.+)")
_GO_JWT_ALIAS = re.compile(
    r'^\s*(?:import\s+)?([A-Za-z_]\w*)\s+"github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go)(?:/v\d+)?"')
_UNSIGNED = ("an Unsecured JWS: the token is accepted or made with no signature (alg \"none\", "
             "RFC 7518 section 3.6), so anyone can make one this accepts")
_UNVERIFIED = ("a JWT read without verifying its signature, and no verification follows in the "
               "same block: what it claims is not authenticated, so anyone can forge it")
_VERIFIED_AFTER = ("a JWT decoded at this line without verifying its signature; a verification "
                   "follows in the same block at line {line} (verified_after), so this row does not "
                   "say the token is accepted unverified -- only that this line reads it unverified")


def _js_bindings(lines: list[str]) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """(module alias -> library, local name -> (library, exported name)) for jsonwebtoken and jws."""
    modules: dict[str, str] = {}
    named: dict[str, tuple[str, str]] = {}
    for line in lines:
        m = _JS_IMPORT_BINDING.match(line) or _JS_REQUIRE_BINDING.match(line)
        if not m:
            continue
        clause, lib = m.group(1).strip(), m.group(2)
        braces = re.search(r"\{([^}]*)\}", clause)
        if braces:
            for part in braces.group(1).split(","):
                bits = re.split(r"\s+as\s+|\s*:\s*", part.strip())
                if bits and bits[0]:
                    named[bits[-1]] = (lib, bits[0])
            clause = clause[:braces.start()] + clause[braces.end():]
        for alias in re.findall(r"(?:\*\s*as\s+)?([A-Za-z_$][\w$]*)", clause.replace("type ", "")):
            modules[alias] = lib
    return modules, named


def _alternation(names) -> str:
    return "|".join(re.escape(n) for n in sorted(names)) or r"(?!x)x"


def _verified_after(lines: list[str], n: int, verify: re.Pattern, python: bool) -> int | None:
    """The line, after line n and in the block it is in, that verifies a token; None if none does.
    A line at the top of a file, or a block that closes on the line itself, has no block after it
    (a decode in one one-line export and a verify in the next are two functions)."""
    if python:
        indent = len(lines[n - 1]) - len(lines[n - 1].lstrip())
        if indent == 0:
            return None
        for k in range(n, min(len(lines), n + 60)):
            text = lines[k]
            if text.strip() and len(text) - len(text.lstrip()) < indent:
                return None
            if verify.search(text):
                return k + 1
        return None
    outer = sum(t.count("{") - t.count("}") for t in lines[:n - 1])
    depth = lines[n - 1].count("{") - lines[n - 1].count("}")
    if outer + min(depth, 0) <= 0 or lines[n - 1].rstrip().endswith("}"):
        return None
    for k in range(n, min(len(lines), n + 60)):
        text = lines[k]
        if verify.search(text):
            return k + 1
        depth += text.count("{") - text.count("}")
        if depth < 0:
            return None
    return None


def _jose_unverified(findings: list[dict[str, Any]], lines: list[str],
                     rel_path: str) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    if names_none_of(text, _JOSE_GUARD_WORDS) or not _JOSE_GUARD.search(text):
        return findings
    jose_file = bool(_IMPORTS_A_JOSE_LIBRARY.search(text))
    js = rel_path.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"))
    python = rel_path.endswith(".py")
    go = rel_path.endswith(".go")
    config = confidence_is_config(rel_path)
    panva = js and bool(_JS_IMPORTS_JOSE.search(text))
    nimbus = "nimbusds" in text
    jjwt = any("jsonwebtoken" in line or "Jwts" in line for line in lines) and not js
    modules, named = _js_bindings(lines) if js else ({}, {})
    py_modules, py_named = {"jwt", "jws"}, set()
    go_modules = {"jwt"}
    for line in lines:
        if python:
            m = _PY_MODULE_ALIAS.match(line)
            if m:
                py_modules.add(m.group(1))
            m = _PY_FROM_JOSE.match(line)
            for part in (m.group(1).split(",") if m else ()):
                bits = part.split(" as ")
                if bits[0].strip() in ("jwt", "jws"):
                    py_modules.add(bits[-1].strip())
            m = _PY_FROM_NAMES.match(line)
            for part in (m.group(1).replace("(", " ").replace(")", " ").split(",") if m else ()):
                bits = part.split(" as ")
                if bits[0].strip() in ("encode", "decode", "sign", "verify"):
                    py_named.add(bits[-1].strip())
        if go:
            m = _GO_JWT_ALIAS.match(line)
            if m:
                go_modules.add(m.group(1))
    js_mods = _alternation(modules)
    js_decode = re.compile(
        rf"(?<![\w.$])(?:{js_mods})\.decode\s*\(|(?<![\w.$])(?:"
        + _alternation(k for k, v in named.items() if v[1] == "decode") + r")\s*\(")
    calls = re.compile(
        _JOSE_CALL.pattern + rf"|(?<![\w.$])(?:{js_mods}|{_alternation(py_modules)})\."
        r"(?:encode|decode|sign|verify|createSign)\s*\(|(?<![\w.$])(?:"
        + _alternation([k for k, v in named.items() if v[1] in ("sign", "verify")] + list(py_named))
        + r")\s*\(")
    jws_header_none = re.compile(r"\balg\s*:\s*[\"']none[\"']") if "jws" in modules.values() else None
    go_none = re.compile(rf"(?<![\w.])(?:{_alternation(go_modules)})\."
                         r"(?:SigningMethodNone|UnsafeAllowNoneSignatureType)\b")
    verify = re.compile(
        rf"(?<![\w.$])(?:{js_mods})\.verify\s*\(|(?<![\w.$])(?:"
        + _alternation(k for k, v in named.items() if v[1] == "verify")
        + r")\s*\(|\b(?:jwtVerify|compactVerify|flattenedVerify)\s*\(|"
        + (rf"(?<![\w.])(?:{_alternation(py_modules)})\.decode\s*\((?![^)]*verify_signature)"
           r"[^)]*\balgorithms\s*=" if python else r"\.Parse(?:WithClaims)?\s*\("))
    added = []
    for n, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if (not stripped or stripped.startswith(("#", "//", "*", "/*", "import ", "from "))
                or _JS_REQUIRE_LINE.match(stripped)):
            continue
        said = decode = None
        if (jose_file and (_JOSE_NONE_LIST.search(line) or (_JOSE_NONE_ONE.search(line)
                                                            and calls.search(line)))) or (
                jws_header_none and jws_header_none.search(line) and calls.search(line)):
            said = _UNSIGNED
        elif go and go_none.search(line):
            said = _UNSIGNED
        elif ((_JOSE_UNVERIFIED.search(line) and (jose_file or go))
              or ((panva or "jose." in line) and js and _JOSE_PANVA.search(line))
              or (nimbus and _JOSE_NIMBUS.search(line)) or (jjwt and _JOSE_JJWT.search(line))):
            if (re.search(r"NONE|None|Unsecured|unsecured|PlainJWT", line)
                    and not re.search(r"verify_signature|decodeJwt|ParseUnverified", line)):
                said = _UNSIGNED
            else:
                said = decode = _UNVERIFIED
        elif js and (modules or named) and js_decode.search(line):
            said = decode = _UNVERIFIED
        elif config:
            m = _JOSE_SETTING_NONE.match(line)
            if m and (_JOSE_CONTEXT.search(m.group(1)) or any(
                    _JOSE_CONTEXT.search(lines[k]) for k in range(max(0, n - 4), n - 1))):
                said = _UNSIGNED
        if not said:
            continue
        row = {"path": rel_path, "line": n, "algorithm": "JWT-unverified",
               "excerpt": stripped.strip()[:200],
               "evidence_kind": "declaration" if config else "call",
               "in_test_code": in_test_code(rel_path)}
        # A decode that a verification follows in the same block (Juice Shop routes/verify.ts:119):
        # the row says what the line does and where the verification is, not that the token is
        # accepted unverified.
        after = _verified_after(lines, n, verify, python) if decode else None
        if after:
            said = _VERIFIED_AFTER.format(line=after)
            row["verified_after"] = f"{rel_path}:{after}"
        row["description"] = said[0].upper() + said[1:]
        added.append(row)
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


def confidence_is_config(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1].lower()
    return "." not in name or "." + name.rsplit(".", 1)[-1] not in SOURCE_EXTENSIONS


def _python_key_generation(findings: list[dict[str, Any]], lines: list[str],
                           rel_path: str) -> list[dict[str, Any]]:
    if not rel_path.endswith(".py"):
        return findings
    text = "\n".join(lines)
    if not re.search(r"generate|gen_key|gen_params|derive_private_key|newkeys", text):
        return findings
    # Names the file assigns, each with the one value every assignment gives it.
    assigned: dict[str, str | None] = {}
    for line in lines:
        m = _PY_LITERAL_ASSIGN.match(line)
        if m:
            value = m.group(2)
            assigned[m.group(1)] = value if assigned.get(m.group(1), value) == value else None

    # A name a function takes as a parameter is that call's argument, not the module's constant
    # of the same name (`KEY_SIZE = 2048` ... `def make(KEY_SIZE)`): never resolved.
    for line in lines:
        m = _PY_DEF_PARAMS.match(line)
        if m:
            for param in m.group(1).split(","):
                name = param.split("=", 1)[0].split(":", 1)[0].strip().lstrip("*")
                if name in assigned:
                    assigned[name] = None

    def resolve(value: str | None) -> str | None:
        if value and re.fullmatch(r"[A-Za-z_]\w*", value) and value in assigned:
            return assigned[value]
        return value

    calls = [(re.compile(c), *rest) for c, *rest in _PY_KEYGEN_CALLS
             if rest[-1] is None or re.search(rest[-1], text)]
    # `from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key`: the bare
    # name is that module's.
    for line in lines:
        m = _PY_PYCA_BARE.match(line)
        if m:
            names = {n.strip().split(" as ")[-1].strip("() ") for n in m.group(2).split(",")}
            for c, family, *rest in [x for x in _PY_KEYGEN_CALLS if x[0].startswith(rf"\b{m.group(1)}\.")]:
                bare = c.split(".", 1)[1]
                if any(re.fullmatch(bare, n) for n in names):
                    calls.append((re.compile(r"(?<![\w.])" + bare), family, *rest))
    added: list[dict[str, Any]] = []
    in_string = False
    for index, line in enumerate(lines):
        code = line.split("#", 1)[0]
        # A docstring or other triple-quoted text is prose: no row is made there (the other rules
        # read it as a mention, test_retest_0_11_0).
        quoted = in_string or '"""' in line or "'''" in line
        if (line.count('"""') + line.count("'''")) % 2:
            in_string = not in_string
        for call, family, size_kw, size_pos, curve_kw, curve_pos, what, _ in calls:
            m = call.search(code)
            if not m:
                continue
            args = _py_call_arguments(lines, index, m.end())
            if args is None:
                continue
            size = curve = None
            if size_kw:
                value = fold_sizes(resolve(_py_argument(args, size_kw, size_pos)) or "")
                if value and value.isdecimal() and len(value) < 10 and (int(value) in registry._SIZES
                                                  or family in ("EC", "ECDSA")):
                    size = int(value)
            if curve_kw:
                value = resolve(_py_argument(args, curve_kw, curve_pos))
                if value:
                    named = re.search(r"\b(SECP\d+[RK]1|BrainpoolP\d+R1|NID_\w+)\b", value)
                    curve = (_PY_CURVES.get(named.group(1)) if named else
                             _PYCRYPTODOME_CURVES.get(value.strip("\"'").lower()))
            if size is None and curve is None and any(
                    f["line"] == index + 1 and f["algorithm"] == family for f in findings):
                break
            same = [f for f in findings if f["line"] == index + 1
                    and (f["algorithm"] == family or (family in ("EC", "ECDSA")
                                                      and f["algorithm"] in ("EC", "ECDSA")))]
            row = next((f for f in same if f.get("evidence_kind") not in ("comment", "ban")), None)
            if row is None and (same or quoted):
                # A row the other rules read as a mention or a rejection (row 497) stays one.
                break
            if row is None:
                row = {"path": rel_path, "line": index + 1, "algorithm": family,
                       "description": f"{family} key made by {what}", "excerpt": line.strip()[:200],
                       "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
                added.append(row)
            if curve and not row.get("curve"):
                row["curve"], row["key_size"] = curve
            elif size and row.get("key_size") in (None, "undetermined"):
                row["key_size"] = size
            break
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


# Row 495: an RSA key that wraps a symmetric key -- `pub.encrypt(archive_key, padding.OAEP(...))`
# -- says so, with the wrapped value's name and, where the file assigns that name once with a
# recognised generator, its size. Only an OAEP encrypt of a plain name, the call on one line or
# split over up to four (a formatter's wrapping), the row's line inside it: ECIES and AES key wrap
# under a DH-derived key need the data flow across statements and are not read.
_OAEP_WRAP = re.compile(r"\.encrypt\(\s*([A-Za-z_]\w*)\s*,[^;]{0,300}?\bOAEP\b")
_SYMMETRIC_KEY_SOURCES = (
    (re.compile(r"\bgenerate_key\(\s*(?:bit_length\s*=\s*)?(\d+)\s*\)"), 1,
     "generate_key(bit_length=N) (pyca AESGCM, AESCCM, AESOCB3, AESSIV, ChaCha20Poly1305)"),
    (re.compile(r"\bos\.urandom\(\s*(\d+)\s*\)"), 8, "os.urandom(n), n bytes"),
    (re.compile(r"\btoken_bytes\(\s*(\d+)\s*\)"), 8, "secrets.token_bytes(n), n bytes"),
    (re.compile(r"\bget_random_bytes\(\s*(\d+)\s*\)"), 8, "get_random_bytes(n), n bytes"),
)


def _wrapped_key(findings: list[dict[str, Any]], lines: list[str]) -> None:
    for f in findings:
        if f.get("algorithm") != "RSA" or f.get("evidence_kind") in ("comment", "ban"):
            continue
        first = max(0, f["line"] - 4)
        window = "\n".join(lines[first:f["line"] + 3])
        row_at = sum(len(line) + 1 for line in lines[first:f["line"] - 1])
        row_end = row_at + len(lines[f["line"] - 1])
        m = next((m for m in _OAEP_WRAP.finditer(window)
                  if m.start() <= row_end and m.end() >= row_at
                  and window.count("\n", m.start(), m.end()) <= 3), None)
        if not m:
            continue
        name = m.group(1)
        assign = re.compile(rf"^\s*{re.escape(name)}\s*(?::[^=]*)?=(?!=)\s*(.*)$")
        assigned = [(i, a.group(1)) for i, line in enumerate(lines, start=1)
                    if (a := assign.match(line))]
        wraps: dict[str, Any] = {"what": "not read", "name": name}
        basis = ("the value passed to an RSA-OAEP encrypt on this line; what it is is not read "
                 "(assigned " + ("nowhere in the file" if not assigned else
                                 f"{len(assigned)} times in the file") + ")")
        if len(assigned) == 1:
            line_no, value = assigned[0]
            for pattern, unit, said in _SYMMETRIC_KEY_SOURCES:
                g = pattern.search(value)
                if g:
                    wraps.update(what="symmetric key", key_size=int(g.group(1)) * unit,
                                 assigned_at=line_no)
                    basis = (f"the value passed to an RSA-OAEP encrypt on this line, assigned "
                             f"once in the file, at line {line_no}, by {said}")
                    break
            else:
                basis = (f"the value passed to an RSA-OAEP encrypt on this line, assigned once "
                         f"in the file, at line {line_no}, by a call not read as a key "
                         f"generator")
        wraps["basis"] = basis
        f["wraps"] = wraps


# Row 424: `generateKeyPairSync(\n  'rsa',` and `getInstance(\n  "RSA");` were silent, while the
# same call on one line is read. A line holding nothing but a short string -- then a comma or
# the closing of the call -- right under a line that ends in an open parenthesis is read as the
# two lines joined, and only what the join adds is kept, at the string's line.
_BARE_NAME_LINE = re.compile(r"""^\s*(["'])[A-Za-z0-9_.-]{2,32}\1\s*(?:,|\)+\s*;?)\s*$""")
# W14: the same where the line above ends in the function's name and this one opens the bracket. Not in a
# language that ends the statement at the line's end.
_BARE_CALL_LINE = re.compile(r"""^\s*\(\s*(["'])[A-Za-z0-9_.-]{2,32}\1\s*[,)]""")
_NAME_ENDS = re.compile(r"[A-Za-z0-9_]$")
_CALLS_OVER_LINES = _C_LIKE | _JS | {".php"}


def _split_call_names(path: Path, rel_path: str, lines: list[str],
                      findings: list[dict[str, Any]], cipher_exclusions: bool) -> list[dict[str, Any]]:
    added: list[dict[str, Any]] = []
    over = pathname.suffix(rel_path).lower() in _CALLS_OVER_LINES
    for index in range(1, len(lines)):
        line, above = lines[index], lines[index - 1]
        if not (above.rstrip().endswith("(") and _BARE_NAME_LINE.match(line)
                or over and _BARE_CALL_LINE.match(line) and _NAME_ENDS.search(above.rstrip())):
            continue
        here = {f["algorithm"] for f in findings if f["line"] in (index, index + 1)}
        joined = scan_source_file(path, rel_path, [above.rstrip() + line.strip()],
                                  cipher_exclusions)
        for item in joined:
            if item["algorithm"] in here or item.get("evidence_kind") != "call":
                continue
            here.add(item["algorithm"])
            added.append({**item, "line": index + 1, "excerpt": line.strip()[:200],
                          "description": item["description"] + " (the call opens on the line above)"})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


_NOT_A_SETTING = ("#", ";", "//", "--", "/*", "*", "<!--")
_C_FAMILY = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc", ".ino"}


def _policy_assets(line: str) -> list[dict[str, Any]]:
    """An OPC UA SecurityPolicy or an AWS TLS policy named on this line, as a configured
    protocol: what it allows and, for OPC UA, the standing the profile database gives it."""
    if line.lstrip().startswith(_NOT_A_SETTING):
        return []
    out: list[dict[str, Any]] = []
    for policy, _pos in opcua.scan(line):
        _families, status, said = opcua.describe(policy)
        out.append({"protocol": "opcua", "version": None, "security_policy": policy,
                    "policy_status": status, "deprecated": status == "deprecated",
                    "basis": "configured_protocol", "description": said})
    for policy, _pos in aws_tls.scan(line):
        out.append(aws_tls.asset(policy))
    for policy in aws_tls.unknown(line):
        out.append(aws_tls.unknown_asset(policy))
    return out


# Row 550 (Dong's ECH bench, 24.11.2026): a private key as base64 under a name that says so, in
# JSON or YAML (`"private_key_b64": "PjntTf1q..."`). Its family is read from DER bytes or from a
# field beside it; 32 raw bytes are as much X25519 as Ed25519 or an EC scalar, so otherwise it is
# not determined. The value is never quoted (no excerpt), as for a WireGuard PrivateKey.
_PRIVATE_KEY_NAME = re.compile(r"(?:private[_-]?key|priv[_-]?key)(?:[_-]?(?:b64|base64|bytes|raw|der))?$",
                               re.IGNORECASE)
_NAMED_VALUE = re.compile(r"^\s*(?:-\s*)?[\"']?([\w.-]+)[\"']?\s*:\s*[\"']?((?:0x)?[A-Za-z0-9+/_=-]{20,})[\"']?\s*,?\s*$")
_BESIDE = re.compile(r"^\s*(?:-\s*)?[\"']?(\w+)[\"']?\s*:\s*[\"']?([\w-]+)")
_FAMILY_FIELDS = {"kem", "alg", "algorithm", "curve", "crv", "kty", "key_type", "keytype", "type"}
_FAMILY_WORDS = {"x25519": "X25519", "x448": "X448", "ed25519": "Ed25519", "ed448": "Ed448",
                 "secp256k1": "ECDSA", "p-256": "EC", "p256": "EC", "secp256r1": "EC",
                 "prime256v1": "EC", "p-384": "EC", "secp384r1": "EC", "p-521": "EC",
                 "secp521r1": "EC", "rsa": "RSA", "ec": "EC"}
_NOT_A_FIELD = ("{", "}", "},", "[", "]", "],")


def _key_bytes(value: str) -> tuple[bytes | None, str]:
    """The bytes of a key value and how it is written: hex where every character is a hex digit
    (bitcoin's BIP test vectors write `"private_key": "eadc78..."`), base64 otherwise."""
    text = value[2:] if value[:2] in ("0x", "0X") else value
    if len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
        return bytes.fromhex(text), "hex"
    return _b64_bytes(value), "base64"


def _b64_bytes(value: str) -> bytes | None:
    import base64
    import binascii
    text = value.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" -"))


def _family_beside(lines: list[str], index: int) -> str | None:
    """A field of the same object naming a family: the lines of the same indentation around it."""
    indent = _indent(lines[index])
    for step in (-1, 1):
        n = index + step
        while 0 <= n < len(lines):
            other = lines[n]
            if not other.strip() or other.strip() in _NOT_A_FIELD or _indent(other) < indent:
                break
            f = _BESIDE.match(other) if _indent(other) == indent else None
            if f and f.group(1).lower() in _FAMILY_FIELDS and f.group(2).lower() in _FAMILY_WORDS:
                return _FAMILY_WORDS[f.group(2).lower()]
            n += step
    return None


# What a raw private key is long, where no DER and no field beside it says more: 32 (X25519,
# Ed25519, a P-256 or secp256k1 scalar), 48 (P-384), 56 (X448), 57 (Ed448), 64 (an expanded
# Ed25519 key), 66 (P-521). A path or an identifier under the name decodes to anything else.
_RAW_KEY_BYTES = frozenset({32, 48, 56, 57, 64, 66})


def _named_key_row(number: int, name: str, raw: bytes, beside: str | None,
                   encoding: str = "base64") -> dict[str, Any] | None:
    from .certificates import _load_der_private_key
    # The field's name is the file's text: in `name`, masked below `--level full` (row 513).
    row: dict[str, Any] = {"line": number, "type": f"private key in {encoding} under a name",
                           "name": name[:60],
                           "description": (f"private key material: a value in {encoding} under "
                                           "a private-key name (`name`); its value is not "
                                           "quoted")}
    fields = _load_der_private_key(raw)
    if fields.get("key_algorithm"):
        row.update(fields)
    elif not beside and len(raw) not in _RAW_KEY_BYTES:
        return None
    elif beside:
        row["key_algorithm"] = beside
    else:
        # As for a PEM block whose family is not read: `key_unread`, and no family named.
        row.update(key_unread="family_not_named", key_bytes=len(raw))
        row["description"] += (f"; {len(raw)} bytes and no field beside them naming a family"
                               + (" (X25519, Ed25519 and an EC scalar are all 32 bytes)"
                                  if len(raw) == 32 else ""))
    return row


def _json_named_keys(lines: list[str]) -> list[dict[str, Any]] | None:
    """JSON parsed, so a minified file is read as one written over lines; None if it is not JSON."""
    try:
        doc = nesting.loads("\n".join(lines))
    except ValueError:
        return None
    out: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
        if not isinstance(node, dict):
            return
        beside = next((_FAMILY_WORDS[v.lower()] for k, v in node.items()
                       if k.lower() in _FAMILY_FIELDS and isinstance(v, str)
                       and v.lower() in _FAMILY_WORDS), None)
        for key, value in node.items():
            if (isinstance(value, str) and _PRIVATE_KEY_NAME.search(key)
                    and re.fullmatch(r"(?:0x)?[A-Za-z0-9+/_=-]{20,}", value)):
                raw, encoding = _key_bytes(value)
                if raw is not None and len(raw) >= 16:
                    used = {r["line"] for r in out}
                    number = next((i for i, line in enumerate(lines, 1) if value in line
                                   and json.dumps(key) in line and i not in used), None) or next(
                        (i for i, line in enumerate(lines, 1) if value in line), 1)
                    row = _named_key_row(number, key, raw, beside, encoding)
                    if row:
                        out.append(row)
            walk(value)

    walk(doc)
    return sorted(out, key=lambda r: r["line"])


def named_private_keys(lines: list[str], json_file: bool = False) -> list[dict[str, Any]]:
    if json_file:
        parsed = _json_named_keys(lines)
        if parsed is not None:
            return parsed
    out: list[dict[str, Any]] = []
    for number, line in enumerate(lines, 1):
        m = _NAMED_VALUE.match(line)
        if not m or not _PRIVATE_KEY_NAME.search(m.group(1)):
            continue
        raw, encoding = _key_bytes(m.group(2))
        if raw is None or len(raw) < 16:
            continue
        row = _named_key_row(number, m.group(1), raw, _family_beside(lines, number - 1), encoding)
        if row:
            out.append(row)
    return out


def scan_embedded_keys(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """PEM private-key headers in any text file. A key pasted into source code is
    as exposed as one in a Terraform variable.

    The key's family and size where the block, string literals and all, parses as a key
    (release C); otherwise `key_unread` says why (curl usercertinmem.c:67 is `XXXX...`)."""
    # Every match of EMBEDDED_KEY_PATTERN holds this; one search of the file instead of a
    # regex per line where it is absent (release 3c).
    if "-----BEGIN" not in "\n".join(lines):
        return []
    return [
        {"path": rel_path, "line": line_no,
         "description": "Embedded private key material", "excerpt": line.strip()[:200],
         **key_in_source(lines, line_no - 1)}
        for line_no, line in enumerate(lines, start=1)
        if _is_embedded_key(lines, line_no - 1)
    ]


def _merge(into: list[dict[str, Any]], extra: list[dict[str, Any]],
           already: list[dict[str, Any]] | None = None) -> None:
    """Append findings not already reported for the same file, line and algorithm.
    A config line such as `algorithm: ECDSA` is matched by both rule sets; it is
    one occurrence, not two."""
    seen = {(f["path"], f["line"], f["algorithm"]) for f in into + (already or [])}
    for f in extra:
        key = (f["path"], f["line"], f["algorithm"])
        if key not in seen:
            seen.add(key)
            into.append(f)


# Row 605 (Danny Hetzel, 25.11.2026): a key generated in a file read, with its type written, says
# what a later signing step with the same path signs with. The generators' own options: MCUboot
# imgtool `keygen -k/--key FILE -t/--type TYPE` (docs/imgtool.md; the types from scripts/imgtool/
# main.py `keygens`: rsa-2048, rsa-3072, ecdsa-p256, ecdsa-p384, ed25519, x25519); OpenSSL `genpkey -algorithm ALG [-pkeyopt rsa_keygen_bits:N |
# ec_paramgen_curve:C] -out FILE`, `genrsa -out FILE [bits]`, `ecparam -genkey -name C -out FILE`;
# OpenSSH `ssh-keygen -t TYPE [-b BITS] -f FILE`. Read 30.11.2026.
_IMGTOOL_TYPES = {"rsa-2048": "RSA-2048", "rsa-3072": "RSA-3072", "ecdsa-p256": "ECDSA P-256",
                  "ecdsa-p384": "ECDSA P-384", "ed25519": "Ed25519", "x25519": "X25519"}
_GEN_IMGTOOL = re.compile(r"\bimgtool(?:\.py)?\s+keygen\b(?=[^|;&\n]*\s(?:-k|--key)[\s=]+(\S+))"
                          r"(?=[^|;&\n]*\s(?:-t|--type)[\s=]+([\w-]+))")
_GEN_GENPKEY = re.compile(r"\bopenssl\s+genpkey\b(?=[^|;&\n]*\s-algorithm\s+([\w-]+))"
                          r"(?=[^|;&\n]*\s-out\s+(\S+))")
_GEN_GENRSA = re.compile(r"\bopenssl\s+genrsa\b(?=[^|;&\n]*\s-out\s+(\S+))")
_GEN_ECPARAM = re.compile(r"\bopenssl\s+ecparam\b(?=[^|;&\n]*\s-genkey\b)"
                          r"(?=[^|;&\n]*\s-name\s+([\w-]+))(?=[^|;&\n]*\s-out\s+(\S+))")
_GEN_SSH = re.compile(r"\bssh-keygen\b(?![^|;&\n]*\s-Y\s)(?=[^|;&\n]*\s-t\s+([\w@.-]+))"
                      r"(?=[^|;&\n]*\s-f\s+(\S+))")
_SSH_SIGN_KEY = re.compile(r"\s-f(?:\s+|=)(\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&)]+)")
_SSH_TYPES = {"rsa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA", "ed25519": "Ed25519",
              "ecdsa-sk": "ECDSA (security key)", "ed25519-sk": "Ed25519 (security key)"}


# Row 661 (a): the key a certificate is signed with, by option and in order of precedence:
# `-CAkey` (else the `-CA` file, which then holds the key), `-keyfile` (openssl ca), `-key` or
# `-signkey` (not for `openssl ca`, where -key is a password), `-keyout` of a `req -newkey`.
_CERT_KEY_OPTION = re.compile(r"\s-(CAkey|CA|keyfile|signkey|key|keyout)(?:\s+|=)"
                              r"(\"[^\"\n]*\"|'[^'\n]*'|(?!-)[^\s;|&)]+)")
_CERT_KEY_ORDER = ("CAkey", "keyfile", "signkey", "key", "keyout", "CA")


def _cert_signing_key(excerpt: str) -> list[str]:
    """The key an `openssl x509|ca|req` signing step names, as a one-item list, or []."""
    is_ca = re.search(r"\bopenssl\s+ca(?=\s|$)", excerpt) is not None
    given = {m.group(1): m.group(2) for m in reversed(list(_CERT_KEY_OPTION.finditer(excerpt)))}
    for option in _CERT_KEY_ORDER:
        if option in given and not (is_ca and option in ("key", "signkey", "CA")):
            return [given[option]]
    return []


# openssl-req(1) "-newkey arg ... rsa:nbits", "-keyout filename" (3.0.13).
_GEN_REQ_NEWKEY = re.compile(r"\bopenssl\s+req\b(?=[^|;&\n]*\s-newkey\s+(rsa:\d{3,5}|ed25519|ed448)\b)"
                             r"(?=[^|;&\n]*\s-keyout\s+(\S+))", re.IGNORECASE)


# Row 675: keytool(1), JDK 21: `-genkeypair` (or the older `-genkey`), `-keyalg`, `-keysize`,
# `-groupname`, `-keystore`, `-alias` (default "mykey"); default sizes 3072 for RSA, RSASSA-PSS
# and DH, 384 for EC, 2048 for DSA, 255 for EdDSA and XDH. Curve names as keytool -groupname
# takes them (the JDK's SunEC names).
_KEYTOOL_GEN = re.compile(r"\bkeytool\b(?=[^|;&\n]*\s-genkey(?:pair)?\b)"
                          r"(?=[^|;&\n]*\s-keyalg\s+[\"']?([\w-]+))")
_KEYTOOL_OPTION = re.compile(r"\s-(keysize|groupname|keystore|alias)\s+[\"']?([^\s\"';|&]+)")
_KEYTOOL_ALGS = {"rsa": ("RSA", 3072), "rsassa-pss": ("RSA", 3072), "ec": ("EC", 384),
                 "dsa": ("DSA", 2048), "dh": ("DH", 3072), "eddsa": ("Ed25519", None),
                 "ed25519": ("Ed25519", None), "ed448": ("Ed448", None),
                 "xdh": ("X25519", None), "x25519": ("X25519", None), "x448": ("X448", None)}
_KEYTOOL_CURVES = {"secp256r1": ("P-256", 256), "secp384r1": ("P-384", 384),
                   "secp521r1": ("P-521", 521), "p-256": ("P-256", 256), "p-384": ("P-384", 384),
                   "p-521": ("P-521", 521), "nistp256": ("P-256", 256), "nistp384": ("P-384", 384),
                   "nistp521": ("P-521", 521)}
# Row 675: cosign generate-key-pair writes `cosign.key`, or `<prefix>.key` with
# `--output-key-prefix`; with `--kms URI` or a provider argument (k8s://, github://, gitlab://)
# the key is not a file. ECDSA P-256 by default (pkg/cosign/keys.go, main @ 8d7d8498).
_COSIGN_GEN = re.compile(r"\bcosign\s+generate-key-pair\b([^|;&\n]*)")


def _keytool_generation(line: str) -> tuple[str, int | None, str | None, str, str] | None:
    """(family, size, curve, keystore, alias) of a keytool key generation on this line."""
    m = _KEYTOOL_GEN.search(line)
    if not m or m.group(1).lower() not in _KEYTOOL_ALGS:
        return None
    family, size = _KEYTOOL_ALGS[m.group(1).lower()]
    given = {k: v for k, v in _KEYTOOL_OPTION.findall(line)}
    curve = None
    if family == "EC":
        named = _KEYTOOL_CURVES.get(given.get("groupname", "").lower())
        if named:
            curve, size = named
        elif given.get("keysize", "").isdecimal() and len(given["keysize"]) < 10:
            size = int(given["keysize"])
            curve = {256: "P-256", 384: "P-384", 521: "P-521"}.get(size)
        else:
            curve = "P-384"
    elif given.get("keysize", "").isdecimal() and len(given["keysize"]) < 10 and size:
        size = int(given["keysize"])
    return family, size, curve, given.get("keystore", ""), given.get("alias", "mykey")


def _cosign_generation(line: str) -> str | None:
    """The key file a `cosign generate-key-pair` on this line writes, or None."""
    m = _COSIGN_GEN.search(line)
    if not m or re.search(r"--kms\b|(?<![\w+.-])[a-z][a-z0-9+.-]*://", m.group(1)):
        return None
    prefix = re.search(r"--output-key-prefix(?:\s+|=)[\"']?([^\s\"']+)", m.group(1))
    return f"{prefix.group(1) if prefix else 'cosign'}.key"


# Row 677: `gpg --quick-generate-key user-id algo ...`; the generated key is found again by the
# user id a later step names.
_GPG_QUICK_UID = re.compile(
    r"\bgpg2?\b[^|;&\n]*?\s--quick-gen(?:erate)?-key\s+(\"[^\"]*\"|'[^']*'|[^\s\"']+)\s+"
    r"[\"']?([A-Za-z][\w-]*)")
_GPG_SIGNER_UID = re.compile(r"\s(?:-u|--local-user)(?:\s+|=)(\"[^\"]*\"|'[^']*'|[^\s;|&]+)")
_GPG_RECIPIENT_UID = re.compile(r"\s(?:-r|--recipient)(?:\s+|=)(\"[^\"]*\"|'[^']*'|[^\s;|&]+)")
GPG_UID = "gpg user id "


_OPENSSL_CURVE_NIST = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384",
                       "secp521r1": "P-521"}


def _generated_type(line: str) -> tuple[str, str, str] | None:
    """(path as written, what is generated, tool) for a key generation on this line."""
    k = _keytool_generation(line)
    if k and k[3]:
        family, size, curve, keystore, alias = k
        what = (f"EC {curve}" if family == "EC" and curve else
                f"{family}-{size}" if size and family in ("RSA", "DSA", "DH") else family)
        return f"{keystore}#{alias}", what, "keytool -genkeypair"
    cosign = _cosign_generation(line)
    if cosign:
        return cosign, "ECDSA P-256", "cosign generate-key-pair"
    m = _GPG_QUICK_UID.search(line)
    if m and _gpg_algo(m.group(2)):
        family, size, curve = _gpg_algo(m.group(2))
        what = f"{family}-{size}" if size else (f"EC {curve}" if curve else family)
        return GPG_UID + m.group(1).strip("\"'"), what, "gpg --quick-generate-key"
    m = _GEN_IMGTOOL.search(line)
    if m and m.group(2).lower() in _IMGTOOL_TYPES:
        return m.group(1), _IMGTOOL_TYPES[m.group(2).lower()], "imgtool keygen"
    m = _GEN_GENPKEY.search(line)
    if m:
        alg = m.group(1).upper()
        bits = re.search(r"rsa_keygen_bits:(\d+)", line)
        curve = re.search(r"ec_paramgen_curve:([\w-]+)", line)
        what = (f"RSA-{bits.group(1)}" if alg == "RSA" and bits else
                f"EC {curve.group(1)}" if alg == "EC" and curve else
                {"ED25519": "Ed25519", "ED448": "Ed448", "X25519": "X25519", "X448": "X448"}
                .get(alg, alg))
        return m.group(2), what, "openssl genpkey"
    m = _GEN_GENRSA.search(line)
    if m:
        bits = re.search(r"\s(\d{3,5})\s*$", line.split("#", 1)[0])
        return m.group(1), f"RSA-{bits.group(1)}" if bits else "RSA", "openssl genrsa"
    m = _GEN_ECPARAM.search(line)
    if m:
        # Row 912: the NIST name beside OpenSSL's (`EC prime256v1 (P-256)`).
        nist = _OPENSSL_CURVE_NIST.get(m.group(1).lower())
        return m.group(2), f"EC {m.group(1)}" + (f" ({nist})" if nist else ""), \
            "openssl ecparam -genkey"
    m = _GEN_REQ_NEWKEY.search(line)
    if m:
        kind = m.group(1).lower()
        what = f"RSA-{kind[4:]}" if kind.startswith("rsa:") else {"ed25519": "Ed25519",
                                                                  "ed448": "Ed448"}[kind]
        return m.group(2), what, "openssl req -newkey"
    m = _GEN_SSH.search(line)
    if m and m.group(1).lower() in _SSH_TYPES:
        what = _SSH_TYPES[m.group(1).lower()]
        bits = re.search(r"\s-b\s+(\d{3,5})\b", line)
        return m.group(2), f"{what}-{bits.group(1)}" if bits and what == "RSA" else what, \
            "ssh-keygen -t"
    return None


# Row 912: a whole named variable -- not `$1`, `$@` -- as _generated_keys keys it, per file.
_NAMED_VARIABLE = re.compile(r"^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|\$\([A-Za-z_]\w*\))$")


def _variable_key(path: str, written: str) -> str:
    return f"{path}\0{written}"


def _generated_keys(rows: list[dict[str, Any]]) -> dict[str, str]:
    """Normalised path -> what was generated there, and where (row 605)."""
    out: dict[str, str] = {}
    seen: set[tuple[str, int]] = set()
    for row in rows:
        place = (row.get("path", ""), row.get("line", 0))
        if place in seen or not row.get("excerpt"):
            continue
        seen.add(place)
        got = _generated_type(str(row["excerpt"]))
        if not got:
            continue
        written, what, tool = got
        written = written.strip("\"'")
        said = f"{what}, generated at {place[0]}:{place[1]} by `{tool}`"
        if _NAMED_VARIABLE.match(written):
            # Row 912: a key written to a named variable (`-out $(BUILD_KEY_APK_SEC)`) is the
            # key a step of the same file names by the same variable.
            out.setdefault(_variable_key(place[0], written), said)
            continue
        if not written or "$" in written or "{" in written:
            continue
        if written.startswith(GPG_UID):
            out.setdefault(written, said)
            continue
        here = posixpath.dirname(place[0])
        for candidate in (posixpath.normpath(written),
                          posixpath.normpath(posixpath.join(here, written))):
            out.setdefault(candidate, said)
    return out


def _link_signing_keys(ci_findings: list[dict[str, Any]],
                       key_files: dict[str, list[str]],
                       generated: dict[str, str] | None = None) -> None:
    """Join each signing step to the key it names, where the scan read that file.

    The path is read as the step writes it, from the root of the tree and from the
    script's own directory. A path the step names that is not in the tree is said to be
    absent; a path written with a variable is named as written and not looked up. Where the
    key is not a file the scan read, `key_algorithm` says what is known of it (row 500)."""
    for step in ci_findings:
        if step.get("operation") == "public_key_encryption":
            _link_recipient_key(step, key_files)
            uid = _GPG_RECIPIENT_UID.search(step.get("excerpt", "")) if step.get(
                "command_type") == "gpg_encrypt" else None
            said = (generated or {}).get(GPG_UID + uid.group(1).strip("\"'")) if uid else None
            if said:
                # Row 677: the recipient's key is the one generated for that user id.
                step["description"] = (f"public-key encryption to {uid.group(1).strip(chr(34) + chr(39))}"
                                       f": {said}")
            continue
        # The first value that is not a flag: in `openssl cms -sign -in m -signer c
        # -inkey k` the bare -sign takes no argument, and the word after it is `-in`.
        values = [m.group(1) or m.group(2)
                  for m in _SIGNING_KEY_ARG.finditer(step.get("excerpt", ""))]
        if step.get("command_type") == "ssh_keygen_sign":
            # Row 605: ssh-keygen(1) `-Y sign -f key_file`; -f is the key there only.
            values = [m.group(1) for m in _SSH_SIGN_KEY.finditer(step.get("excerpt", ""))]
        elif step.get("command_type") == "openssl_cert_sign":
            values = _cert_signing_key(step.get("excerpt", ""))
        elif step.get("command_type") == "apk_sign":
            # Row 912: apk's `--sign KEY` / `--sign-key KEY`, read in scan_ci_file.
            values = [step.pop("_key_written")] if step.get("_key_written") else []
        elif step.get("command_type") in _TOOL_FAMILY:
            values = []
        written = next((v.strip("\"'") for v in values if not v.startswith("-")), "")
        found = None
        uri = _KEY_URI.match(written)
        if uri:
            # Row 482: a key URI is named as written, without its query (an RFC 7512
            # `pin-value` stays in the file), and not looked up as a path.
            written = _PIN_ATTRIBUTE.sub("", written.split("?", 1)[0])
            step["signing_key"] = {"path": written, "in_tree": False}
        elif written and ("$" in written or "{" in written or "%" in written):
            # Row 500: a key the script is given (`-k $1`, `${KEY}`, `%KEY%`) is named as
            # written, not looked up; a piece of an expression (`${{`, `$(dirname`) is not.
            if _WHOLE_VARIABLE.match(written):
                step["signing_key"] = {"path": written, "in_tree": False}
        elif written:
            here = posixpath.dirname(step["path"])
            candidates = [posixpath.normpath(written),
                          posixpath.normpath(posixpath.join(here, written))]
            found = next((c for c in candidates if c in key_files), None)
            if found:
                step["signing_key"] = {"path": found, "in_tree": True,
                                       "algorithms": key_files[found]}
            else:
                step["signing_key"] = {"path": posixpath.normpath(written), "in_tree": False}
        if not found:
            # Row 500: what the step signs with, where the scan cannot read the key.
            named = _SIGNING_ALGO_ARG.search(step.get("excerpt", ""))
            step["key_algorithm"] = (
                f"{named.group(2).upper()}-{named.group(3)}, named on the line "
                f"({named.group(1)},{named.group(2)}{named.group(3)})" if named else KEY_NOT_READ)
            excerpt = step.get("excerpt", "")
            scheme = (_TPM2_SCHEME.search(excerpt) if step["command_type"] == "tpm2_sign"
                      else None)
            mechanism = (_P11_MECHANISM.search(excerpt)
                         if step["command_type"] == "pkcs11_tool_sign" else None)
            family = (_TPM2_FAMILY[scheme.group(1).lower()] if scheme else
                      next((f for w, f in (("ECDSA", "ECDSA"), ("EDDSA", "EdDSA"), ("RSA", "RSA"))
                            if w in mechanism.group(1).upper()), None) if mechanism else None)
            if family:
                step["key_algorithm"] = (f"{family}, named on the line "
                                         f"({(scheme or mechanism).group(1)})")
            # Row 605: generated in a file read, with its type written, at the same path.
            path = (step.get("signing_key") or {}).get("path")
            # Row 675/677: a jarsigner keystore and alias, a gpg user id.
            path = _generated_lookup(step, here_dir=posixpath.dirname(step["path"])) or path
            if (generated and not named and not family and path and not uri
                    and path in generated):
                step["key_algorithm"] = generated[path]
                step["key_algorithm_basis"] = "generated_in"
            elif (generated and path and _NAMED_VARIABLE.match(path)
                  and _variable_key(step["path"], path) in generated):
                step["key_algorithm"] = generated[_variable_key(step["path"], path)]
                step["key_algorithm_basis"] = "generated_in"
            if step["command_type"] in _TOOL_FAMILY:
                # Row 912: the tool signs with one algorithm only.
                step["key_algorithm"] = _TOOL_FAMILY[step["command_type"]]
                step["key_algorithm_basis"] = "the_tool"
        step["key_location"] = _key_location(step, written if uri else "")


# Row 912: the families a tool signs with whatever its key (usign c4c72b1 main.c, edsign;
# ucert.c signs and verifies through usign_s/usign_v).
_TOOL_FAMILY = {"usign_sign": "Ed25519, the only algorithm usign signs with",
                "signify_sign": "Ed25519, the only algorithm signify signs with",
                "ucert_sign": "Ed25519, through usign, the only algorithm it signs with"}
_APK_SIGN_KEY = re.compile(
    r"[\s,]--sign(?:-key)?(?:\s+|=)(\"[^\"\n]*\"|'[^'\n]*'|\$\([A-Za-z_]\w*\)|(?!-)[^\s;|&)]+)")
# Row 912: the signature file a usign (`-x FILE`, else `<-m FILE>.sig`) or ucert (`-c FILE`) step
# writes, which fwtool -S appends to an image.
_USIGN_SIG_FILE = re.compile(r"\s-x\s+(\S+)")
_USIGN_MESSAGE = re.compile(r"\s-m\s+(\S+)")
_UCERT_CHAIN = re.compile(r"\s-c\s+(\S+)")
_FWTOOL_SIG = re.compile(r"\s-S\s+(\S+)")


_SIGNATURE_FILE_STEPS = ("usign_sign", "ucert_sign", "fwtool_sign")


def _signature_file(kind: str, segment: str) -> str | None:
    """The signature file a usign or ucert command writes, or the one fwtool -S appends."""
    if kind == "usign_sign":
        sig, msg = _USIGN_SIG_FILE.search(segment), _USIGN_MESSAGE.search(segment)
        written = sig.group(1) if sig else (msg.group(1).strip("\"'") + ".sig" if msg else None)
    else:
        m = (_UCERT_CHAIN if kind == "ucert_sign" else _FWTOOL_SIG).search(segment)
        written = m.group(1) if m else None
    return written.strip("\"'") if written else None


def _link_fwtool_signatures(ci_findings: list[dict[str, Any]]) -> None:
    """Row 912: `fwtool -S FILE` appends the signature a usign or ucert step of the same file
    wrote to FILE; the step's key is that signature's."""
    made: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for step in ci_findings:
        kind = step.get("command_type")
        written = step.get("_signature_file")
        if kind != "fwtool_sign" and written:
            made.setdefault((step["path"], written), []).append((step["line"], (
                f"Ed25519, the {kind.split('_')[0]} signature written at {step['path']}:{step['line']}")))
    for step in ci_findings:
        read = step.pop("_signature_file", None)
        if step.get("command_type") != "fwtool_sign":
            continue
        # The nearest step at or before this one that wrote the file (one continued line holds
        # all three in OpenWrt, so the same line counts).
        before = [said for line, said in made.get((step["path"], read), []) if line <= step["line"]]
        if before:
            step["key_algorithm"] = before[-1]
            step["key_algorithm_basis"] = "signature_file"


_JARSIGNER_KEYSTORE = re.compile(r"\s-keystore\s+[\"']?([^\s\"';|&]+)")
_JARSIGNER_VALUED = {"-keystore", "-storepass", "-storetype", "-keypass", "-sigfile", "-signedjar",
                     "-digestalg", "-sigalg", "-tsa", "-tsacert", "-tsapolicyid", "-tsadigestalg",
                     "-altsigner", "-altsignerpath", "-providerName", "-addprovider",
                     "-providerClass", "-providerArg", "-providerPath", "-certchain", "-J"}


def _generated_lookup(step: dict[str, Any], here_dir: str) -> str | None:
    """The key a jarsigner or gpg signing step names, in the form _generated_keys records it:
    `keystore#alias` (jarsigner(1): `jarsigner [options] jar-file alias`), `gpg user id <uid>`
    for `-u`/`--local-user`. None where the step names no such key."""
    excerpt = step.get("excerpt", "")
    if step.get("command_type") == "gpg_sign":
        uid = _GPG_SIGNER_UID.search(excerpt)
        return GPG_UID + uid.group(1).strip("\"'") if uid else None
    if step.get("command_type") != "jarsigner":
        return None
    store = _JARSIGNER_KEYSTORE.search(excerpt)
    tokens = re.split(r"[|;&]", excerpt[excerpt.find("jarsigner"):])[0].split()[1:]
    positional = [t for i, t in enumerate(tokens) if not t.startswith("-")
                  and not (i and tokens[i - 1] in _JARSIGNER_VALUED)]
    if not store or len(positional) < 2:
        return None
    return posixpath.normpath(store.group(1)) + "#" + positional[-1].strip("\"'")


def _key_location(step: dict[str, Any], uri: str) -> str:
    """Row 482: where a signing step's key lives, from its command, engine/provider or URI."""
    if step["command_type"] == "tpm2_sign":
        return "tpm"
    if step["command_type"] == "pkcs11_tool_sign":
        return "pkcs11_token"
    scheme = uri.split(":", 1)[0].lower() if uri else ""
    if scheme == "pkcs11":
        return "pkcs11_token"
    if scheme in _KMS_SCHEMES:
        return "kms"
    engine = _KEY_ENGINE.search(step.get("excerpt", ""))
    # Row 604 (a): jarsigner(1) and keytool(1) on a PKCS #11 token: "-keystore NONE -storetype
    # PKCS11", a SunPKCS11 provider by -providerName, -addprovider or -providerClass.
    if _JAVA_PKCS11.search(step.get("excerpt", "")):
        return "pkcs11_token"
    if engine:
        return "pkcs11_token" if engine.group(1).lower() == "pkcs11" else "tpm"
    key = step.get("signing_key") or {}
    if key.get("path") and not uri and not _WHOLE_VARIABLE.match(key["path"]):
        return "file"
    return KEY_LOCATION_UNKNOWN


# Row 519: a row on a KMS SDK call says the key is in the KMS, as a signing step does (row 482).
# boto3: the KMS API's own parameter names, in a file that makes a `kms` client. Azure Key Vault:
# its algorithm enums, in a file that imports its cryptography client (jjwt also has a
# `SignatureAlgorithm`, and signs locally).
_BOTO3_KMS_CLIENT = re.compile(r"\bclient\(\s*[\"']kms[\"']")
_BOTO3_KMS_ARG = re.compile(
    r"\b(?:SigningAlgorithm|EncryptionAlgorithm|KeyAgreementAlgorithm|KeySpec)\s*=\s*[\"']")
_AZURE_KEYVAULT_CRYPTO = re.compile(
    r"azure\.keyvault\.keys\.crypto|com\.azure\.security\.keyvault\.keys\.cryptography|"
    r"Azure\.Security\.KeyVault\.Keys\.Cryptography")
_AZURE_KEYVAULT_ENUM = re.compile(
    r"\b(?:SignatureAlgorithm|EncryptionAlgorithm|KeyWrapAlgorithm)\.\w")


# Row 710 (06.12.2026): Apple's Security framework sets a key's size and where it lives in the
# attributes dictionary passed to SecKeyCreateRandomKey -- `kSecAttrKeySizeInBits: 256`,
# `kSecAttrTokenID: kSecAttrTokenIDSecureEnclave` -- on lines of their own; Android's Keystore in
# the KeyGenParameterSpec builder chain (`setKeySize(256)`, `setIsStrongBoxBacked(true)`). Read
# within the one dictionary or statement the row's line is in (up to its closing `]`, `}` or `;`,
# 12 lines each way). A Secure Enclave or StrongBox key is bound to the hardware: it cannot be
# exported or replaced by a software update. kSecAttrKeyTypeECSECPrimeRandom of 256, 384 or 521
# bits is P-256, P-384 or P-521 (SecKey documentation).
_APPLE_KEY_SIZE = re.compile(r"\bkSecAttrKeySizeInBits\b[^:\n]*:\s*(?:NSNumber\(value:\s*)?(\d{3,4})\b"
                             r"|\(id\)kSecAttrKeySizeInBits\s*:\s*@\(?(\d{3,4})")
_ANDROID_KEY_SIZE = re.compile(r"\.setKeySize\(\s*(\d{3,4})\s*\)")
_HARDWARE_KEY = ((re.compile(r"\bkSecAttrTokenIDSecureEnclave\b"), "secure_enclave"),
                 (re.compile(r"\.setIsStrongBoxBacked\(\s*true\s*\)"), "strongbox"))
_KEY_ATTRIBUTE_RULES = ("EC named by the Apple Security framework",
                        "RSA named by the Apple Security framework")
_ANDROID_KEY_ALGORITHM = re.compile(r"\bKeyProperties\.KEY_ALGORITHM_(EC|RSA)\b")


def _statement_around(lines: list[str], index: int) -> str:
    start = index
    while start > 0 and index - start < 12 and not re.search(r"[\[{(]\s*$|=\s*\[", lines[start]):
        start -= 1
    end = index
    while end < len(lines) - 1 and end - index < 12 and not re.match(r"\s*[\]})]|.*;\s*$", lines[end]):
        end += 1
    return "\n".join(lines[start:end + 1])


def _key_attributes(lines: list[str], rows: list[dict[str, Any]]) -> None:
    text = "\n".join(lines)
    if "kSecAttr" not in text and "KEY_ALGORITHM_" not in text:
        return
    for row in rows:
        index = row.get("line", 0) - 1
        if not 0 <= index < len(lines) or row.get("evidence_kind") in ("comment", "ban"):
            continue
        apple = row.get("description") in _KEY_ATTRIBUTE_RULES
        android = (row.get("algorithm") in ("EC", "RSA")
                   and _ANDROID_KEY_ALGORITHM.search(lines[index]))
        if not (apple or android):
            continue
        if apple:
            around = _statement_around(lines, index)
        else:
            # The builder usually follows the getInstance statement: to its `.build()`.
            following = "\n".join(lines[index:index + 12])
            around = following.split(".build()", 1)[0]
        size = (_APPLE_KEY_SIZE if apple else _ANDROID_KEY_SIZE).search(around)
        if size and not isinstance(row.get("key_size"), int):
            bits = int(next(g for g in size.groups() if g))
            row["key_size"] = bits
            if row["algorithm"] == "EC" and bits in (256, 384, 521) and not row.get("curve"):
                row["curve"] = f"P-{bits}"
        for pattern, where in _HARDWARE_KEY:
            if pattern.search(around):
                row["key_location"] = where


def _kms_key_location(lines: list[str], rows: list[dict[str, Any]]) -> None:
    text = "\n".join(lines)
    boto3 = "boto" in text and _BOTO3_KMS_CLIENT.search(text)
    azure = _AZURE_KEYVAULT_CRYPTO.search(text)
    if not (boto3 or azure):
        return
    for row in rows:
        line = lines[row["line"] - 1] if 0 < row.get("line", 0) <= len(lines) else ""
        if (boto3 and _BOTO3_KMS_ARG.search(line)) or (azure and _AZURE_KEYVAULT_ENUM.search(line)):
            row["key_location"] = "kms"


def _link_recipient_key(step: dict[str, Any], key_files: dict[str, list[str]]) -> None:
    """Row 479: the recipient key's families, only where it is a file the scan read."""
    written = step.pop("_recipient", None)
    if not written or "$" in written or "{" in written or "%" in written:
        return
    here = posixpath.dirname(step["path"])
    candidates = [posixpath.normpath(written), posixpath.normpath(posixpath.join(here, written))]
    found = next((c for c in candidates if c in key_files), None)
    if found:
        step["recipient_key"] = {"path": found, "in_tree": True, "algorithms": key_files[found]}
        step["description"] = (f"public-key encryption to the key in {found} "
                               f"({', '.join(key_files[found])})")
    else:
        step["recipient_key"] = {"path": posixpath.normpath(written), "in_tree": False}


_SIGNTOOL_DIGEST = re.compile(r"\s/fd\s+\"?([A-Za-z0-9-]+)")
_WINDOWS_SIGNING_TOOLS = {"set_authenticodesignature", "mage_sign", "nuget_sign", "sn_sign", "strong_name_sign"}
_SCRIPT_COMMENT = re.compile(r"^\s*(?:#|::|@?rem\b|<!--)", re.IGNORECASE)
_STRONG_NAME_MODES = (("delay_sign", re.compile(r"<DelaySign\b[^>]*>\s*true\s*</DelaySign>", re.IGNORECASE)),
                      ("public_sign", re.compile(r"<PublicSign\b[^>]*>\s*true\s*</PublicSign>", re.IGNORECASE)))
# sign/NET closure (zatv-a): the digest each Windows signing tool is told to use.
_SIGNING_DIGEST = {
    "signtool_sign": _SIGNTOOL_DIGEST,
    "set_authenticodesignature": re.compile(r"\s-HashAlgorithm\s+[\"']?([A-Za-z0-9-]+)", re.IGNORECASE),
    "mage_sign": re.compile(r"\s-(?:a|Algorithm)\s+(sha1|sha256)RSA\b", re.IGNORECASE),
    "nuget_sign": re.compile(r"\s(?:-HashAlgorithm|--hash-algorithm)\s+[\"']?([A-Za-z0-9-]+)", re.IGNORECASE),
}


def _logical_lines(lines: list[str]) -> list[tuple[int, str, bool]]:
    r"""Row 725 (07.12.2026): a command continued with a trailing backslash (`ssh-keygen -w "$K" \`
    / `-Y sign -f ecdsa_sk ...`) is one command. (first line number, the joined text, whether it
    was joined); the command is reported at its first line."""
    out: list[tuple[int, str, bool]] = []
    index = 0
    while index < len(lines):
        start, text, joined = index, lines[index], False
        while text.rstrip().endswith("\\") and index + 1 < len(lines) \
                and not text.lstrip().startswith("#"):
            index += 1
            text = text.rstrip()[:-1].rstrip() + " " + lines[index].strip()
            joined = True
        out.append((start + 1, text, joined))
        index += 1
    return out


def _without_yaml_comment(line: str) -> str:
    """Row 1057: a YAML line up to its comment, and a script line in a block up to the shell's: `#` at the start or
    after white space, outside quotes (YAML 1.2.2 section 6.6; bash(1), COMMENTS)."""
    quote = ""
    for i, c in enumerate(line):
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            if line[:i].strip() and any(line.count(q, i) % 2 for q in "\"'"):
                return line                                 # `b # c" && gpg ...`: inside a string begun on a line above
            return line[:i]
    return line


def scan_ci_file(path: Path, rel_path: str,
                 lines: list[str] | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = (_read_lines(path) or []) if lines is None else lines
    yaml = pathname.suffix(rel_path).lower() in (".yml", ".yaml")
    for line_no, written, joined in _logical_lines(lines):
        line = _without_yaml_comment(written) if yaml else written
        # Row 725: a key generated by a continued command (`ssh-keygen -t ecdsa-sk ... \` /
        # `-N "" -f ecdsa_sk`) is named for the signing steps (_generated_keys), and dropped
        # from the result before anything else reads it (scan_repo).
        if joined and _generated_type(line):
            findings.append({"path": rel_path, "line": line_no, "excerpt": written.strip()[:200],
                             "_generation": True})
        for command_type, pattern in SIGNING_COMMAND_PATTERNS:
            # sign/NET closure (zatv-a), from the positive control (psconf 03-signing.ps1:8, a
            # `# NOTE: ... Set-AuthenticodeSignature ...` line): the Windows tools added then are
            # not read on a comment line (#, REM, ::, <!--). The older tools are as they were.
            if command_type in _WINDOWS_SIGNING_TOOLS and _SCRIPT_COMMENT.match(line):
                continue
            match = pattern.search(line)
            if match:
                findings.append({
                    "path": rel_path,
                    "line": line_no,
                    "command_type": command_type,
                    "excerpt": written.strip()[:200],
                })
                if command_type == "apk_sign":
                    # Row 912: the key, from the whole command (OpenWrt's is past the excerpt).
                    key = _APK_SIGN_KEY.search(line[match.start():])
                    if key:
                        findings[-1]["_key_written"] = key.group(1)
                if command_type in _SIGNATURE_FILE_STEPS:
                    # Row 912: from the whole command, not the cut excerpt: in OpenWrt the
                    # three steps are one continued line.
                    findings[-1]["_signature_file"] = _signature_file(
                        command_type, re.split(r"[|;&]", line[match.start():])[0])
                # Row 382: signtool's file digest, `/fd SHA1`; and the other Windows tools'.
                digest = (_SIGNING_DIGEST[command_type].search(line) if command_type in _SIGNING_DIGEST
                          else None)
                if digest:
                    findings[-1]["digest_algorithm"] = digest.group(1).upper()
                # sign/NET closure (zatv-a), from the positive control (identitymodel's test
                # projects): "DelaySign ... delay-sign the assembly rather than full-sign it"
                # (Learn, MSBuild properties) -- the build reserves the signature and signs later;
                # PublicSign writes the public key only. Said on the step, not dropped.
                if command_type == "strong_name_sign":
                    mode = next((m for m, rx in _STRONG_NAME_MODES if any(rx.search(l) for l in lines)), "full_sign")
                    findings[-1]["strong_name_mode"] = mode
        if line.lstrip().startswith("#"):
            continue
        for command_type, pattern in ENCRYPTION_COMMAND_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            segment = re.split(r"[|;&]", line[match.start():])[0]
            item = {"path": rel_path, "line": line_no, "command_type": command_type,
                    "operation": "public_key_encryption", "role": "key_establishment",
                    "hndl_exposed": True, "description": PUBLIC_KEY_ENCRYPTION,
                    "excerpt": written.strip()[:200]}
            recipient = _recipient_file(command_type, segment)
            if recipient:
                item["_recipient"] = recipient
            findings.append(item)
    return findings


# A key size beside the algorithm in the same mapping or block (ZA-OPRAVYANE row 156):
# `algorithm: RSA` / `key_size: 2048` in YAML, `algorithm = "RSA"` / `rsa_bits = 4096` in a
# Terraform tls_private_key. Only lines indented exactly as the algorithm's, until the block
# ends (a line indented less).
# Row 201: Vault's `key_bits`.
_IAC_KEY_SIZE = re.compile(
    r"""^\s*["']?(?:key_?size|key_?length|keySize|keyLength|rsa_bits|key_bits|bits|size)["']?"""
    r"""\s*[:=]\s*["']?(\d{3,5})["']?\s*,?\s*(?:#.*)?$""", re.IGNORECASE)
# Rows 209, 211: what the key is for, in the same block -- AWS KMS `key_usage = "SIGN_VERIFY"`,
# Azure Key Vault `key_opts = ["sign", "verify"]`. The value is read for its role as a line is.
_IAC_KEY_USE = re.compile(
    r"""^\s*["']?(key_usage|key_opts|key_ops)["']?\s*[:=]\s*(.+?)\s*,?\s*(?:#.*)?$""",
    re.IGNORECASE)
# Row 201: a resource that makes a CA certificate; its key signs certificates and does nothing
# else. Vault's root and intermediate CA resources.
_CA_RESOURCE = re.compile(
    r'^\s*resource\s+"(vault_pki_secret_backend_(?:root_cert|intermediate_cert_request|'
    r'root_sign_intermediate))"')


def _in_block(lines: list[str], index: int, pattern: re.Pattern[str]) -> re.Match[str] | None:
    indent = len(lines[index]) - len(lines[index].lstrip())
    for step in (1, -1):
        j = index + step
        while 0 <= j < len(lines):
            text = lines[j]
            if text.strip():
                here = len(text) - len(text.lstrip())
                # An INI section header ends the section the algorithm is in.
                if here < indent or text.strip() in ("}", "{") or (
                        text.lstrip().startswith("[") and text.rstrip().endswith("]")):
                    break
                if here == indent:
                    m = pattern.match(text)
                    if m:
                        return m
            j += step
    return None


def _iac_key_size(lines: list[str], index: int) -> int | None:
    m = _in_block(lines, index, _IAC_KEY_SIZE)
    return int(m.group(1)) if m else None


def _iac_key_use(lines: list[str], index: int) -> str | None:
    """The key's use as its block states it, for remediation.role_of; None where not stated."""
    m = _in_block(lines, index, _IAC_KEY_USE)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    indent = len(lines[index]) - len(lines[index].lstrip())
    for j in range(index - 1, -1, -1):
        text = lines[j]
        if text.strip() and len(text) - len(text.lstrip()) < indent:
            ca = _CA_RESOURCE.match(text)
            return f"{ca.group(1)}: a CA key, which signs certificates" if ca else None
    return None


# Hyperledger Fabric's BCCSP block in core.yaml / orderer.yaml (fix list, 04.11.2026): the
# provider signs with ECDSA on the curve its `Security` level selects -- bccsp/sw/conf.go
# setSecurityLevelSHA2/SHA3 at v2.5.9: 256 -> elliptic.P256(), 384 -> elliptic.P384(); any
# other level is "not supported". PKCS11 does the same inside the HSM (bccsp/pkcs11/pkcs11.go
# curveForSecurityLevel; the Fabric 2.5 HSM guide: "your private keys need to be generated and
# stored inside the HSM"). Read only as an indented YAML block under a `BCCSP:` key.
_BCCSP = re.compile(r"^(\s*)BCCSP\s*:\s*(?:#.*)?$", re.IGNORECASE)
_YAML_KEY = re.compile(r"^(\s*)([A-Za-z0-9_]+)\s*:\s*([^#]*?)\s*(?:#.*)?$")
_BCCSP_PROVIDERS = {
    "SW": "Hyperledger Fabric BCCSP software provider: ECDSA keys in the node's keystore, "
          "for signing and verification, on the curve of its Security level",
    "PKCS11": "Hyperledger Fabric BCCSP PKCS#11 provider: ECDSA keys generated and held in "
              "the HSM, for signing and verification, on the curve of its Security level",
}


def fabric_bccsp(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, line in enumerate(lines):
        m = _BCCSP.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        block: list[tuple[int, int, str, str]] = []
        for j in range(i + 1, len(lines)):
            text = lines[j]
            if not text.strip() or text.lstrip().startswith("#"):
                continue
            k = _YAML_KEY.match(text)
            if not k or len(k.group(1)) <= indent:
                break
            block.append((j, len(k.group(1)), k.group(2), k.group(3)))
        defaults = [(j, d, v) for j, d, key, v in block if key.lower() == "default"]
        if not defaults:
            continue
        at, depth, provider = defaults[0]
        provider = provider.strip("'\"").upper()
        if provider not in _BCCSP_PROVIDERS:
            continue
        security = None
        inside = False
        for j, d, key, value in block:
            if d == depth:
                inside = key.upper() == provider
            elif (inside and key.lower() == "security" and value.strip("'\"").isdecimal()
                  and len(value) < 10):
                security = int(value.strip("'\""))
        if security not in (256, 384):
            continue
        out.append({
            "path": rel_path, "line": at + 1, "algorithm": "ECDSA",
            "description": _BCCSP_PROVIDERS[provider],
            "excerpt": lines[at].strip()[:200], "evidence_kind": "declaration",
            "key_size": security, "curve": f"P-{security}",
            "in_test_code": in_test_code(rel_path),
            **({"key_held": "hsm"} if provider == "PKCS11" else {}),
        })
    return out


def _beside_in_block(items: list[dict[str, Any]], lines: list[str]) -> None:
    """Rows 201, 209, 211: the size and the use set beside the algorithm in an IaC block, on
    the rows the source rules made there (`key_type = "RSA"`), which had neither."""
    for item in items:
        index = item["line"] - 1
        if not 0 <= index < len(lines):
            continue
        if (item.get("algorithm") in ("RSA", "DSA", "DH", "EC", "ECDSA")
                and not item.get("key_size")):
            size = _iac_key_size(lines, index)
            if size is not None and item["algorithm"] in ("EC", "ECDSA"):
                # Fabric CA's and cfssl's `size: 256` under `algo: ecdsa` is the curve
                # (P-256, P-384, P-521); any other number is not taken.
                if size in (256, 384, 521):
                    item["key_size"] = size
                    item.setdefault("curve", f"P-{size}")
            elif size is not None:
                item["key_size"] = size
        if item.get("algorithm") in ("RSA", "EC") and "key_use_in_block" not in item:
            use = _iac_key_use(lines, index)
            if use:
                item["key_use_in_block"] = use


def scan_iac_file(path: Path, rel_path: str,
                  lines: list[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Returns (algorithm_findings, embedded_key_findings) for a Terraform/Kubernetes IaC file."""
    algorithm_findings: list[dict[str, Any]] = []
    embedded_key_findings: list[dict[str, Any]] = []
    lines = (_read_lines(path) or []) if lines is None else lines
    for line_no, line in enumerate(lines, start=1):
        for algorithm, description, pattern in IAC_ALGORITHM_PATTERNS:
            if pattern.search(line):
                item = {
                    "path": rel_path,
                    "line": line_no,
                    "algorithm": algorithm,
                    "description": description,
                    "excerpt": line.strip()[:200],
                }
                size = ((key_size_on_line(line, algorithm) if algorithm == "RSA" else None)
                        or _iac_key_size(lines, line_no - 1))
                if size is not None:
                    item["key_size"] = size
                algorithm_findings.append(item)
        if _is_embedded_key(lines, line_no - 1):
            embedded_key_findings.append({
                "path": rel_path,
                "line": line_no,
                "description": "Embedded private key material",
                "excerpt": line.strip()[:200],
            })
    return algorithm_findings, embedded_key_findings


# A cryptographic setting whose value is read at run time (ZA-OPRAVYANE rows 156, 176): the
# choice is in the environment or the CI system's settings, not in the files. Said, never
# given a family. A line must name a cryptographic setting and read its value from the
# environment: `set_ciphers(os.environ[...])`, `JWT_ALGORITHM: ${{ vars.X }}`, `ENV
# TLS_CIPHERS=$CIPHERS`, `process.env.KEX`.
_RUNTIME_REFERENCE = re.compile(
    # Row 528 (audit #6): Go's os.Getenv / os.LookupEnv too.
    r"os\.environ|os\.getenv|\bgetenv\s*\(|os\.(?:Getenv|LookupEnv)\s*\(|process\.env\b|System\.getenv|"
    # Row 1015 (623): Java's system properties (`-Dname=value`) and java.security's properties.
    r"\bSystem\.getPropert(?:y|ies)\s*\(|\bSecurity\.getProperty\s*\(|\b(?:Integer\.getInteger|Long\.getLong)\s*\(|"
    r"Environment\.GetEnvironmentVariable|\$\{\{\s*(?:secrets|vars|env|inputs)\.|"
    # Row 560: the shell's and Compose's `${X-d}`, `${X:=d}`, `${X=d}` beside `${X:-d}`, and a
    # Spring placeholder with a default, `${name:default}` (a dotted name only with its default:
    # Terraform's `${var.x}` is not read from the environment).
    r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=][^}]*)?\}|\$\{[A-Za-z_][\w.-]*:(?![-=?+])[^}]*\}|"
    r"\$[A-Z][A-Z0-9_]{2,}\b")
_RUNTIME_SETTING = re.compile(
    r"cipher|curve|ecdh|\bkex|key_?exchange|kexalgorithms|tls_?groups?|ssl_?groups?|"
    r"(?:sig(?:n|ning|nature)?|jwt|jws|hash|key|token)_?alg(?:orithm)?s?\b|(?<![a-z])algorithms?\b|"
    # Row 546 (24.11.2026): `KEM_ALGORITHM` (`\b` does not fall between `_` and a letter),
    # `KEM_SCHEME`, `SIGNATURE_SCHEME` -- a KEM or scheme chosen by name at run time.
    r"(?<![a-z])kems?(?![a-z])|(?:kem|sig(?:n|nature)?|crypto|key)_?schemes?\b|"
    r"key_?size|key_?length|rsa_?bits|tls_?(?:min|max)_?version|ssl_?protocols|"
    # Row 715 (06.12.2026): `g.initialize(... System.getenv("KEY_BITS") ...)` -- the key size by
    # the other spellings of its name.
    r"key_?bits|modulus_?(?:size|bits|length)",
    re.IGNORECASE)
_RUNTIME_ASSIGNMENT = re.compile(
    r"(" + _RUNTIME_SETTING.pattern + r")[\w.-]*[\"']?\s*(?:[:=(,]|\s)\s*(?:get\(\s*)?[\"']?("
    # The setting's name in any case; the reference as written (`$CIPHERS`, not `$cipher`).
    + r"(?-i:" + _RUNTIME_REFERENCE.pattern + r"))", re.IGNORECASE)
# Row 436: `hsm.sign(batch, mechanism=os.environ["HSM_SIGN_MECH"])` -- a sign, encrypt or derive
# call whose mechanism argument is read at run time. Only inside such a call: `mechanism=` alone
# is as often a SASL or login mechanism.
_RUNTIME_CRYPTO_CALL = re.compile(
    r"\.(?:sign|verify|encrypt|decrypt|derive|wrap|unwrap|wrap_?key|unwrap_?key|"
    r"derive_?key|generate_?key(?:_?pair)?)\w*\s*\([^)]*?\b(mech(?:anism)?|alg(?:orithm)?|cipher)"
    r"\s*=\s*(?:get\(\s*)?[\"']?((?-i:" + _RUNTIME_REFERENCE.pattern + r"))", re.IGNORECASE)
# Row 518: `Signature.getInstance(System.getenv("SIG_ALG"))` -- a JCA factory whose algorithm
# is read at run time. The setting is the factory's own name; no family is claimed.
_RUNTIME_JCA = re.compile(
    r"\b((?:Signature|Cipher|KeyPairGenerator|KeyAgreement|KeyGenerator)\.getInstance)\s*\(\s*("
    + _RUNTIME_REFERENCE.pattern + r")")
# Row 528 (audit #6): `ALG2 = os.environ["JWT_ALG"]` and Go's `curve := os.Getenv("TLS_CURVES")`
# were silent, because the setting's name had to be the variable on the left. The name of the
# environment variable read says it as well. Not a secret or a location held in such a variable
# (`CIPHER_KEY`, `CURVE_FILE`), nor a switch for debugging (OpenSSH's fuzz harness reads
# `getenv("KEX_FUZZ_DEBUG")`; caught on the positive control).
# Python's bytes forms too: os.environb and os.getenvb (os module: "getenvb() uses
# os.environb"), whose names are bytes literals.
# external/Go (24.11.2026): Go's raw string (`os.Getenv(`KEM_SCHEME`)`), and os.ExpandEnv, whose
# argument names the variable as `${NAME}` or `$NAME` (pkg.go.dev/os: "ExpandEnv replaces ${var} or
# $var in the string according to the values of the current environment variables").
_RUNTIME_ENV_NAME = re.compile(
    r"(?:os\.environb?(?:\.get)?\s*[\[(]|os\.getenvb?\s*\(|\bgetenv\s*\(|os\.(?:Getenv|LookupEnv)\s*\(|"
    r"System\.getenv\s*\(|System\.getenv\(\)\.get\s*\(|"
    r"\bSystem\.getProperty\s*\(|\bSystem\.getProperties\(\)\.getProperty\s*\(|\bSecurity\.getProperty\s*\(|"
    r"\b(?:Integer\.getInteger|Long\.getLong)\s*\(|"
    r"Environment\.GetEnvironmentVariable\s*\()\s*b?[\"'`]([A-Za-z_][\w.-]*)[\"'`]|"
    r"process\.env(?:\.([A-Za-z_]\w*)|\[\s*[\"']([A-Za-z_]\w*)[\"']\s*\])|"
    r"os\.ExpandEnv\s*\(\s*[\"`]\$\{?([A-Za-z_]\w*)\}?[\"`]\s*\)")
_NOT_A_CHOICE = re.compile(r"(?:^|_)(?:KEY|SECRET|PASS(?:WORD)?|TOKEN|SALT|IV|PATH|FILE|DIR|URL|"
                           r"DEBUG|TRACE|LOG|VERBOSE)$",
                           re.IGNORECASE)


def _runtime_env_name(text: str) -> re.Match | None:
    for m in _RUNTIME_ENV_NAME.finditer(text):
        name = next(g for g in m.groups() if g)
        # A value written into the environment (`process.env.GRPC_SSL_CIPHER_SUITES = '...'`,
        # found on the corpus) is in the file, not chosen outside it.
        if re.match(r"\s*\]?\s*=(?!=)", text[m.end():]):
            continue
        said = name.replace(".", "_")       # a Java property's name: `rsa.key.size`
        if _RUNTIME_SETTING.search(said) and not _NOT_A_CHOICE.search(said):
            return m
    return None


_RUNTIME_BYTES = (b"environ", b"getenv", b"Getenv", b"LookupEnv", b"process.env", b"System.getenv", b"System.getPropert",
                  b"Security.getProperty", b"Integer.getInteger", b"Long.getLong", b"GetEnvironmentVariable", b"${", b"$", b"os.Environ")  # os.Environ: external/Go


# Row 440 (06.11.2026): `mech = os.environ.get("HSM_SIGN_MECH", "RSA-PSS")` gave RSA and no
# place, so the report read as if RSA-PSS were fixed in the files, while the environment can
# replace it. A value read from the environment with a default that names an algorithm is a
# place too: the default's family stays a finding (it is what runs when nothing is set), and
# the place carries the default and `overridable: true`. Python's os.environ.get / os.getenv,
# Node's `process.env.X || "..."` / `?? "..."`, a shell `${X:-...}`.
# Row 560 (25.11.2026): `signature_algorithm: ${SIGNING_ALG:ECDSA-P256}` was a finding and no place.
# Each documented default: the shell's `${parameter:-word}`, `${parameter-word}`, `${parameter:=word}`,
# `${parameter=word}` (Bash manual, Shell Parameter Expansion), Compose's `${VAR:-default}` and
# `${VAR-default}` (Compose file reference, Interpolation), and Spring's `${name:default}` ("a : to
# separate the default value from the property name", Spring Boot, Externalized Configuration;
# `@Value("${catalog.name:defaultCatalog}")`, Spring Framework). `:?` / `?` (required) and `:+` / `+`
# (alternative) are no default. In a shell `${X:word}` is a substring, so the Spring form is not read
# in a shell script (_SPRING_DEFAULT, below).
_RUNTIME_DEFAULT = re.compile(
    r"(?:os\.environ\.get|os\.getenv|System\.getenv\(\)\.getOrDefault|"
    r"\bSystem\.getProperty|\bSystem\.getProperties\(\)\.getProperty)\s*\(\s*[\"']"
    r"([A-Za-z_][\w.-]*)[\"']\s*,\s*[\"']([^\"'\n]{2,80})[\"']\s*\)|"
    r"process\.env(?:\.([A-Za-z_]\w*)|\[\s*[\"']([A-Za-z_]\w*)[\"']\s*\])\s*(?:\|\||\?\?)\s*"
    r"[\"'`]([^\"'`\n]{2,80})[\"'`]|"
    r"\$\{([A-Za-z_]\w*):?[-=]([^}\n]{2,80})\}")
_SPRING_DEFAULT = re.compile(r"\$\{([A-Za-z_][\w.-]*):(?![-=?+])([^}\n]{2,80})\}")
_SHELL_SCRIPT = (".sh", ".bash", ".zsh", ".ksh")


_DEFAULT_SHAPE = re.compile(r"^[A-Za-z][A-Za-z0-9_.+-]{1,40}$")
# Row 528 (audit #7, row 511): a JOSE name (RFC 7518 section 3.1, RFC 8037) does not spell its
# family: `os.environ.get('JWT_ALG', 'ES256')` was a finding and no place.
_JOSE_DEFAULT = re.compile(r"^(?:(RS|PS)(256|384|512)|(ES)(256K?|384|512)|(EdDSA))$")


def _runtime_default(text: str, spring: bool = False) -> dict[str, Any] | None:
    from .classifier import classify_algorithm  # local: classifier is imported lazily here
    matches = list(_RUNTIME_DEFAULT.finditer(text))
    if spring:
        matches += list(_SPRING_DEFAULT.finditer(text))
    for m in matches:
        groups = [g for g in m.groups() if g is not None]
        name, default = groups[0], groups[-1].strip()
        # A name, not a path or a command (`${HOME:-$(eval echo ~)}`), and one that spells its
        # family as a word: the classifier alone reads `echo` as EC and `desktop` as DES.
        if not _DEFAULT_SHAPE.match(default):
            continue
        jose = _JOSE_DEFAULT.match(default)
        if jose:
            family = "RSA" if jose.group(1) else "ECDSA" if jose.group(3) else "EdDSA"
            return {"setting": name, "read_from": m.group(0).strip(), "default": default,
                    "default_family": family, "overridable": True}
        family = classify_algorithm(default, "explicit", source="", location="").algorithm_family
        if family and family != "unknown" and re.search(
                # `SHA256withRSA`: a JCA name, "<digest>with<encryption>" (row 1015).
                r"(?:(?<![A-Za-z0-9])|(?<=[0-9]with))" + re.escape(family).replace(r"\-", "[-_]?") + r"(?![a-z])",
                default, re.IGNORECASE):
            return {"setting": name, "read_from": m.group(0).strip(), "default": default,
                    "default_family": family, "overridable": True}
    return None


# Row 505: in CMake `${name}` is a CMake variable, set in the build (MCUboot's
# `set(key_size "${boot_enc_key_size}")`); the environment is `$ENV{name}` (cmake-language(7),
# "Variable References", "Environment Variable References").
_CMAKE_VARIABLE = re.compile(r"\$\{[^}]*\}")


# external/Go (24.11.2026): the variable's name held in a constant of the file (`const envScheme =
# "KEM_SCHEME"` ... `os.Getenv(envScheme)`), one line or a `const ( ... )` block. Only a constant the
# file itself declares with a string literal; another package's constant is not looked up.
_GO_STRING_CONST = re.compile(r"^\s*(?:const\s+)?([A-Za-z_]\w*)\s*(?:string\s*)?=\s*[\"`]([A-Za-z_][\w.-]*)[\"`]\s*(?://.*)?$")
_GO_ENV_BY_CONST = re.compile(r"\bos\.(Getenv|LookupEnv)\s*\(\s*([A-Za-z_]\w*)\s*\)")


def _go_env_constants(lines: list[str]) -> dict[str, str]:
    consts: dict[str, str] = {}
    block = False
    for text in lines:
        stripped = text.strip()
        if re.match(r"const\s*\($", stripped):
            block = True
            continue
        if block and stripped == ")":
            block = False
            continue
        if block or stripped.startswith("const "):
            match = _GO_STRING_CONST.match(text)
            if match:
                consts[match.group(1)] = match.group(2)
    return consts


# external/Go (24.11.2026): os.Environ() read whole and searched for a setting by its name
# (pkg.go.dev/os: Environ returns the environment "in the form "key=value""). The place is the line
# that compares an entry to the name -- `strings.HasPrefix(kv, "KEM_SCHEME=")`, `k == "SIGN_ALG"`,
# `case "KEM_SCHEME":` -- in a file that calls os.Environ().
_GO_ENVIRON_NAME = re.compile(
    r"(?:\bHasPrefix\s*\(\s*\w+\s*,\s*|==\s*|\bcase\s+)\"([A-Za-z_][\w.-]*)=?\"|"
    r"\"([A-Za-z_][\w.-]*)=?\"\s*==")


def _go_environ_places(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for number, text in enumerate(lines, 1):
        stripped = text.strip()
        if stripped.startswith("//"):
            continue
        for match in _GO_ENVIRON_NAME.finditer(text):
            name = match.group(1) or match.group(2)
            if _RUNTIME_SETTING.search(name) and not _NOT_A_CHOICE.search(name):
                out.append({"path": rel_path, "line": number, "setting": name,
                            "read_from": "os.Environ()", "excerpt": stripped[:200],
                            "in_test_code": in_test_code(rel_path)})
                break
    return out


def runtime_choices(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cmake = rel_path.rsplit("/", 1)[-1] == "CMakeLists.txt" or rel_path.endswith(".cmake")
    go = rel_path.endswith(".go")
    go_consts = _go_env_constants(lines) if go else {}
    spring = not rel_path.lower().endswith(_SHELL_SCRIPT)  # row 560
    for number, text in enumerate(lines, 1):
        stripped = text.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*", ";", "--")):
            continue
        if cmake:
            text = _CMAKE_VARIABLE.sub("", text)
        if go_consts:
            # external/Go: `os.Getenv(envScheme)` is read as the name the constant holds.
            text = _GO_ENV_BY_CONST.sub(
                lambda m: (f'os.{m.group(1)}("{go_consts[m.group(2)]}")'
                           if m.group(2) in go_consts else m.group(0)), text)
        if not _RUNTIME_REFERENCE.search(text):
            continue
        # The reference must be the setting's value: right after it, past `=`, `:`, `(`, a
        # comma or a space and an optional quote -- not merely on the same line.
        found = (_RUNTIME_ASSIGNMENT.search(text) or _RUNTIME_CRYPTO_CALL.search(text)
                 or _RUNTIME_JCA.search(text))
        default = _runtime_default(text, spring)
        by_name = None if found or default else _runtime_env_name(text)
        if not found and not default and not by_name:
            continue
        place = {"path": rel_path, "line": number,
                 "setting": (found.group(1) if found else default["setting"] if default
                             else next(g for g in by_name.groups() if g)),
                 "read_from": (found.group(2).strip() if found else default["read_from"]
                               if default else by_name.group(0).strip()),
                 "excerpt": stripped[:200], "in_test_code": in_test_code(rel_path)}
        if default:
            place.update({k: default[k] for k in ("default", "default_family", "overridable")})
        out.append(place)
    if go and "os.Environ()" in "\n".join(lines):
        taken = {p["line"] for p in out}
        out.extend(p for p in _go_environ_places(rel_path, lines) if p["line"] not in taken)
    return out


# external/Go (24.11.2026): a GODEBUG setting switches what the standard library's cryptography
# does -- `tlsmlkem=0` drops X25519MLKEM768 from the default groups, `rsa1024min=0` allows RSA keys
# under 1024 bits, `fips140=only` refuses what is not FIPS 140-3 (go.dev/doc/godebug,
# go.dev/doc/security/fips140) -- and GOFIPS140 picks the Go Cryptographic Module a build links. Each
# is a place: the choice is made there, not on the line that calls crypto/tls. Written as a `godebug`
# line or block of go.mod or go.work, a `//go:debug` directive, or `GODEBUG=` / `GOFIPS140=` in a
# script's or a Dockerfile's environment. Only the settings whose names concern cryptography
# (buildgap._GODEBUG_CRYPTO): `http2client=0` is not one. A value read from elsewhere (`$X`) is not
# a setting written here.
GO_SETTING_BYTES = re.compile(rb"godebug|go:debug|GODEBUG|GOFIPS140")
_GO_DEBUG_DIRECTIVE = re.compile(r"^//go:debug\s+([\w.-]+)=(\S+)\s*$")
_GO_MOD_GODEBUG = re.compile(r"^\s*godebug\s+([\w.-]+)=(\S+)\s*(?://.*)?$")
_GO_MOD_GODEBUG_LINE = re.compile(r"^\s*([\w.-]+)=(\S+)\s*(?://.*)?$")
_GO_ENV_SETTING = re.compile(r"\b(GODEBUG|GOFIPS140)\s*[=:]\s*[\"']?([^\s\"'$]+)")


def _go_crypto_setting(name: str) -> bool:
    from .buildgap import _GODEBUG_CRYPTO  # local: the one list of crypto GODEBUG prefixes
    return name.startswith(_GODEBUG_CRYPTO)


def go_settings(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    name = rel_path.rsplit("/", 1)[-1]
    module_file = name in ("go.mod", "go.work")
    block = False

    def add(number: int, setting: str, value: str, read_from: str) -> None:
        out.append({"path": rel_path, "line": number, "setting": setting, "value": value,
                    "read_from": read_from, "kind": "go_setting",
                    "excerpt": lines[number - 1].strip()[:200],
                    "in_test_code": in_test_code(rel_path)})

    for number, text in enumerate(lines, 1):
        stripped = text.strip()
        if module_file:
            if block:
                if stripped == ")":
                    block = False
                    continue
                match = _GO_MOD_GODEBUG_LINE.match(text)
                if match and _go_crypto_setting(match.group(1)):
                    add(number, match.group(1), match.group(2), f"godebug ({name})")
                continue
            if re.match(r"godebug\s*\($", stripped):
                block = True
                continue
            match = _GO_MOD_GODEBUG.match(text)
            if match and _go_crypto_setting(match.group(1)):
                add(number, match.group(1), match.group(2), f"godebug ({name})")
            continue
        if rel_path.endswith(".go"):
            match = _GO_DEBUG_DIRECTIVE.match(stripped)
            if match and _go_crypto_setting(match.group(1)):
                add(number, match.group(1), match.group(2), "//go:debug")
            continue
        if stripped.startswith(("#", "//")):
            continue
        for match in _GO_ENV_SETTING.finditer(text):
            if match.group(1) == "GOFIPS140":
                add(number, "GOFIPS140", match.group(2), "GOFIPS140")
                continue
            for pair in match.group(2).split(","):
                key, eq, value = pair.partition("=")
                if eq and value and _go_crypto_setting(key):
                    add(number, key, value, "GODEBUG")
    return out


# Row 528 (audit #17), decided 17.11: a signature made by a remote service or an agent, whose key
# and algorithm are not in the files, is a place in chosen_outside_files, as an environment read
# is. boto3 KMS `sign(...)` with no algorithm written on the line (AWS KMS API Sign:
# SigningAlgorithm is required, so a name there is a value read elsewhere); Google Cloud KMS
# `asymmetric_sign` (the algorithm is the key version's); HashiCorp Vault transit `transit/sign/`
# by an HTTP or client write, and hvac's `transit.sign_data` (the transit key's type); paramiko
# ssh-agent keys' `sign_ssh_data`. Lines only, never a comment; no family is claimed.
_REMOTE_SIGN_BYTES = (b"kms", b"asymmetric", b"Asymmetric", b"transit", b"sign_ssh_data")
_REMOTE_SIGNING = (
    (re.compile(r"\.sign\s*\((?=[^)]*\bKeyId\s*=)(?![^)]*\bSigningAlgorithm\s*=\s*[\"'])"),
     "AWS KMS (boto3 kms.sign)", "kms", re.compile(r"\bclient\(\s*[\"']kms[\"']")),
    (re.compile(r"\basymmetric_?sign\s*\(", re.IGNORECASE),
     "Google Cloud KMS (asymmetric_sign)", "kms", re.compile(r"kms", re.IGNORECASE)),
    (re.compile(r"(?:\b(?:requests|httpx|session|client)\.(?:post|put)\s*\(|\bfetch\s*\(|\bcurl\b|"
                r"\.Logical\(\)\.Write\w*\s*\(|\bvault\s+write\b)[^\n]*transit/sign/"
                r"|\.transit\.sign_data\s*\("),
     "HashiCorp Vault transit (transit/sign)", "vault", None),
    (re.compile(r"\.sign_ssh_data\s*\("), "ssh-agent (paramiko Agent)", "ssh_agent",
     re.compile(r"\bAgent\s*\(")),
)


def remote_signing(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    out: list[dict[str, Any]] = []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*", ";", "--")):
            continue
        # A call wrapped over lines (`kms.sign(KeyId=k,` / `SigningAlgorithm='...')`) is read
        # with the four lines after it; the match must open on this line.
        window = " ".join(lines[number - 1:number + 4])
        for pattern, where, location, needs in _REMOTE_SIGNING:
            hit = pattern.search(window)
            if hit and hit.start() < len(line) and (needs is None or needs.search(text)):
                out.append({"path": rel_path, "line": number, "setting": "signing algorithm",
                            "read_from": where, "kind": "remote_signing",
                            "key_location": location, "excerpt": stripped[:200],
                            "in_test_code": in_test_code(rel_path)})
                break
    return out


# Row 443 (09.11.2026): a certificate an IaC file names by reference -- an ARN from a variable, a
# data source, a module, a parameter, an import, or written literally -- is in AWS Certificate
# Manager or IAM, not in the files: a place, with no family claimed. The attributes are each
# tool's own (Terraform AWS provider docs: aws_lb_listener, aws_lb_listener_certificate, aws_elb,
# aws_cloudfront_distribution, aws_api_gateway_domain_name, aws_apigatewayv2_domain_name;
# CloudFormation: ELBv2 Certificate, ELB Listeners, CloudFront ViewerCertificate, ApiGateway
# DomainName; CDK ListenerCertificate.fromArn, Certificate.fromCertificateArn; read 30.11.2026).
# A reference to a certificate resource of the same configuration or template is not a place.
CERTIFICATE_REFERENCE_BYTES = re.compile(
    rb"certificate_arn|ssl_certificate_id|iam_certificate_id|CertificateArn|SSLCertificateId|"
    rb"IamCertificateId|ListenerCertificate\.from|Certificate\.from_?[cC]ertificate_?[aA]rn")
# Where the documentation says the source: "AWS Certificate Manager is the only supported source"
# (API Gateway's certificate_arn and regional_certificate_arn), "AWS Certificate Manager"
# (CloudFront's acm_certificate_arn), "IAM certificate identifier" (iam_certificate_id). Elsewhere
# (a load balancer's certificate_arn, ssl_certificate_id) ACM or IAM, read from a literal ARN only.
_CERT_SETTING_LOCATION = {"regional_certificate_arn": "acm", "acm_certificate_arn": "acm",
                          "iam_certificate_id": "iam", "RegionalCertificateArn": "acm",
                          "AcmCertificateArn": "acm", "IamCertificateId": "iam"}
_TF_CERT = re.compile(r"^\s*(certificate_arn|regional_certificate_arn|ssl_certificate_id|"
                      r"acm_certificate_arn|iam_certificate_id)\s*=\s*(.+?)\s*(?:#.*|//.*)?$")
_TF_OUTSIDE = re.compile(r'^"?(?:\$\{\s*)?(?:var|data|module|local)\.[\w.\[\]"-]+|^"arn:aws[\w-]*:(?:acm|iam):')
_CFN_CERT = re.compile(r'^\s*(?:-\s*)?"?(CertificateArn|SSLCertificateId|AcmCertificateArn|'
                       r'IamCertificateId|RegionalCertificateArn)"?\s*:\s*(.*?)\s*,?\s*$')
_CFN_OUTSIDE = re.compile(r'^(?:!Ref\s+(\w+)|!ImportValue\b|!Sub\b|\{\s*"Ref"\s*:\s*"(\w+)"|'
                          r'\{\s*"Fn::(?:ImportValue|Sub)"|["\']?arn:aws[\w-]*:(?:acm|iam):)')
_CFN_NEXT = re.compile(r'^\s*"?(?:Ref"?\s*:\s*"?(\w+)|Fn::(?:ImportValue|Sub)\b)')
_CFN_CERT_RESOURCE = re.compile(r"AWS::(?:CertificateManager::Certificate|IAM::ServerCertificate)")
_CDK_CERT = re.compile(r"\bListenerCertificate\.from_?[aA]rn\s*\(|"
                       r"\bCertificate\.from(?:CertificateArn|_certificate_arn)\s*\(")
_ARN_SERVICE = re.compile(r"arn:aws[\w-]*:(acm|iam):")


def _cfn_resources_of_type(lines: list[str]) -> set[str]:
    """Logical names of the template's own certificate resources (YAML `Name:` then `Type:`, or
    JSON `"Name": {` then `"Type":`)."""
    names = set()
    for n, line in enumerate(lines):
        if _CFN_CERT_RESOURCE.search(line) and "Type" in line:
            for back in range(n - 1, max(n - 3, -1), -1):
                m = re.match(r'^\s*"?(\w+)"?\s*:\s*\{?\s*$', lines[back])
                if m:
                    names.add(m.group(1))
                    break
    return names


def certificate_references(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    suffix = pathname.suffix(rel_path).lower()
    terraform = suffix in (".tf", ".tf.json")
    template = suffix in (".yaml", ".yml", ".json", ".template")
    cdk = suffix in (".ts", ".js", ".mjs", ".py")
    own = _cfn_resources_of_type(lines) if template else set()
    out: list[dict[str, Any]] = []

    def add(number: int, setting: str, value: str) -> None:
        arn = _ARN_SERVICE.search(value)
        location = (_CERT_SETTING_LOCATION.get(setting)
                    or (arn.group(1) if arn else "not determined"))
        out.append({"path": rel_path, "line": number, "setting": setting, "read_from": value[:200],
                    "kind": "certificate_reference", "key_location": location,
                    "excerpt": lines[number - 1].strip()[:200],
                    "in_test_code": in_test_code(rel_path)})

    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        if terraform:
            m = _TF_CERT.match(line)
            if m and _TF_OUTSIDE.match(m.group(2)):
                add(number, m.group(1), m.group(2))
            continue
        if template:
            m = _CFN_CERT.match(line)
            if not m:
                continue
            value = m.group(2)
            if not value or value in ("{", "|"):
                nxt = lines[number] if number < len(lines) else ""
                follow = _CFN_NEXT.match(nxt)
                if follow and follow.group(1) not in own:
                    add(number, m.group(1), nxt.strip())
                continue
            ref = _CFN_OUTSIDE.match(value)
            if ref and (ref.group(1) or ref.group(2)) not in own:
                add(number, m.group(1), value)
            continue
        if cdk:
            m = _CDK_CERT.search(line)
            if m:
                add(number, m.group(0).rstrip("( "), stripped)
    return out


# Row 536 (19.11.2026): an RFC 3161 time-stamp request. The token is signed by the time-stamping
# authority with its own key, so the signature algorithm is chosen there -- a place, as a KMS
# signature is; no family is claimed. The hash of the request's messageImprint is the requester's
# choice and is said as `hash_choice`; where none is written, the library's default, which differs
# by version (openssl-ts(1): "The default is SHA-256." in 3.0, "The default is SHA-1." in 1.1.1).
# Only the request: `openssl ts -reply` signs with a local key (`-inkey`) and `-verify` chooses
# nothing. rfc3161ng RemoteTimestamper (`hashname=`), Bouncy Castle TimeStampRequestGenerator
# `generate(digestAlgorithm, digest)`, .NET Rfc3161TimestampRequest.CreateFromData/CreateFromHash
# (`HashAlgorithmName`); pages read 19.11.2026.
TIMESTAMP_BYTES = re.compile(rb"openssl\s+ts\b|rfc3161ng|TimeStampRequestGenerator|"
                             rb"Rfc3161TimestampRequest")
_OPENSSL_TS_QUERY = re.compile(r"\bopenssl\s+ts\s+-query\b([^|;&\n]*)")
_OPENSSL_DIGEST_FLAG = re.compile(r"\s-(sha\d+(?:-\d+)?|sha3-\d+|shake\d+|md[245]|sm3|ripemd160|"
                                  r"blake2[bs]\d+|whirlpool|mdc2)(?![\w-])", re.IGNORECASE)
# A digest flag named by a shell variable (`-$DIGEST`, `-${HASH}`): written, not readable here.
_OPENSSL_VARIABLE_FLAG = re.compile(r"\s-\$\{?\w+\}?(?![\w-])")
_RFC3161NG = re.compile(r"\bRemoteTimestamper\s*\(")
_HASHNAME = re.compile(r"\bhashname\s*=\s*(?:[\"']([\w-]+)[\"'])?")
# The request generator's `generate(digestAlgorithm, digest)`, on a variable the file declares as a
# TimeStampRequestGenerator or on `new TimeStampRequestGenerator()`: TimeStampTokenGenerator's
# `generate(...)` is the authority's own, local signing (second independent review, 19.11).
_BC_TSP_GENERATE = re.compile(r"(?:\b(\w+)|\bnew\s+TimeStampRequestGenerator\s*\(\s*\)\s*)"
                              r"\.generate\s*\(\s*([\w.]+)\s*,")
# A variable declared with the type, or assigned a new generator without it (Java's `var g =
# new TimeStampRequestGenerator()`, Kotlin's `val g = TimeStampRequestGenerator()`; re-review, 19.11).
_BC_TSP_DECLARED = re.compile(r"\bTimeStampRequestGenerator\s+(\w+)\s*[=;,)]"
                              r"|\b(\w+)\s*=\s*(?:new\s+)?TimeStampRequestGenerator\s*\(")
# `openssl ts -query -in req.tsq` prints a request made before: not a new one.
_OPENSSL_TS_PRINT = re.compile(r"\s-in\s")
# Bouncy Castle's digest identifiers by their class (TSPAlgorithms, the OID classes): a fixed name.
_BC_DIGEST_NAME = re.compile(r"(?:TSPAlgorithms|NISTObjectIdentifiers|OIWObjectIdentifiers|"
                             r"TeleTrusTObjectIdentifiers|CryptoProObjectIdentifiers|"
                             r"GMObjectIdentifiers)\.\w+$")
_DOTNET_TSP = re.compile(r"\bRfc3161TimestampRequest\.CreateFrom(?:Data|Hash)\s*\(")
_HASH_ALGORITHM_NAME = re.compile(r"\bHashAlgorithmName\.\w+")
# Never source text in `hash_choice` (the masked levels mask the excerpt, not this field): a known
# name, the library's default where the whole request was read and none is written, or this.
_HASH_NOT_A_VALUE = "set in the request, not read as a value"
# The digest names said as written, compared without case, `-`, `_` or a leading `id`
# (`SHA-256`, `sha3_256`, `id_sha256`, `GOST3411_2012_256`); any other name in the same slot is
# source text and is not said (second independent review of 0.51.0, 19.11: `zzneedlehash`).
_DIGEST_NAMES = frozenset({
    "md2", "md4", "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512224", "sha512256",
    "sha3224", "sha3256", "sha3384", "sha3512", "shake128", "shake256", "sm3", "ripemd128",
    "ripemd160", "ripemd256", "gost3411", "gost34112012256", "gost34112012512", "blake2b512",
    "blake2s256", "whirlpool", "mdc2"})


def _a_digest_name(name: str) -> bool:
    key = re.sub(r"[-_]", "", name.lower())
    return (key[2:] if key.startswith("id") else key) in _DIGEST_NAMES
_HASH_NOT_READ = "not read: the call goes on past the lines read"


def _call_arguments(window: str, start: int) -> str | None:
    """The text inside the parentheses that open at or after `start`, or None where they do not
    close in the window."""
    depth, quote, escaped = 0, "", False
    for i in range(window.index("(", start), len(window)):
        c = window[i]
        if quote:
            # A `)` inside a string is the string's (second independent review, 19.11).
            escaped, quote = (False, quote) if escaped else (c == "\\", "" if c == quote else quote)
            continue
        if c in "\"'":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return window[window.index("(", start) + 1:i]
    return None


def remote_timestamps(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    bc = "TimeStampRequestGenerator" in text
    generators = {a or b for a, b in _BC_TSP_DECLARED.findall(text)} if bc else set()
    rfc3161ng = "rfc3161ng" in text
    out: list[dict[str, Any]] = []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*", ";", "--")):
            continue
        window = " ".join(lines[number - 1:number + 4])
        where = chosen = None
        ts = _OPENSSL_TS_QUERY.search(line)
        if ts and _OPENSSL_TS_PRINT.search(ts.group(1)) and not re.search(r"\s-(?:data|digest)\s",
                                                                          ts.group(1)):
            ts = None
        if ts:
            # A command continued with `\` goes on to the next lines (up to four).
            command, at = ts.group(1), number
            while command.rstrip().endswith("\\") and at < len(lines) and at < number + 4:
                command, at = command.rstrip()[:-1] + " " + lines[at], at + 1
            flag = _OPENSSL_DIGEST_FLAG.search(command)
            where = "RFC 3161 time-stamping authority (openssl ts -query)"
            chosen = (flag.group(1).lower() if flag else _HASH_NOT_A_VALUE
                      if _OPENSSL_VARIABLE_FLAG.search(command) else _HASH_NOT_READ
                      if command.rstrip().endswith("\\") else "default of the OpenSSL in use")
        elif rfc3161ng and _RFC3161NG.search(line):
            arguments = _call_arguments(window, window.index("RemoteTimestamper"))
            named = _HASHNAME.search(arguments) if arguments is not None else None
            where = "RFC 3161 time-stamping authority (rfc3161ng RemoteTimestamper)"
            chosen = (_HASH_NOT_READ if arguments is None else
                      "default of the rfc3161ng in use" if not named else
                      named.group(1).lower() if named.group(1) and _a_digest_name(named.group(1))
                      else _HASH_NOT_A_VALUE)
        elif bc and any(m.group(1) is None or m.group(1) in generators
                        for m in _BC_TSP_GENERATE.finditer(line)):
            where = "RFC 3161 time-stamping authority (Bouncy Castle TimeStampRequestGenerator)"
            first = next(m.group(2) for m in _BC_TSP_GENERATE.finditer(line)
                         if m.group(1) is None or m.group(1) in generators)
            chosen = (first if _BC_DIGEST_NAME.match(first)
                      and _a_digest_name(first.rsplit(".", 1)[-1]) else _HASH_NOT_A_VALUE)
        elif _DOTNET_TSP.search(line):
            # Only inside the call's own arguments, never the next statement.
            arguments = _call_arguments(window, _DOTNET_TSP.search(window).start())
            named = _HASH_ALGORITHM_NAME.search(arguments) if arguments is not None else None
            where = "RFC 3161 time-stamping authority (.NET Rfc3161TimestampRequest)"
            chosen = (_HASH_NOT_READ if arguments is None else named.group(0)
                      if named and _a_digest_name(named.group(0).rsplit(".", 1)[-1])
                      else _HASH_NOT_A_VALUE)
        if where:
            out.append({"path": rel_path, "line": number,
                        "setting": "time-stamp signature algorithm", "read_from": where,
                        "kind": "remote_timestamp", "key_location": "tsa",
                        "hash_choice": chosen, "excerpt": stripped[:200],
                        "in_test_code": in_test_code(rel_path)})
    return out


# Who owns a place, as the repository's CODEOWNERS says (ZA-OPRAVYANE row 94, Dhiraj S.,
# 23.10.2026: "one CBOM, many owners ... the device teams own their rows"). GitHub reads the
# first of .github/CODEOWNERS, CODEOWNERS, docs/CODEOWNERS; the last matching line wins; the
# patterns follow most of gitignore's rules (GitHub Docs, "About code owners", read
# 23.10.2026). GitLab's .gitlab/CODEOWNERS is read last; its [Section] headers are skipped.
# An owner is put on each place -- an occurrence, not a component -- with the line that
# said it: an assumption from that file, not a fact about who runs the code.
CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS",
                        ".gitlab/CODEOWNERS")


def _codeowners_pattern(pattern: str) -> re.Pattern:
    """A CODEOWNERS pattern as a regex over a file's path from the root.

    gitignore's rules: a slash at the start or in the middle anchors the pattern at the
    root, otherwise it matches at any depth; a trailing slash matches a directory and
    everything beneath it; `*` stays within one path segment and `**` crosses them. A
    pattern that names a directory owns what is beneath it, except where its last
    segment is a wildcard: GitHub's own example says `docs/*` matches
    docs/getting-started.md and not docs/build-app/troubleshooting.md.
    """
    directory = pattern.endswith("/")
    body = pattern.strip("/")
    anchored = pattern.startswith("/") or "/" in body
    out, i = "", 0
    while i < len(body):
        if body.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif body.startswith("/**", i) and i + 3 == len(body):
            out, i = out + "/.*", i + 3
        elif body[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif body[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(body[i]), i + 1
    last = body.rsplit("/", 1)[-1]
    tail = "/.*" if directory else ("" if ("*" in last or "?" in last) else "(?:/.*)?")
    return re.compile(("^" if anchored else "^(?:.*/)?") + out + tail + "$")


def _read_codeowners(path: str, lines: list[str]) -> list[tuple[re.Pattern, list[str], str]]:
    rules: list[tuple[re.Pattern, list[str], str]] = []
    for number, line in enumerate(lines, 1):
        text = line.split(" #", 1)[0].strip()
        if not text or text.startswith(("#", "[", "^[")):
            continue
        pattern, *owners = text.split()
        rules.append((_codeowners_pattern(pattern), owners, f"{path}:{number}"))
    return rules


def _attach_owners(items: list[dict[str, Any]],
                   rules: list[tuple[re.Pattern, list[str], str]]) -> None:
    """The owners of each item's path by the last matching CODEOWNERS line. A matching line
    that names no owner leaves the place unowned, as GitHub reads it."""
    for item in items:
        path = item.get("path")
        if not isinstance(path, str):
            continue
        match = next((rule for rule in reversed(rules) if rule[0].match(path)), None)
        if match and match[1]:
            item["owners"] = list(match[1])
            item["owners_source"] = match[2]


def _sizes_by_algorithm(findings: list[dict[str, Any]]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for f in findings:
        if isinstance(f.get("key_size"), int):
            out.setdefault(f["algorithm"], []).append(f["key_size"])
    return out


# A post-quantum parameter set written on the line (release A, M4): what the CBOM's
# parameterSetIdentifier, OID and NIST category need, and what a family name alone does not
# say. The FIPS 203/204/205 names, with or without separators, never preceded by a letter
# (`HashML-DSA`, `HashSLH-DSA` are the pre-hash variants, which have other OIDs). A line
# naming two sets of one family gives none.
_PARAMETER_SETS: dict[str, tuple[re.Pattern[str], Any]] = {
    # Row 488: and Go's crypto/mlkem names (Go 1.26 source: GenerateKey768, NewEncapsulationKey768,
    # NewDecapsulationKey768, EncapsulationKey768, DecapsulationKey768, and the 1024 forms).
    "ML-KEM": (re.compile(r"(?<![a-z])ml[-_]?kem[-_]?(512|768|1024)(?!\d)"
                          r"|\b(?:GenerateKey|(?:New)?(?:En|De)capsulationKey)(768|1024)\b", re.I),
               lambda m: m.group(1) or m.group(2)),
    "ML-DSA": (re.compile(r"(?<![a-z])ml[-_]?dsa[-_]?(44|65|87)(?!\d)", re.I),
               lambda m: m.group(1)),
    # Row 486: liboqs puts `PURE_` or `<hash>_PREHASH_` before the set (src/sig/sig.h:
    # SLH_DSA_PURE_SHA2_128S, SLH_DSA_SHA2_512_224_PREHASH_SHAKE_128F).
    "SLH-DSA": (re.compile(r"(?<![a-z])slh[-_]?dsa[-_]?"
                           r"(?:pure[-_]?|(?:sha2|sha3|shake)(?:[-_]?\d{3}){1,2}[-_]?prehash[-_]?)?"
                           r"(sha2|shake)[-_]?(128|192|256)([sf])(?![a-z0-9])", re.I),
                lambda m: f"{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}"),
    # Streamlined NTRU Prime's parameter sets (NTRU Prime round 3 specification, sntrup653
    # ... sntrup1277; OpenSSH's sntrup761x25519-sha512), release 3d.
    "NTRU": (re.compile(r"(?<![a-z])sntrup[-_]?(653|761|857|953|1013|1277)(?!\d)", re.I),
             lambda m: f"sntrup{m.group(1)}"),
    # FrodoKEM: the size and the variant that generates the matrix A, `976-AES` -- the form the
    # registry hybrids give their FrodoKEM half (row 548). liboqs's `FrodoKEM-976-AES` and
    # `OQS_KEM_alg_frodokem_976_aes`, PQClean's `FRODOKEM976AES`, oqs-provider's `frodo976aes`.
    # The ephemeral eFrodoKEM (liboqs `eFrodoKEM-1344-SHAKE`, `OQS_KEM_alg_efrodokem_1344_shake`)
    # is a parameter set of its own in the FrodoKEM specification and carries its name.
    "FrodoKEM": (re.compile(r"(?<![a-z])(e?)frodo(?:kem)?[-_]?(640|976|1344)[-_]?(aes|shake)"
                            r"(?![a-z0-9])", re.I),
                 lambda m: f"{'eFrodoKEM-' if m.group(1) else ''}{m.group(2)}-{m.group(3).upper()}"),
}


# Hybrid key exchanges by name, with their two halves (release A, M4h): the CBOM makes the
# hybrid one asset depending on both. Halves as (family, parameter set or None).
# TLS: the IANA TLS Supported Groups registry, draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768,
# SecP256r1MLKEM768, SecP384r1MLKEM1024), draft-tls-westerbaan-xyber768d00 (the Kyber
# drafts); curveSM2MLKEM768 as the registry names it. SSH: draft-ietf-sshm-mlkem-hybrid-kex
# (mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384) and the
# Streamlined NTRU Prime draft (sntrup761x25519-sha512, OpenSSH 9.0's default; sntrup761
# is in the NTRU family here, classifier.py). X-Wing: draft-connolly-cfrg-xwing-kem. IKE:
# strongSwan's proposal keywords (docs.strongswan.org, config/proposals).
HYBRIDS: dict[str, tuple[str, tuple[tuple[str, str | None], ...]]] = {
    name.lower(): (name, halves) for name, halves in (
        ("X25519MLKEM768", (("X25519", None), ("ML-KEM", "768"))),
        ("SecP256r1MLKEM768", (("ECDH", "P-256"), ("ML-KEM", "768"))),
        ("SecP384r1MLKEM1024", (("ECDH", "P-384"), ("ML-KEM", "1024"))),
        ("X25519Kyber768Draft00", (("X25519", None), ("Kyber", "768"))),
        ("SecP256r1Kyber768Draft00", (("ECDH", "P-256"), ("Kyber", "768"))),
        ("curveSM2MLKEM768", (("SM2", None), ("ML-KEM", "768"))),
        # Row 711: the rest of the registry's ML-KEM hybrids (IANA TLS Supported Groups, read
        # 08.12.2026, last updated 2026-11-05): 4585 SecP256r1MLKEM512 and 4586 MLKEM512X25519
        # (draft-rosomakho-tls-ecdhe-mlkem512-00), 4591 MLKEM1024X448
        # (draft-preussmattsson-tls-mlkem1024-x448-01). MLKEM768X448 is not in the registry.
        ("SecP256r1MLKEM512", (("ECDH", "P-256"), ("ML-KEM", "512"))),
        ("MLKEM512X25519", (("ML-KEM", "512"), ("X25519", None))),
        ("MLKEM1024X448", (("ML-KEM", "1024"), ("X448", None))),
        ("mlkem768x25519-sha256", (("ML-KEM", "768"), ("X25519", None))),
        ("mlkem768nistp256-sha256", (("ML-KEM", "768"), ("ECDH", "P-256"))),
        ("mlkem1024nistp384-sha384", (("ML-KEM", "1024"), ("ECDH", "P-384"))),
        ("sntrup761x25519-sha512", (("NTRU", "sntrup761"), ("X25519", None))),
        ("X-Wing", (("ML-KEM", "768"), ("X25519", None))),
        # strongSwan, an RFC 9370 additional key exchange: `ecp256-ke1_mlkem768` (proposals
        # page: "prefixing the algorithm keyword with keX_"; ecp256 is IANA group 19).
        ("ecp256-ke1_mlkem768", (("ECDH", "P-256"), ("ML-KEM", "768"))),
    )}
# Rows 637, 608 (27.11.2026): the operation, not the one spelling above. strongSwan's proposals
# page (read 30.11.2026): "prefixing the algorithm keyword with keX_ (where X is a number between
# 1 and 7)", "x25519-ke1_mlkem768 adds ML-KEM-768 as additional key exchange method after the
# initial key exchange with X25519", gaps allowed ("x25519-ke7_mlkem768"). Every initial method
# (ike.STRONGSWAN_GROUPS) with every ML-KEM keyword; "The order of algorithms of different kinds
# doesn't matter", so they are paired within a proposal (scan_hybrid_names), not by adjacency.
_STRONGSWAN_PQ = {"mlkem512": "512", "mlkem768": "768", "mlkem1024": "1024"}


def _strongswan_half(keyword: str) -> tuple[str, str | None]:
    family, _name, size, curve = ike.IKE_GROUPS[ike.STRONGSWAN_GROUPS[keyword]]
    return family, curve or (str(size) if family == "DH" and size else None)


STRONGSWAN_HYBRIDS = {
    f"{kw}-ke{n}_{pq}": (_strongswan_half(kw), ("ML-KEM", param))
    for kw in ike.STRONGSWAN_GROUPS for n in range(1, 8) for pq, param in _STRONGSWAN_PQ.items()}
for _name, _halves in STRONGSWAN_HYBRIDS.items():
    HYBRIDS.setdefault(_name, (_name, _halves))
_STRONGSWAN_KE = re.compile(r"(?<![A-Za-z0-9])ke[1-7]_mlkem(?:512|768|1024)(?![A-Za-z0-9])", re.I)


def _strongswan_proposals(line: str) -> list[str]:
    """The dash-joined proposals holding a keN_mlkem keyword, widened from the keyword outwards.
    A pattern that widened from every position (`[\\w-]*ke...`) took quadratic time on a long
    minified line (MasterKale/SimpleWebAuthn in the corpus, 30.11.2026)."""
    if "_mlkem" not in line.lower():
        return []
    spans: list[tuple[int, int]] = []
    for m in _STRONGSWAN_KE.finditer(line):
        if spans and m.start() < spans[-1][1]:
            continue
        start, end = m.start(), m.end()
        while start > 0 and (line[start - 1].isalnum() or line[start - 1] in "_-"):
            start -= 1
        while end < len(line) and (line[end].isalnum() or line[end] in "_-"):
            end += 1
        spans.append((start, end))
    return [line[a:b] for a, b in spans]
# Rows 477, 478: a composite ML-DSA signature (RFC 10073) is a hybrid too, named by its name,
# its label or its OID; one table (oids.COMPOSITE_ML_DSA), the name as the entry's name.
for _oid, (_name, _label, _halves, _) in oids.COMPOSITE_ML_DSA.items():
    for _key in (_name, _label, _oid):
        HYBRIDS[_key.lower()] = (_name, _halves)
# The strongSwan combinations are paired by scan_hybrid_names, not searched one by one.
_HYBRID_NAME = re.compile(
    r"(?<![A-Za-z0-9])(" + "|".join(re.escape(n) for n in sorted(
        set(HYBRIDS) - set(STRONGSWAN_HYBRIDS) | {"ecp256-ke1_mlkem768"}, key=len, reverse=True))
    + r")(?:@openssh\.com)?(?![A-Za-z0-9])", re.IGNORECASE)


def line_gate(use_core: bool = True) -> linegate.Gate:
    """The line gate of these rules (linegate.Gate): every match of _HYBRID_NAME holds one of
    the HYBRIDS names, which are its words for scan_hybrid_names, and the cipher and group
    settings are their own regexes (release 3c)."""
    return linegate.Gate([f[3] for f in _FILTERED_PATTERNS], [f[2] for f in _FILTERED_PATTERNS],
                         _BLOB.pattern, use_core=use_core, rule_words=tuple(HYBRIDS),
                         rule_patterns=_SETTING_PATTERNS)


# assets._cipher_setting and assets._group_setting are true only where one of these matches
# the raw line; the rules behind them (static RSA suites, cipher strings, TLS groups, hybrid
# groups) report nothing elsewhere. The line gate searches them as they are (release 3c).
_SETTING_PATTERNS = tuple(
    (p, _warm.derived("prefilter", (p.pattern, p.flags), lambda p=p: _prefilter(p)))
    for p in (_TLS_CIPHER_SETTING, _HAPROXY_CIPHERS, _TLS_GROUP_SETTING, _HAPROXY_CURVES, _NTS_CURVES,
              GROUP_CONSTANT, SECLEVEL_SETTING))


# The lines of a file any rule could match, in one search of the file (release D). The other
# lines are passed over by every per-line rule.
LINE_GATE = line_gate()


# Row 548 (24.11.2026): a hybrid KEM by the name a scheme registry gives it -- katzenpost/hpqc's
# combiner, kem/schemes/schemes.go at 30f6aab: `"MLKEM768-X25519"`, `"HQC-256-X448"`,
# `"FrodoKEM-640-SHAKE-X448"`, and `"X25519-MLKEM768"` the other way round. A post-quantum KEM and
# X25519 or X448 joined by a hyphen, the whole of a string literal; the halves from the name.
_REGISTRY_PQ_HALF = (
    (re.compile(r"ML-?KEM(?:Hedged)?(512|768|1024)", re.I), "ML-KEM", lambda m: m.group(1)),
    (re.compile(r"Kyber(512|768|1024)", re.I), "Kyber", lambda m: m.group(1)),
    (re.compile(r"HQC-?(128|192|256)", re.I), "HQC", lambda m: m.group(1)),
    (re.compile(r"FrodoKEM-?(640|976|1344)-?(SHAKE|AES)", re.I), "FrodoKEM",
     lambda m: f"{m.group(1)}-{m.group(2).upper()}"),
    (re.compile(r"(sntrup\d{3,7})", re.I), "NTRU", lambda m: m.group(1).lower()),
    (re.compile(r"mceliece(\d{6,7}f?)", re.I), "Classic McEliece", lambda m: m.group(1).lower()),
    (re.compile(r"CTIDH(511|512|1024|2048)", re.I), "CSIDH/CTIDH", lambda m: m.group(1)),
)
_REGISTRY_HYBRID = re.compile(r"[\"'`]((?:[A-Za-z][\w-]*?-X(?:25519|448))|(?:X(?:25519|448)-[A-Za-z][\w-]*?))[\"'`]")


def registry_hybrid(name: str) -> list[tuple[str, str | None]] | None:
    """The two halves of a registry hybrid name (row 548), in the name's order, or None."""
    for classical in ("X25519", "X448"):
        if name.startswith(classical + "-"):
            pq, order = name[len(classical) + 1:], "classical_first"
        elif name.endswith("-" + classical):
            pq, order = name[:-len(classical) - 1], "pq_first"
        else:
            continue
        for pattern, family, param in _REGISTRY_PQ_HALF:
            m = pattern.fullmatch(pq)
            if m:
                halves = [(family, param(m)), (classical, None)]
                return halves if order == "pq_first" else halves[::-1]
    return None


def scan_hybrid_names(line: str) -> list[str]:
    """The hybrids this line names, by their registered spelling."""
    lowered = line.lower()
    if ("kem" not in lowered and "sntrup" not in lowered and "wing" not in lowered
            and "mldsa" not in lowered and "5.5.7.6." not in lowered
            and "x25519" not in lowered and "x448" not in lowered):
        return []
    out: list[str] = []
    for match in _HYBRID_NAME.finditer(line):
        name = HYBRIDS[match.group(1).lower()][0]
        if name not in out:
            out.append(name)
    # Rows 637, 608: a strongSwan proposal's initial methods, each with each additional ML-KEM.
    for proposal in _strongswan_proposals(line):
        tokens = proposal.lower().split("-")
        initial = [t for t in tokens if t in ike.STRONGSWAN_GROUPS]
        extra = [t for t in tokens if re.fullmatch(r"ke[1-7]_mlkem(?:512|768|1024)", t)]
        for kw in initial:
            for ke in extra:
                name = HYBRIDS[f"{kw}-{ke}"][0]
                if name not in out:
                    out.append(name)
    # Row 548: a registry's hybrid names, as written.
    for match in _REGISTRY_HYBRID.finditer(line):
        if match.group(1) not in out and registry_hybrid(match.group(1)):
            out.append(match.group(1))
    return out


# Row 489: a KMS alias written anywhere, and Terraform's aws_kms_alias and aws_kms_key blocks,
# so a composite declared beside two aliases can be tied to the keys they name (_link_kms_keys).
_KMS_ALIAS = re.compile(r"(?<![\w/-])alias/[\w/+=,.@-]+")
_TF_KMS_BLOCK = re.compile(r'^\s*resource\s+"(aws_kms_key|aws_kms_alias)"\s+"([\w-]+)"')
_TF_BLOCK_START = re.compile(r"^\s*(?:resource|data|module|variable|output|locals)\b")
_TF_KEY_SPEC = re.compile(r'^\s*(?:customer_master_key_spec|key_spec)\s*=\s*"(\w+)"')
_TF_ALIAS_NAME = re.compile(r'^\s*name\s*=\s*"(alias/[^"]+)"')
_TF_TARGET = re.compile(r"^\s*target_key_id\s*=\s*aws_kms_key\.([\w-]+)\.(?:key_id|arn|id)\b")
# AWS KMS key specs, as the half of a composite they are (KeySpec, AWS KMS API reference).
_KMS_SPEC_HALF = {"ML_DSA_44": ("ML-DSA", "44"), "ML_DSA_65": ("ML-DSA", "65"),
                  "ML_DSA_87": ("ML-DSA", "87"), "ECC_NIST_P256": ("ECDSA", "P-256"),
                  "ECC_NIST_P384": ("ECDSA", "P-384"), "ECC_NIST_P521": ("ECDSA", "P-521"),
                  "RSA_2048": ("RSA", "2048"), "RSA_3072": ("RSA", "3072"),
                  "RSA_4096": ("RSA", "4096")}


def kms_references(rel_path: str, lines: list[str], terraform: bool) -> list[dict[str, Any]]:
    """The KMS aliases a file writes, and in Terraform the aliases and keys it declares."""
    out: list[dict[str, Any]] = []
    block: dict[str, Any] | None = None
    for number, line in enumerate(lines, 1):
        if terraform:
            start = _TF_KMS_BLOCK.match(line)
            if start or _TF_BLOCK_START.match(line):
                block = None
            if start:
                block = {"kind": "tf_" + start.group(1)[4:], "path": rel_path, "line": number,
                         "name": start.group(2)}
                out.append(block)
                continue
            if block is not None:
                spec, name, target = (_TF_KEY_SPEC.match(line), _TF_ALIAS_NAME.match(line),
                                      _TF_TARGET.match(line))
                if block["kind"] == "tf_kms_key" and spec:
                    block.update(spec=spec.group(1), line=number)
                elif block["kind"] == "tf_kms_alias" and name:
                    block.update(alias=name.group(1), line=number)
                elif block["kind"] == "tf_kms_alias" and target:
                    block["target"] = target.group(1)
                continue
        for match in _KMS_ALIAS.finditer(line):
            out.append({"kind": "alias", "path": rel_path, "line": number,
                        "alias": match.group(0)})
    return out


def _half_text(family: str, param: str | None) -> str:
    return f"{family}-{param}" if family == "ML-DSA" else f"{family} {param}" if param else family


def _link_kms_keys(hybrids: list[dict[str, Any]], refs: list[dict[str, Any]]) -> None:
    """Row 489: a composite named in a file that also writes KMS aliases gets `kms_keys`. An
    alias links a half only through a Terraform aws_kms_alias of that name whose target_key_id
    is an aws_kms_key with that half's spec, declared in the alias's own directory (a Terraform
    module is a directory); anything else is named under `not_linked` with its
    reason. Places, not alias text, so the field is the same at every level."""
    composites = {name for name, _, _, _ in oids.COMPOSITE_ML_DSA.values()}
    aliases: dict[str, list[dict[str, Any]]] = {}
    keys: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ref in refs:
        if ref["kind"] == "tf_kms_alias" and ref.get("alias"):
            aliases.setdefault(ref["alias"], []).append(ref)
        elif ref["kind"] == "tf_kms_key":
            keys.setdefault((posixpath.dirname(ref["path"]), ref["name"]), []).append(ref)
    for hybrid in hybrids:
        if hybrid["name"] not in composites:
            continue
        written: dict[str, dict[str, Any]] = {}
        for ref in refs:
            if ref["kind"] == "alias" and ref["path"] == hybrid["path"]:
                written.setdefault(ref["alias"], ref)
        if not written:
            continue
        wanted = {tuple(h): _half_text(*h) for h in hybrid["halves"]}
        halves: list[dict[str, Any]] = []
        not_linked: list[dict[str, Any]] = []
        for alias, ref in written.items():
            at = f"{ref['path']}:{ref['line']}"
            declared = aliases.get(alias, [])
            target = keys.get((posixpath.dirname(declared[0]["path"]), declared[0].get("target", "")),
                              []) if len(declared) == 1 else []
            if not declared:
                reason = "no aws_kms_alias with this name in the files read"
            elif len(declared) > 1:
                reason = "more than one aws_kms_alias with this name"
            elif len(target) != 1:
                reason = ("its aws_kms_alias does not name exactly one aws_kms_key of its own "
                          "directory in the files read")
            elif not target[0].get("spec"):
                reason = (f"resolves to an aws_kms_key with no key spec in the files read "
                          f"({target[0]['path']}:{target[0]['line']})")
            elif _KMS_SPEC_HALF.get(target[0].get("spec")) not in wanted:
                reason = (f"resolves to an aws_kms_key of spec {target[0].get('spec')} "
                          f"({target[0]['path']}:{target[0]['line']}), which is neither half")
            else:
                key = target[0]
                halves.append({"half": wanted[_KMS_SPEC_HALF[key["spec"]]], "alias_at": at,
                               "alias_resolved_at": f"{declared[0]['path']}:{declared[0]['line']}",
                               "key_at": f"{key['path']}:{key['line']}",
                               "key_spec": key["spec"]})
                continue
            not_linked.append({"alias_at": at, "reason": reason})
        hybrid["kms_keys"] = {
            "basis": ("a KMS alias written in the same file, resolved through a Terraform "
                      "aws_kms_alias (target_key_id) to an aws_kms_key whose key spec is the "
                      "half's"),
            "linked": set(wanted.values()) <= {h["half"] for h in halves},
            "halves": halves, "not_linked": not_linked}


def _tag_parameter_sets(items: list[dict[str, Any]]) -> None:
    for item in items:
        rule = _PARAMETER_SETS.get(item.get("algorithm"))
        if rule is None:
            continue
        found = {rule[1](m) for m in rule[0].finditer(item.get("excerpt") or "")}
        if len(found) == 1:
            item["parameter_set"] = found.pop()


# The NIST prime curves by their SEC 2, ANSI X9.62 and NIST spellings (SEC 2 v2.0 Table 1:
# secp256r1 = prime256v1 = P-256). An EC row whose line names exactly one of them carries it as
# `curve`, which the CBOM's algorithmProperties.curve takes (ZA-OPRAVYANE row 129).
# Rows 310, 345: IKE's `ecp256`/`ecp384`/`ecp521` are the same curves, groups 19-21 (RFC 5903,
# https://www.rfc-editor.org/rfc/rfc5903#section-3).
_NIST_CURVE = re.compile(
    # Not `P256K1`: AWS KMS's ECC_SECG_P256K1 is secp256k1 (row 528, audit #10).
    r"(?<![A-Za-z0-9])(?:secp(256|384|521)r1|prime(256)v1|(?:nist)?[_-]?p-?(256|384|521))"
    r"(?![0-9]|[Kk]1)|"
    # Not ecp256bp: brainpoolP256r1 (IANA group 28), below.
    r"(?<![A-Za-z])ecp(256|384|521)(?![0-9]|bp)|"
    # The classical half of an SSH hybrid, glued to the ML-KEM set: mlkem768nistp256-sha256
    # (sshd_config(5) KexAlgorithms), mlkem1024nistp384-sha384.
    r"(?:(?<=mlkem768)|(?<=mlkem1024))nistp(256|384|521)(?![0-9])",
    re.IGNORECASE)


# Row 458: pyca's `ec.SECP256K1()` gave an EC row with no curve and no size, while python-ecdsa's
# `curve=SECP256k1` (a registry name, read as its own token) gave secp256k1. SEC 2 v2.0 section
# 2.4.1: secp256k1, a Koblitz curve over a 256-bit prime field.
_SECP256K1 = re.compile(r"(?<![A-Za-z0-9])secp256k1(?![0-9])|\bECC_SECG_P256K1\b", re.IGNORECASE)
_BRAINPOOL_CURVE = re.compile(r"(?<![A-Za-z0-9])brainpoolP(160|192|224|256|320|384|512)([rt])1(?![0-9])",
                             re.IGNORECASE)
_CURVE_SIZE = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}
# keysize/Java closure (zatv-a): the NIST curves by their object identifiers, which the SunEC
# provider takes as names in ECGenParameterSpec ("the strings secp256r1, 1.2.840.10045.3.1.7,
# NIST P-256, and X9.62 prime256v1 refer to the same curve", JDK Providers Documentation).
_NIST_CURVE_OID = re.compile(r"(?<![\d.])(1\.2\.840\.10045\.3\.1\.7|1\.3\.132\.0\.34|1\.3\.132\.0\.35)(?![\d.])")
_CURVE_OF_OID = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
_ECDSA_SIZE_NAME = re.compile(r"(?<![A-Za-z0-9])ecdsa(256|384|521)(?![0-9])", re.IGNORECASE)
# .NET's ECDsaCng(int keySize), ECDsaOpenSsl(int keySize), ECDiffieHellmanCng(int keySize): the
# key size, which picks the NIST curve of that size (learn.microsoft.com, the constructors;
# closure keysize/NET). The curve itself is not written, so only the size is said.
_DOTNET_EC_SIZE = re.compile(r"\b(?:ECDsaCng|ECDsaOpenSsl|ECDiffieHellmanCng)\(\s*(256|384|521)\s*\)")
# Row 460: what the secp256k1 rule matched by a library that has no other curve -- ethers'
# `Wallet.createRandom()`, btcec, bitcoinjs-lib, ECPair, ecrecover, eth_keys, the JSON-RPC
# signing calls. Not `web3` alone: @solana/web3.js signs with Ed25519.
_SECP256K1_ONLY = re.compile(
    r"\bbtcec\b|bitcoinjs-lib|\bECPair\b|\becrecover\s*\(|\bethers\b|\beth_(?:keys|account)\b|"
    r"(?<![A-Za-z0-9])(?:eth_sign\w*|personal_sign)(?![A-Za-z0-9])|signTypedData")


_ACME_VALUE = re.compile(r"(?i)(?:keytype[\"']?\s*[:=]\s*[\"']?|--key-type[= ]+[\"']?)"
                         r"(ec|p|rsa)(\d{3,4})\b|rsa-key-size\s*[= ]\s*(\d{4})\b")


def _acme_key_sizes(items: list[dict[str, Any]]) -> None:
    """Row 708: the size and curve an ACME key type value names (EC384, p256, rsa4096)."""
    for item in items:
        if not str(item.get("description") or "").endswith(ACME_KEY_TYPE):
            continue
        m = _ACME_VALUE.search(item.get("excerpt") or "")
        if not m:
            continue
        if m.group(3):
            item["key_size"] = int(m.group(3))
        elif m.group(1).lower() == "rsa":
            item["key_size"] = int(m.group(2))
        elif m.group(2) in ("256", "384", "521"):
            item["curve"], item["key_size"] = f"P-{m.group(2)}", int(m.group(2))


def _curves_named(excerpt: str) -> list[str]:
    """Every curve a line names, in the order named: the NIST prime curves (and their OIDs),
    secp256k1 and the Brainpool curves -- the spellings _tag_curves reads."""
    found: list[tuple[int, str]] = []
    found += [(m.start(), f"P-{next(g for g in m.groups() if g)}")
              for m in _NIST_CURVE.finditer(excerpt)]
    found += [(m.start(), _CURVE_OF_OID[m.group(1)]) for m in _NIST_CURVE_OID.finditer(excerpt)]
    found += [(m.start(), "secp256k1") for m in _SECP256K1.finditer(excerpt)]
    found += [(m.start(), f"brainpoolP{m.group(1)}{m.group(2).lower()}1")
              for m in _BRAINPOOL_CURVE.finditer(excerpt)]
    return list(dict.fromkeys(name for _, name in sorted(found)))


def _curves_set(excerpt: str) -> str:
    """The excerpt as its curves are read: of a TLS group setting, without the comment behind its value."""
    setting = _group_setting(excerpt)
    return _before_its_comment(excerpt, setting) if setting else excerpt


def _split_named_values(items: list[dict[str, Any]]) -> None:
    """Row 794 (12.12.2026): a line naming several curves, or several parameter sets of one
    family, is one row per curve or set -- `ACCEPTED_CURVES = {"secp384r1": ec.SECP384R1,
    "secp256r1": ec.SECP256R1}` was P-384 alone, and the same dictionary over two lines was
    P-384 and P-256. A row whose curve or set is already one the line does not name, or whose
    key size was read from the line, is left as it is. RSA sizes are not split: a line naming
    two sizes keeps its smallest (key_size_on_line), the weaker."""
    out: list[dict[str, Any]] = []
    for item in items:
        family = item.get("algorithm")
        excerpt = item.get("excerpt") or ""
        values: list[str] = []
        field = None
        if family in ("EC", "ECDSA", "ECDH"):
            values, field = _curves_named(excerpt), "curve"
            said = _curves_named(_curves_set(excerpt))
            if not said and values:             # the setting's comment alone names them
                values = []
        elif family in _PARAMETER_SETS:
            rule = _PARAMETER_SETS[family]
            values = list(dict.fromkeys(rule[1](m) for m in rule[0].finditer(excerpt)))
            field = "parameter_set"
        current = item.get(field) if field else None
        if len(values) < 2 or (current and current not in values):
            out.append(item)
            continue
        for value in values:
            row = dict(item)
            row[field] = value
            if field == "curve":
                if value not in said:
                    row["evidence_kind"] = "comment"
                row.pop("key_size", None)
                if value in _CURVE_SIZE:
                    row["key_size"] = _CURVE_SIZE[value]
                elif value == "secp256k1":
                    row["key_size"] = 256
            out.append(row)
    items[:] = out


def _tag_curves(items: list[dict[str, Any]]) -> None:
    for item in items:
        if item.get("algorithm") not in ("EC", "ECDSA", "ECDH"):
            continue
        if not item.get("curve"):
            excerpt = item.get("excerpt") or ""
            if item.get("evidence_kind") != "comment":
                excerpt = _curves_set(excerpt)
            found = {f"P-{next(g for g in m.groups() if g)}"
                     for m in _NIST_CURVE.finditer(excerpt)}
            found |= {_CURVE_OF_OID[m.group(1)] for m in _NIST_CURVE_OID.finditer(excerpt)}
            if _SECP256K1.search(excerpt) or (item.get("description") == SECP256K1_RULE
                                              and _SECP256K1_ONLY.search(excerpt)):
                found.add("secp256k1")
            if not found:
                # The Brainpool curves by their RFC 5639 names, as .NET's ECCurve.NamedCurves
                # spells all fourteen (closure keysize/NET); the size is the field's.
                found = {f"brainpoolP{m.group(1)}{m.group(2).lower()}1"
                         for m in _BRAINPOOL_CURVE.finditer(excerpt)}
            if len(found) == 1:
                item["curve"] = found.pop()
        if str(item.get("curve", "")).startswith("brainpoolP") and "key_size" not in item:
            item["key_size"] = int(item["curve"][10:13])
        # strongSwan's keywords for the groups no NIST name above covers (ecp192, ecp224, the
        # Brainpool ecpNNNbp): the curve and size of their IANA group (ike.STRONGSWAN_GROUPS).
        if not item.get("curve") and "key_size" not in item:
            group = ike.keyword_group(item.get("excerpt") or "")
            if group and group[0] == "ECDH":
                item["curve"], item["key_size"] = group[3], group[2]
        # Row 435: a NIST prime curve on the row is its size, so it reaches the finding and
        # `algorithm_key_sizes` as the suite rows' P-256 already did.
        if item.get("curve") in _CURVE_SIZE and "key_size" not in item:
            item["key_size"] = _CURVE_SIZE[item["curve"]]
        # Row 503 (D8): U-Boot's FIT names `"ecdsa256"`/`"ecdsa384"`/`"ecdsa521"` give the
        # size, as `"rsa2048"` does; the curve is not said. One size on the line, or none.
        if not item.get("curve") and "key_size" not in item:
            named = set(_ECDSA_SIZE_NAME.findall(item.get("excerpt") or ""))
            if len(named) == 1:
                item["key_size"] = int(named.pop())
        if not item.get("curve") and "key_size" not in item:
            named = set(_DOTNET_EC_SIZE.findall(item.get("excerpt") or ""))
            if len(named) == 1:
                item["key_size"] = int(named.pop())


# ZA-OPRAVYANE row 200 (b): the certificate and key a TLS server is told to load. nginx
# `ssl_certificate[_key]`, Apache `SSLCertificate[Key]File`, HAProxy `crt` on a bind line.
CERTIFICATE_FILE_SETTING = re.compile(
    r"^\s*(?:(ssl_certificate(?:_key)?|SSLCertificate(?:Key)?File)\s+[\"']?([^\s;\"']+)"
    r"|bind\s.*?\bcrt\s+[\"']?([^\s;\"']+))")


def _tag_named_in_a_path(items: list[dict[str, Any]]) -> None:
    """Row 491: `ssl_certificate /etc/nginx/certs/mldsa65_srv.crt;` names ML-DSA only in the
    file's name. A row of a rule that matches in that path and nowhere else on the line is
    marked, and confidence.assess puts it one step lower. A row another reader made (a cipher
    suite on a HAProxy bind line) is not this rule's and is left as it is."""
    for item in items:
        excerpt = item.get("excerpt") or ""
        m = CERTIFICATE_FILE_SETTING.match(excerpt)
        if not m:
            continue
        g = 2 if m.group(2) else 3
        rest = excerpt[:m.start(g)] + " " + excerpt[m.end(g):]
        rules = [pattern for family, description, pattern in ALGORITHM_PATTERNS
                 if family == item.get("algorithm") and description == item.get("description")]
        if (any(p.search(m.group(g)) for p in rules)
                and not any(p.search(rest) for p in rules)):
            item["named_in_a_path"] = True


# baseline.FORMAT and config.FILENAME, written out here so this module imports neither.
BASELINE_FORMAT = "qrp-mcp baseline 1"
CONFIG_FILENAME = ".qrp.toml"
# A CycloneDX document another tool wrote; coverage.REASONS names where it belongs.
SUPPLIER_DOCUMENT = "CycloneDX document"


# At the start of a line, unindented: a YAML document's own fields, not a value in some other one.
_SPDX_YAML_VERSION = re.compile(rb"^spdxVersion:[ \t]*[\"']?SPDX-2", re.MULTILINE)
_SPDX_YAML_ID = re.compile(rb"^SPDXID:[ \t]*[\"']?SPDXRef-DOCUMENT", re.MULTILINE)


def report_document(raw: bytes) -> str | None:
    """What kind of report this file is, or None when it is not one.

    ZA-OPRAVYANE row 144: our own scan result and CBOM saved in the tree, or any vendor's
    CycloneDX `bom.json`, were matched as code and turned an RSA-only tree `hybrid_partial`.
    A report is a statement about cryptography written by a tool, not cryptography in use.
    Recognised by content: a top-level JSON object that is a CycloneDX document
    (`bomFormat` is required by every CycloneDX JSON schema) or a qrp-mcp result (its
    coverage block names the instrument). A file that only quotes `bomFormat` -- the
    CycloneDX schema itself -- is not one.

    The same for the files release A writes: a SARIF 2.1.0 log, ours or any scanner's (a
    `runs` list beside a SARIF `$schema` or `version: 2.1.0`; a `runs` list alone is not
    one), and our baseline (its `format`), whose entries name a family each.

    Row 1076: an SPDX document, whose every package has `"algorithm": "SHA256"` for its checksum:
    2.x in JSON and YAML by the two fields each must have, 3.0 in JSON by its `@context`.
    """
    body = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
    if _SPDX_YAML_VERSION.search(body) and _SPDX_YAML_ID.search(body):
        return "SPDX document"
    if not body.startswith(b"{") or (b'"bomFormat"' not in body and b'"qrp-mcp"' not in body
                                     and b'"runs"' not in body and b'"spdxVersion"' not in body
                                     and b"spdx.org/rdf/3" not in body):
        return None
    try:
        document = nesting.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    if document.get("bomFormat") == "CycloneDX":
        # Ours names itself in `metadata.tools` (1.5+: `components`; 1.4: a list). Any
        # other is a supplier's declaration about its product: SUPPLIER_DOCUMENT.
        metadata = document.get("metadata")
        tools = metadata.get("tools") if isinstance(metadata, dict) else None
        if isinstance(tools, dict):
            tools = tools.get("components")
        if isinstance(tools, list) and any(
                isinstance(t, dict) and t.get("name") == "qrp-mcp" for t in tools):
            return "qrp-mcp CBOM"
        return SUPPLIER_DOCUMENT
    if str(document.get("spdxVersion") or "").startswith("SPDX-") and document.get("SPDXID") \
            or "spdx.org/rdf/3" in str(document.get("@context") or "") and "@graph" in document:
        return "SPDX document"
    if isinstance(document.get("runs"), list) and (
            "sarif" in str(document.get("$schema") or "").lower()
            or document.get("version") == "2.1.0"):
        return "SARIF log"
    if document.get("format") == BASELINE_FORMAT:
        return "qrp-mcp baseline"
    block = document.get("coverage")
    instrument = block.get("instrument") if isinstance(block, dict) else None
    if isinstance(instrument, dict) and instrument.get("tool") == "qrp-mcp":
        return "qrp-mcp scan result"
    return None


def _excluded_by_config(rel_path: str, patterns: list[str]) -> bool:
    """A `.qrp.toml` exclude: a glob on the path from the root, or a directory prefix
    (`legacy/`). `*` crosses `/`, as fnmatch's does."""
    return any(fnmatch.fnmatchcase(rel_path, pattern)
               or rel_path.startswith(pattern.rstrip("/") + "/") for pattern in patterns)


# What scan_repo gathers file by file (_read_one): lists in the order of the walk, counts,
# maps by path, and lists by key. Joined in that order, batches read in parallel give the
# containers one sequential pass gives (release D).
_READING_LISTS = (
    "source_findings", "ci_findings", "iac_findings", "embedded_key_findings", "unreadable",
    "reports", "declarations", "undecoded", "content_parts", "protocol_findings",
    "dependency_findings", "tls_group_findings", "static_rsa_findings", "hybrid_places",
    "hybrid_names", "pinned_images", "ssh_kex_findings", "weak_key_findings", "fips_findings",
    "pins", "property_reads", "skipped_files", "left_out", "files_read", "markers",
    "excluded_by_config", "material_problems", "runtime_choices", "ec_points_checked",
    "cipher_suite_findings", "oids_not_known", "kms_refs", "ike_proposal_findings", "samples",)
_READING_COUNTS = ("files_scanned", "skipped_kinds", "present_kinds")
_READING_MAPS = ("key_files", "file_digests", "codeowners", "file_digests_lf")
_READING_LIST_MAPS = ("property_values",)
_READING = _READING_LISTS + _READING_COUNTS + _READING_MAPS + _READING_LIST_MAPS


# The rows of a template that are settings, by the reading's list and the name evidence has it by.
_SAMPLE_SETTINGS = (
    ("ci_findings", "ci_pipeline"), ("protocol_findings", "protocols"),
    ("dependency_findings", "dependencies"), ("tls_group_findings", "tls_groups"),
    ("static_rsa_findings", "static_rsa_kex"), ("ssh_kex_findings", "ssh_kex"),
    ("ike_proposal_findings", "ike_proposals"), ("weak_key_findings", "weak_keys"),
    ("runtime_choices", "chosen_outside_files"))
_SAMPLE_KEPT = ("unreadable", "reports", "declarations", "undecoded", "content_parts",
                "skipped_files", "left_out", "files_read", "markers", "excluded_by_config",
                "material_problems", *_READING_COUNTS, "file_digests", "file_digests_lf")


_READ_AS_BYTES = {".plist", ".snk", *openpgp.KEY_EXTENSIONS, *VBOOT_KEY_EXTENSIONS}


def _read_one(r: dict[str, Any], path: Path, repo_path: Path, resolved_exclude: set[Path],
              config_excludes: list[str] | None) -> None:
    """One file of the walk. An error while it is read costs that file, never the others (S5): it
    is named as not decoded, with nothing of what it gave before the error."""
    part = _new_reading()
    literals_gave_up()
    try:
        _read_whole(part, path, repo_path, resolved_exclude, config_excludes)
        if literals_gave_up():
            part["material_problems"].append({"path": display_path(_relative_posix(path, repo_path)), "line": 1, "label": "strings and comments",
                                              "reason": "literals_not_read"})
    except Exception as exc:  # noqa: BLE001 -- whatever it is, the scan goes on
        part = _failed_reading(path, repo_path, exc)
        literals_gave_up()
    _join_reading(r, part)


def _failed_reading(path: Path, repo_path: Path, exc: Exception) -> dict[str, Any]:
    rel_path = display_path(_relative_posix(path, repo_path))
    # The type only: a message can quote a line of the file, which --level masks.
    print(f"qrp-mcp: {rel_path} could not be decoded ({type(exc).__name__}); the scan goes on",
          file=sys.stderr)
    part = _new_reading()
    part["files_present"] = 1
    part["present_kinds"][pathname.suffix(path).lower() or "(no extension)"] = 1
    raw = _read_bytes(path, repo_path)
    if raw is None:
        part["unreadable"].append(rel_path)
        part["content_parts"].append(f"{rel_path}\0unread")
        return part
    digest = hashlib.sha256(raw).hexdigest()
    part["content_parts"].append(rel_path + "\0" + digest)
    part["file_digests"][rel_path] = digest
    part["file_digests_lf"][rel_path] = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    part["files_scanned"]["config"] = 1
    part["files_read"].append(rel_path)
    part["undecoded"].append(rel_path)
    return part


def _read_whole(r: dict[str, Any], path: Path, repo_path: Path, resolved_exclude: set[Path],
                config_excludes: list[str] | None) -> None:
    """One file of the walk: read as what it is, or, a template of a file the scan claims, as
    that file, with nothing in it taken for what runs (row 816)."""
    of = _sample_of(rendered_path(path), repo_path)
    if of is None:
        _read_as(r, path, repo_path, resolved_exclude, config_excludes)
        return
    part = _new_reading()
    _read_as(part, path, repo_path, resolved_exclude, config_excludes, of)
    if part["files_read"]:
        rows = part["source_findings"] + part["iac_findings"]
        named = sorted({row["algorithm"] for row in rows
                        if row.get("evidence_kind") not in ("comment", "ban") and row.get("algorithm")})
        for row in rows:
            if row.get("evidence_kind") not in ("comment", "ban"):
                row["evidence_kind"] = "comment"
                row["not_a_use_rule"] = SAMPLE_RULE
        keys = [k for k in part["embedded_key_findings"] if k.get("key_algorithm")]
        settings = {(kind, row.get("line") or 1) for name, kind in _SAMPLE_SETTINGS for row in part[name]}
        settings |= {("embedded_keys", k.get("line") or 1) for k in part["embedded_key_findings"]
                     if not k.get("key_algorithm")}
        r["source_findings"].extend(part["source_findings"])
        r["iac_findings"].extend(part["iac_findings"])
        r["embedded_key_findings"].extend({**k, "in_a_template": True} for k in keys)
        r["samples"].append({
            "path": part["files_read"][0], "read_as": display_path(of.name), "algorithms": named,
            "settings": [{"kind": kind, "line": line} for kind, line in sorted(settings)]})
    nothing = _new_reading()
    _join_reading(r, {**nothing, **{name: part[name] for name in _SAMPLE_KEPT},
                      "files_present": part["files_present"]})


def _read_as(r: dict[str, Any], path: Path, repo_path: Path, resolved_exclude: set[Path],
             config_excludes: list[str] | None, of: Path | None = None) -> None:
    """One file of scan_repo's walk. Everything it finds goes into `r`, in the order
    found: the whole run's containers, or a batch's when batches of files are read in
    parallel and joined in the order of the walk (release D)."""
    (source_findings, ci_findings, iac_findings, embedded_key_findings, unreadable, reports,
     declarations, undecoded, content_parts, protocol_findings, dependency_findings,
     tls_group_findings, static_rsa_findings, hybrid_places, hybrid_names, pinned_images,
     ssh_kex_findings, weak_key_findings, fips_findings, pins, property_reads, skipped_files,
     left_out, files_read, markers, excluded_by_config, material_problems, runtime_choices_found,
     ec_points_checked, cipher_suite_findings, oids_not_known, kms_refs, ike_proposal_findings, _,
     files_scanned, skipped_kinds, present_kinds,
     key_files, file_digests, codeowners, file_digests_lf, property_values) = (
        r[name] for name in _READING)
    # A walked file is not a link, so it can only resolve to an excluded path of its own
    # name: the name is asked first, and the path resolved only then (release 3c).
    if resolved_exclude and path.name in {p.name for p in resolved_exclude}:
        try:
            if path.resolve() in resolved_exclude:
                left_out.append(_relative_posix(path, repo_path))
                return
        except (OSError, ValueError):
            pass
    if path.name == CONFIG_FILENAME:
        # The owner's settings, whether or not this run loaded them (`--no-config`, a
        # nested service's own): its comments name what it excludes. Left out and named,
        # as the loaded one is.
        left_out.append(_relative_posix(path, repo_path))
        return
    r["files_present"] += 1
    # The composition of the denominator, not just its size. A coverage figure
    # is a property of the tool crossed with what the corpus is made of: the
    # same scanner over a tree of Go and over a tree of Ruby reports different
    # numbers with nothing in the scanner changing. Size makes a figure
    # reproducible; composition is what makes it interpretable.
    kind = pathname.suffix(path).lower() or "(no extension)"
    present_kinds[kind] = present_kinds.get(kind, 0) + 1
    rel_path = display_path(_relative_posix(path, repo_path))
    if config_excludes and _excluded_by_config(rel_path, config_excludes):
        excluded_by_config.append(rel_path)
        content_parts.append(f"{rel_path}\0excluded_by_config")
        return
    # A Jinja template is read as the file it renders (see rendered_path); `real` is the
    # file on disk, `path` from here on the name its type is judged by.
    real = path
    path = of or rendered_path(path)
    template = path is not real
    is_ci = is_ci_config_file(path, repo_path)
    # Every comparison is lowercased, and the reason is a defect this line
    # produced. OpenSSL carries thirteen files with upper-case extensions --
    # twelve .H and one .PL -- which failed a case-sensitive `in` against a
    # lower-case set, were skipped, and were then reported under
    # `path.suffix.lower()` as .h and .pl: types this tool does claim. So the
    # declared boundary and the real one differed, the count said the tool
    # does not claim these, and the lower-casing in the report concealed the
    # case-sensitivity in the match.
    claimed = rel_path in CODEOWNERS_LOCATIONS or _claimed_by_type(path, repo_path)
    if template and not claimed and pathname.suffix(path).lower() not in TEMPLATE_DOCUMENTS:
        # Rendered to a name no type claims (`realm.provider.j2`): configuration, as
        # what Ansible and Salt render almost always is. Documentation stays unclaimed.
        claimed = True
    # `.xml` and `.json5` are read only when they name an OPC UA SecurityPolicy: a
    # .NET `*.Config.xml` and an open62541 `*.json5` are where those stacks declare
    # theirs, and every other XML stays the declared boundary it was. Read once,
    # here, and the same bytes are used below.
    sniffed = None
    if not claimed and pathname.suffix(path).lower() in opcua.SNIFF_EXTENSIONS:
        sniffed = _read_file(real, repo_path)
        # Row 556: an Android network security configuration too, by its root element.
        claimed = sniffed is not None and (opcua.SNIFF_MARKER in sniffed[0] or (
            pathname.suffix(path).lower() == ".xml" and ANDROID_NSC_MARKER in sniffed[0]) or (
            # Row 792: a DNP3 device profile (IEEE 1815 Device Profile XML).
            pathname.suffix(path).lower() == ".xml" and energy.DNP3_PROFILE_MARKER in sniffed[0][:4096]))
    # Row 1022: the XML settings of Java servers and firewalls, by their root element.
    server_xml = (serverxml.kind(sniffed[1]) if not claimed and sniffed is not None
                  and pathname.suffix(path).lower() == ".xml" else None)
    claimed = claimed or server_xml is not None
    # Row 792: IEC 61850-6 SCL files, by their root element; a file of the same extension
    # that is not SCL stays the declared boundary.
    if not claimed and pathname.suffix(path).lower() in energy.SCL_EXTENSIONS:
        sniffed = _read_file(real, repo_path)
        claimed = sniffed is not None and energy.is_scl(pathname.suffix(path).lower(), sniffed[0][:4096])
        if not claimed:
            sniffed = None
    # BIND's `db.<zone>`, `dsset-<zone>.` and a `<zone>.db` that starts like a zone file
    # (row 340); any other `.db` (SQLite) stays the declared boundary.
    if not claimed and (dnssec.ZONE_FILE_NAME.match(path.name)
                        or dnssec.KEY_FILE_NAME.match(path.name)):
        claimed = True
    if not claimed and pathname.suffix(path).lower() == ".db":
        sniffed = _read_file(real, repo_path)
        claimed = sniffed is not None and bool(dnssec.ZONE_FILE_START.match(sniffed[0][:4096]))
        if not claimed:
            sniffed = None
    # A `.sarif` is opened only to be named as the report it is (row 144); one that is
    # not a SARIF log stays the declared boundary.
    if not claimed and pathname.suffix(path).lower() == ".sarif":
        sniffed = _read_file(real, repo_path)
        claimed = sniffed is not None and report_document(sniffed[0]) is not None
    # Only a file no declared type claims is peeked at for key material; a .py or
    # a .tf that happens to contain a PEM block stays source and infrastructure.
    peeked_key = False if claimed else looks_like_key_file(real)
    if not (claimed or peeked_key):
        kind = pathname.suffix(real).lower() or "(no extension)"
        skipped_kinds[kind] = skipped_kinds.get(kind, 0) + 1
        skipped_files.append(rel_path)
        # Not read, so not hashed: its size is what is known about it without
        # opening a file this tool has declared it does not claim.
        try:
            size = real.stat().st_size
        except OSError:
            size = -1
        content_parts.append(f"{rel_path}\0skipped:{size}")
        return

    # Read once, here: classification and scanning must see the same content, and a
    # file that cannot be read has to leave a mark rather than pass as scanned-clean.
    read = sniffed if sniffed is not None else _read_file(real, repo_path)
    if read is None:
        unreadable.append(rel_path)
        content_parts.append(f"{rel_path}\0unread")
        return
    raw, lines = read
    xml_settings = serverxml.read(lines, server_xml) if server_xml else None
    if xml_settings:
        lines = xml_settings.lines  # its settings alone: no password reaches a reader
    # The digest is over the BYTES this read returned. Over the decoded text it
    # was not identity at all: `decode(errors="ignore")` drops what it cannot
    # read, so two files differing exactly where the scanner looks -- an object
    # identifier inside a DER blob -- produced the same digest while producing
    # different findings. No extra I/O; these are the bytes already in hand.
    digest = hashlib.sha256(raw).hexdigest()
    content_parts.append(rel_path + "\0" + digest)
    file_digests[rel_path] = digest
    # Row 429: the same file checked out with CRLF on one machine and LF on another has two
    # raw digests. This one is over the bytes with every CRLF folded to LF, so it is the same
    # on both; a file without a CR is its raw digest.
    file_digests_lf[rel_path] = (hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
                                 if b"\r\n" in raw else digest)
    # B1 M8: bytes that are no text gave nothing, and were counted as read. A key, a certificate
    # and a property list are read from their bytes.
    if not (peeked_key or is_certificate_file(path) or path.name == "KEYS"
            or pathname.suffix(path).lower() in _READ_AS_BYTES) and not_text(raw):
        unreadable.append(rel_path)
        return
    report = report_document(raw)
    if report:
        # Named under its own reason in the coverage block (row 144), never matched.
        reports.append(rel_path)
        if report == SUPPLIER_DOCUMENT:
            declarations.append(rel_path)
        return
    files_read.append(rel_path)
    if pathname.suffix(path).lower() not in SOURCE_EXTENSIONS and nesting.json_too_deep("\n".join(lines)):
        undecoded.append(rel_path)      # S5: its lines are read, its structure is not
    terraform = pathname.suffix(path).lower() in (".tf", ".tfvars")
    opened = _opened(lines, pathname.suffix(path).lower())      # rows 1136, 1137
    if b"alias/" in raw or (terraform and b"aws_kms_key" in raw):
        kms_refs.extend(kms_references(rel_path, lines, terraform))
    if any(b in raw for b in _RUNTIME_BYTES):
        runtime_choices_found.extend(_own_excerpts(runtime_choices(rel_path, opened), opened, lines))
    if any(b in raw for b in _REMOTE_SIGN_BYTES):
        taken = {(p["path"], p["line"]) for p in runtime_choices_found}
        runtime_choices_found.extend(p for p in _own_excerpts(remote_signing(rel_path, opened), opened, lines)
                                     if (p["path"], p["line"]) not in taken)
    if GO_SETTING_BYTES.search(raw):
        # external/Go: GODEBUG and GOFIPS140 settings (go_settings).
        runtime_choices_found.extend(_own_excerpts(go_settings(rel_path, opened), opened, lines))
    if TIMESTAMP_BYTES.search(raw):
        taken = {(p["path"], p["line"]) for p in runtime_choices_found}
        runtime_choices_found.extend(p for p in _own_excerpts(remote_timestamps(rel_path, opened), opened, lines)
                                     if (p["path"], p["line"]) not in taken)
    if CERTIFICATE_REFERENCE_BYTES.search(raw):  # row 443
        taken = {(p["path"], p["line"]) for p in runtime_choices_found}
        runtime_choices_found.extend(p for p in _own_excerpts(certificate_references(rel_path, opened), opened, lines)
                                     if (p["path"], p["line"]) not in taken)
    if b"qrp:ignore" in raw:
        found, lines = suppression.read_markers(rel_path, lines)
        markers.extend(found)
        opened = _opened(lines, pathname.suffix(path).lower())

    hot = hot_lines(lines, pathname.suffix(path).lower())
    code: _File | None = None
    # Batch 0.61.0: lines in a docstring or a block comment set nothing, as a `#` line does not.
    prose = _lines_in_prose(lines, pathname.suffix(path).lower()) if hot is None or hot.lines else set()
    # The rules below are gated by linegate's words and parts, never by the algorithm
    # patterns' literals, so the lines in hot.patterns are not theirs to read.
    for number, text_line in (enumerate(lines, 1) if hot is None else
                              ((i + 1, lines[i]) for i in sorted(hot.lines))):
        hop = upstream_hop(text_line)  # row 159
        written, text_line = text_line, opened[number - 1]
        if number in prose and text_line is written:
            # Only the rules that read what a line names, not what it sets.
            hybrid_names.extend((rel_path, number, n) for n in scan_hybrid_names(text_line))
            for oid, arc in oids.not_known(text_line):
                oids_not_known.append({"path": rel_path, "line": number, "oid": oid, "arc": arc,
                                       "statement": oids.NOT_KNOWN,
                                       "in_test_code": in_test_code(rel_path)})
            continue
        named = scan_protocols(text_line)
        if any(asset["protocol"] == "tls" for asset in named) and versionrole.reads(pathname.suffix(path).lower()):
            # Row 1074: a comparison, a label, a table of names or a log sets no version.
            code = code or _File("\n".join(opened), pathname.suffix(path).lower())
            named = versionrole.rows(code, number, text_line, named)
        for asset in named + scan_security_level(text_line):
            if hop:
                asset.update(hop)
            asset["path"] = rel_path
            asset["line"] = number
            asset["excerpt"] = written.strip()[:200]
            protocol_findings.append(asset)
        for group in scan_tls_groups(text_line):
            group["path"] = rel_path
            group["line"] = number
            group["in_test_code"] = in_test_code(rel_path)
            tls_group_findings.append(group)
        hybrid_places.extend((rel_path, number, g) for g in scan_hybrid_groups(text_line))
        hybrid_names.extend((rel_path, number, n) for n in scan_hybrid_names(written))
        for item in scan_static_rsa_kex(text_line):
            item["path"] = rel_path
            item["line"] = number
            item["in_test_code"] = in_test_code(rel_path)
            item.update(hop or {})
            static_rsa_findings.append(item)
        suites = scan_suite_names(text_line)
        if suites:
            cipher_suite_findings.append({"path": rel_path, "line": number, "suites": suites,
                                          "in_test_code": in_test_code(rel_path), **(hop or {})})
        for oid, arc in oids.not_known(written):
            oids_not_known.append({"path": rel_path, "line": number, "oid": oid, "arc": arc,
                                   "statement": oids.NOT_KNOWN,
                                   "in_test_code": in_test_code(rel_path)})
        for kex in scan_ssh_kex(text_line):
            kex["path"] = rel_path
            kex["line"] = number
            kex["in_test_code"] = in_test_code(rel_path)
            ssh_kex_findings.append(kex)
        for kex in scan_ike_proposals(text_line):
            kex.update(path=rel_path, line=number, in_test_code=in_test_code(rel_path))
            ike_proposal_findings.append(kex)
        for asset in _policy_assets(text_line):
            asset.update(path=rel_path, line=number, excerpt=written.strip()[:200])
            protocol_findings.append(asset)
        places, static = switches.scan(text_line)
        for asset in places:
            asset.update(path=rel_path, line=number, excerpt=written.strip()[:200])
            protocol_findings.append(asset)
        for item in static:
            item.update(path=rel_path, line=number, in_test_code=in_test_code(rel_path))
            static_rsa_findings.append(item)
        if not text_line.lstrip().startswith(_NOT_A_SETTING):
            for asset in dnssec.unnamed_records(text_line):
                asset.update(path=rel_path, line=number, excerpt=written.strip()[:200])
                protocol_findings.append(asset)
    # One suite or curve per line under its key, in a YAML list (rows 339, 343).
    if pathname.suffix(path).lower() in (".yaml", ".yml"):
        for number, virtual in yaml_list_settings(lines):
            for item in scan_static_rsa_kex(virtual):
                item.update(path=rel_path, line=number, in_test_code=in_test_code(rel_path))
                static_rsa_findings.append(item)
            suites = scan_suite_names(virtual)
            if suites:
                cipher_suite_findings.append({"path": rel_path, "line": number,
                                              "suites": suites,
                                              "in_test_code": in_test_code(rel_path)})
            for group in scan_tls_groups(virtual):
                group.update(path=rel_path, line=number, in_test_code=in_test_code(rel_path))
                tls_group_findings.append(group)
            hybrid_places.extend((rel_path, number, g) for g in scan_hybrid_groups(virtual))
    # A load-balancer listener that serves HTTPS or TLS and names no policy gets
    # the provider's: said as a default, with the reason, on the resource.
    for number in aws_tls.listeners_without_policy(pathname.suffix(path).lower(), lines):
        excerpt = lines[number - 1].strip()[:200]
        for family in aws_tls.families(aws_tls.DEFAULT_POLICY):
            iac_findings.append({
                "path": rel_path, "line": number, "algorithm": family,
                "description": aws_tls.describe(aws_tls.DEFAULT_POLICY, default=True),
                "excerpt": excerpt, "evidence_kind": "default",
                "basis": "provider_default",
                "in_test_code": in_test_code(rel_path),
            })
        protocol_findings.append({**aws_tls.asset(aws_tls.DEFAULT_POLICY, default=True),
                                  "path": rel_path, "line": number, "excerpt": excerpt})
    if pathname.suffix(path).lower() in {".yaml", ".yml"}:
        pinned_images.extend(image_pins(rel_path, lines))
    elif re.match(r"(?:Dockerfile|Containerfile)(?:[-.].*)?$|.*\.(?:Dockerfile|Containerfile)$",
                  path.name):
        pinned_images.extend(dockerfile_pins(rel_path, lines))
        dependency_findings.extend(os_packages(rel_path, lines))
    if b"age1" in raw or b"-----BEGIN" in raw:
        at_rest_findings, at_rest_assets = scan_encrypted_at_rest(rel_path, lines)
        for item in at_rest_findings:
            item["in_test_code"] = in_test_code(rel_path)
        source_findings.extend(at_rest_findings)
        protocol_findings.extend(at_rest_assets)
    if pathname.suffix(path).lower() == ".properties":
        for key, value, number, _ in property_assignments(lines):
            property_values.setdefault(key, []).append((value, rel_path, number))
    elif pathname.suffix(path).lower() in SOURCE_EXTENSIONS and b"getProperty" in raw:
        property_reads.extend(getproperty_reads(rel_path, lines))
    if is_manifest(path):
        dependency_findings.extend(scan_manifest(path, rel_path, lines))
        pins.extend((eco, pkg, ver, rel_path, n)
                    for eco, pkg, ver, n in pinned_versions(path, lines))

    if rel_path in CODEOWNERS_LOCATIONS:
        # Read for who owns what, not matched for algorithms: its paths name
        # directories (`/crypto/rsa/`), not uses.
        files_scanned["config"] += 1
        codeowners[rel_path] = lines
    elif is_lockfile(path):
        # A lockfile is read for its packages (dependency_findings, above), by its
        # structure. Its text is package names, versions and hashes: matching it as
        # source made `ecdsa-sig-formatter` an "ECDSA usage" beside the dependencies row
        # that already says "declared, not observed" (ZA-OPRAVYANE row 88).
        files_scanned["config"] += 1
    elif (pathname.suffix(path).lower() in openpgp.KEY_EXTENSIONS or path.name == "KEYS"
          or (is_certificate_file(path) and openpgp.armored(raw))):       # row 865
        # OpenPGP keys, armored or binary, read from their packets (openpgp.py; row 337).
        files_scanned["certificate"] += 1
        algo_findings, key_findings = openpgp.scan(rel_path, raw)
        for item in algo_findings:
            item["in_test_code"] = in_test_code(rel_path)
        source_findings.extend(algo_findings)
        embedded_key_findings.extend(key_findings)
        key_files[rel_path] = sorted({f["algorithm"] for f in algo_findings})
        if not algo_findings:
            undecoded.append(rel_path)
    elif pathname.suffix(path).lower() == ".plist":
        # Apple property lists, XML or binary (plist.py; row 306).
        files_scanned["config"] += 1
        found = plist.scan(rel_path, raw, lines if raw[:8] != b"bplist00" else [])
        if found is None:
            undecoded.append(rel_path)
        else:
            for item in found["source"]:
                item["in_test_code"] = in_test_code(rel_path)
            source_findings.extend(found["source"])
            embedded_key_findings.extend(found["keys"])
            protocol_findings.extend(found["protocols"])
    elif pathname.suffix(path).lower() == ".snk":
        # A .NET strong-name key, read from its bytes (snk.py; row 311).
        files_scanned["certificate"] += 1
        algo_findings, key_findings = snk.scan(rel_path, raw)
        for item in algo_findings:
            item["in_test_code"] = in_test_code(rel_path)
        source_findings.extend(algo_findings)
        embedded_key_findings.extend(key_findings)
        key_files[rel_path] = sorted({f["algorithm"] for f in algo_findings})
        if not algo_findings:
            undecoded.append(rel_path)
    elif pathname.suffix(path).lower() in VBOOT_KEY_EXTENSIONS or BYTE_ARRAY_KEY_NAME.match(path.name):
        files_scanned["certificate"] += 1
        public = pathname.suffix(path).lower() != ".vbprivk"
        private = None if public else vboot_private_key(raw)
        found = (byte_array_public_keys(raw) if BYTE_ARRAY_KEY_NAME.match(path.name)
                 else [(private, 1)] if private else [])
        if not found:
            undecoded.append(rel_path)
        said = ("a public key written as a byte array, parsed as a key" if public else
                "a Chromium vboot private key (.vbprivk), its DER parsed as a key")
        for fields, line_no in found:
            family = fields["key_algorithm"]
            source_findings.append({
                "path": rel_path, "line": line_no, "algorithm": family,
                "description": f"{family} in {said}",
                "excerpt": (lines[line_no - 1].strip() if public else said)[:200],
                "evidence_kind": "declaration", "in_test_code": in_test_code(rel_path),
                **{k: fields[k] for k in ("key_size", "curve", "parameter_set") if k in fields},
                **({"key_material": "public key"} if public else {})})
        if private:
            embedded_key_findings.append({
                "path": rel_path, "line": 1, "type": "Chromium vboot private key",
                "description": "private key material in a Chromium vboot private key (.vbprivk)",
                **private})
        if found:
            key_files[rel_path] = sorted({fields["key_algorithm"] for fields, _ in found})
    elif (is_certificate_file(path) or peeked_key) and not dnssec.KEY_FILE_NAME.match(path.name):
        # Certificates and keys are read as bytes, not lines: a .der carries no
        # lines at all, and a .pem that fails to decode must still be counted.
        files_scanned["certificate"] += 1
        algo_findings, key_findings = scan_certificate_file(path, rel_path, raw)
        source_findings.extend(algo_findings)
        key_files[rel_path] = sorted({f["algorithm"] for f in algo_findings})
        embedded_key_findings.extend(key_findings)
        for weak in small_scalar_keys(rel_path, raw, ec_points_checked):
            weak["in_test_code"] = in_test_code(rel_path)
            weak_key_findings.append(weak)
        if is_undecoded(algo_findings, key_findings):
            undecoded.append(rel_path)
        material_problems.extend(unparsed_material(path, rel_path, raw))
    elif pathname.suffix(path).lower() in DEVICE_TREE_EXTENSIONS or DEFCONFIG_NAME.match(path.name):
        # Row 498: a FIT image source, a device tree or a defconfig, by the algorithm rules.
        # Not by an identifier's EC or DSA: over U-Boot's defconfigs all 25 such rows were
        # error-correcting memory (CONFIG_DDR_ECC, CONFIG_SPL_NAND_ECC) or the switch layer
        # (CONFIG_DM_DSA). ECDSA, and RSA by its Kconfig symbol, are read by their own rules.
        files_scanned["config"] += 1
        source_findings.extend(
            f for f in scan_source_file(path, rel_path, lines, cipher_exclusions=True, hot=hot)
            if not (f.get("evidence_kind") == "identifier" and f["algorithm"] in ("EC", "DSA")))
    elif is_ci:
        files_scanned["ci_config"] += 1
        ci_findings.extend(scan_ci_file(path, rel_path, lines))
        # A pipeline also names algorithms (`openssl req -newkey rsa:2048`).
        source_findings.extend(
            scan_source_file(path, rel_path, lines, cipher_exclusions=True, hot=hot))
        _embedded_pem(path, rel_path, raw, source_findings, [], material_problems)
    elif is_iac_file(path, repo_path, lines):
        files_scanned["iac"] += 1
        algo_findings, key_findings = scan_iac_file(path, rel_path, lines)
        # Terraform and manifests also carry Ed25519 keys, ML-DSA key specs and
        # embedded TLS configuration; the two IaC rules alone missed them.
        _merge(algo_findings,
               scan_source_file(path, rel_path, lines, cipher_exclusions=True, hot=hot))
        _beside_in_block(algo_findings, lines)
        iac_findings.extend(algo_findings)
        _embedded_pem(path, rel_path, raw, source_findings, key_findings, material_problems)
        embedded_key_findings.extend(key_findings)
    elif pathname.suffix(path).lower() in SOURCE_EXTENSIONS:
        files_scanned["source"] += 1
        found = scan_source_file(path, rel_path, lines, hot=hot)
        _kms_key_location(lines, found)
        _key_attributes(lines, found)
        source_findings.extend(found)
        # Uses reached through an alias, folded literals or another file's constant.
        through = indirection.resolve(path, rel_path, lines, found, repo_path, scan_source_file)
        source_findings.extend(through)
        # Row 1025: a JCA call whose algorithm the file does not settle.
        source_findings.extend(jcachoice.calls(found + through, lines, rel_path,
                                               pathname.suffix(path).lower(), in_test_code))
        source_findings.extend(keyuse.calls(found + through, lines, rel_path, pathname.suffix(path).lower(), in_test_code))  # W18
        source_findings.extend(noise.calls(found + through, lines, rel_path, pathname.suffix(path).lower(), in_test_code))  # W25
        source_keys = scan_embedded_keys(rel_path, lines)
        _embedded_pem(path, rel_path, raw, source_findings, source_keys, material_problems)
        embedded_key_findings.extend(source_keys)
        if b"0x30" in raw and pathname.suffix(path).lower() in _C_FAMILY:
            embedded_key_findings.extend(
                {"path": rel_path, "line": line_no, "type": "private key as a C byte array",
                 "description": "private key material written as a C byte array, its DER "
                                "parsed as a key", **fields}
                for fields, line_no in c_array_private_keys(raw))
        # A release script signs the same way a pipeline does, and the pipeline
        # often only calls it (ZA-OPRAVYANE row 34).
        # Row 383: a PowerShell script too.
        if pathname.suffix(path).lower() in SIGNING_SCRIPT_EXTENSIONS | {".ps1", ".psm1"}:
            ci_findings.extend(scan_ci_file(path, rel_path, lines))
    else:
        # Configuration: the extensions above, and any YAML that is not a
        # manifest. This branch exists so that nothing can be opened and then
        # dropped: reaching here used to fall off the end of the loop, leaving
        # a file that was read, counted nowhere, and listed nowhere -- which is
        # the one thing this scanner is not allowed to do.
        #
        # Both pattern sets run, because a config file carries both shapes: a
        # cipher list reads like source, a key algorithm declaration reads like
        # infrastructure.
        files_scanned["config"] += 1
        src = scan_source_file(path, rel_path, lines, cipher_exclusions=True, hot=hot)
        # The size and use beside the algorithm in its block, as in IaC: Fabric CA's
        # `keyrequest`, cfssl's `"key": {"algo", "size"}` (fix list, Fabric CA keyrequest).
        _beside_in_block(src, lines)
        if pathname.suffix(path).lower() in (".yaml", ".yml"):
            src.extend(fabric_bccsp(rel_path, lines))
            for asset in switches.helm_tls_disable(lines):
                asset["path"] = rel_path
                protocol_findings.append(asset)
        _schannel_disabled(src, lines)
        if path.name == "config" and path.parent.name == CRYPTO_POLICIES_DIR:
            protocol_findings.extend({**row, "path": rel_path}
                                     for row in crypto_policy_name(lines))  # row 634
        for asset in _java_security_bans(src, lines):
            asset.update(path=rel_path, excerpt=lines[asset["line"] - 1].strip()[:200])
            protocol_findings.append(asset)
        src = _jwk_sizes(src, lines)
        _ssh_public_keys(src, lines)
        # The IKE and setting rows say more than a generic row on the same line (its size,
        # the setting), so they replace it rather than sit beside it.
        ike_rows = (ike.scan_groups(lines) + ike.scan_auth(lines) + ike.scan_libreswan(lines)
                    + config_values.scan(path.name, lines))
        if dnssec.KEY_FILE_NAME.match(path.name) and pathname.suffix(path) == ".private":
            private_rows = dnssec.private_key_file(lines)
            ike_rows += private_rows
            embedded_key_findings.extend(
                {"path": rel_path, "line": 1, "type": "BIND DNSSEC private key",
                 "description": "private key material in a BIND DNSSEC key file",
                 "key_algorithm": row["algorithm"],
                 **({"key_size": row["key_size"]} if "key_size" in row else {})}
                for row in private_rows)
        if pathname.suffix(path).lower() == ".xml" and ANDROID_NSC_MARKER in raw:
            for asset in android_pins(lines):  # row 556
                asset["path"] = rel_path
                protocol_findings.append(asset)
        if pathname.suffix(path).lower() == ".mqsc":
            for asset in mqsc.scan(lines):
                asset["path"] = rel_path
                protocol_findings.append(asset)
        wg_rows, wg_keys = wireguard.scan(lines)
        ike_rows += wg_rows
        # Row 1021: settings read by their own grammar, and the recognised ones not decoded.
        set_rows, set_protocols, not_decoded = secsettings.scan(lines, pathname.suffix(path).lower())
        ike_rows += set_rows
        protocol_findings.extend({**asset, "path": rel_path} for asset in set_protocols)
        embedded_key_findings.extend({**k, "path": rel_path} for k in wg_keys)
        # Row 526: a PPK whose secret is written in a swanctl.conf `secrets` block.
        if ike.may_hold_ppk(lines):  # row 752
            embedded_key_findings.extend({**k, "path": rel_path} for k in ike.ppk_secrets(lines))
        if pathname.suffix(path).lower() in (".json", ".yaml", ".yml") and re.search(rb"(?i)priv", raw):
            embedded_key_findings.extend({**k, "path": rel_path}
                                         for k in named_private_keys(
                                             lines, pathname.suffix(path).lower() == ".json"))  # row 550
        for item in src:
            if item["algorithm"] == "RSA" and item.get("key_size") in (None, "undetermined"):
                bits = dnssec.rsa_dnskey_bits(lines[item["line"] - 1])
                if bits:
                    item["key_size"] = bits
        replaced = {(item["line"], item["algorithm"]) for item in ike_rows}
        src[:] = [f for f in src if (f["line"], f["algorithm"]) not in replaced]
        for item in ike_rows:
            item.update(path=rel_path, in_test_code=in_test_code(rel_path))
            src.append(item)
        src.extend(keyuse.settings(src, lines, rel_path, in_test_code))  # W18
        said = {f["line"] for f in src}
        material_problems.extend({"path": rel_path, "line": n, "label": setting, "reason": secsettings.REASON}
                                 for n, setting in not_decoded if n not in said)
        firmware_defaults = fortios.defaults(lines)
        if firmware_defaults:
            for item in firmware_defaults["source"] + firmware_defaults["static_rsa"]:
                item.update(path=rel_path, in_test_code=in_test_code(rel_path))
            src.extend(firmware_defaults["source"])
            static_rsa_findings.extend(firmware_defaults["static_rsa"])
            for asset in firmware_defaults["protocols"]:
                asset["path"] = rel_path
                protocol_findings.append(asset)
        source_findings.extend(src)
        # An IKE configuration carrying a post-quantum algorithm: name its
        # fragmentation setting (see ike.py).
        post_quantum: dict[str, int] = {}
        for item in src:
            if (item["algorithm"] in _PQC_SCHEMES
                    and item.get("evidence_kind") not in {"comment", "ban"}):
                post_quantum.setdefault(item["algorithm"], item["line"])
        for asset in ike.scan(path.name, lines, post_quantum):
            asset["path"] = rel_path
            protocol_findings.append(asset)
        if pathname.suffix(path).lower() == ".cnf":
            fips_findings.extend(scan_openssl_fips(rel_path, lines))
            # Row 464: every line, not behind the line gate (`default_bits` names no family).
            cnf_rows, cnf_protocols = scan_openssl_cnf_keys(rel_path, lines)
            held = {(f["line"], f["algorithm"]) for f in source_findings if f["path"] == rel_path}
            for item in cnf_rows:
                if (item["line"], item["algorithm"]) not in held:
                    item["in_test_code"] = in_test_code(rel_path)
                    source_findings.append(item)
            held_versions = {(a.get("line"), a.get("version")) for a in protocol_findings
                             if a.get("path") == rel_path}
            protocol_findings.extend(a for a in cnf_protocols
                                     if (a["line"], a["version"]) not in held_versions)
        # Row 912: a Makefile signs as a .mk does (OpenWrt package/Makefile: usign, apk --sign).
        if pathname.suffix(path).lower() in SIGNING_SCRIPT_EXTENSIONS or path.name in MAKEFILE_NAMES:
            ci_findings.extend(scan_ci_file(path, rel_path, lines))
        # HAProxy listeners and unverified backends (HAProxy, nginx): see
        # assets.scan_tls_listeners.
        protocol_findings.extend(scan_tls_listeners(rel_path, lines))
        # The DNS UDP size budget a BIND configuration sets (see dnssec.py).
        for asset in dnssec.udp_sizes(lines):
            asset["path"] = rel_path
            protocol_findings.append(asset)
        algo_findings, key_findings = scan_iac_file(path, rel_path, lines)
        _merge(iac_findings, algo_findings, already=src)
        _embedded_pem(path, rel_path, raw, source_findings, key_findings, material_problems)
        embedded_key_findings.extend(key_findings)
        material_problems.extend(_device_grammar(rel_path, lines))
    _policies_and_profiles(path, rel_path, raw, lines, protocol_findings, source_findings)
    if pathname.suffix(path).lower() not in SOURCE_EXTENSIONS:  # row 1020
        oldtls.report(rel_path, pathname.suffix(path).lower(), lines, protocol_findings, material_problems)
    elif pathname.suffix(path).lower() in protover.EXTENSIONS:  # row 1015
        protover.report(rel_path, lines, protocol_findings)
    if pathname.suffix(path).lower() not in SOURCE_EXTENSIONS:  # row 1023
        keydetails.report(rel_path, in_test_code(rel_path), raw, decode_text, source_findings, embedded_key_findings)
    if xml_settings:  # row 1022
        serverxml.report(rel_path, in_test_code(rel_path), xml_settings, source_findings, protocol_findings, embedded_key_findings,
                         material_problems)
    if any(b in raw for b in framework_keys.BYTES):  # row 795
        embedded_key_findings.extend({**k, "path": rel_path} for k in framework_keys.scan(lines))


def _policies_and_profiles(path: Path, rel_path: str, raw: bytes, lines: list[str],
                           protocol_findings: list[dict[str, Any]],
                           source_findings: list[dict[str, Any]]) -> None:
    """Rows 789-793: key-size floors and insecure renegotiation (tlspolicy.py), the energy
    protocol profiles and SCL security (energy.py). Over the whole file, not behind the line
    gate. A source row is added only where the line has no row of that family already; an
    existing row without a size takes the floor's."""
    protocols: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    opened = _opened(lines, pathname.suffix(path).lower())      # rows 1136, 1137
    if any(b in raw for b in tlspolicy.BYTES):
        found, rsa = tlspolicy.scan(opened)
        _own_excerpts(found, opened, lines)
        _own_excerpts(rsa, opened, lines)
        protocols += found
        sources += rsa
    if any(b in raw for b in energy.BYTES):
        found, keys = energy.scan(rel_path, raw, opened)
        _own_excerpts(found, opened, lines)
        _own_excerpts(keys, opened, lines)
        protocols += found
        sources += keys
    if energy.is_scl(pathname.suffix(path).lower(), raw[:4096]):
        protocols += energy.scan_scl(lines)
    if not (protocols or sources):
        return
    held = {(f["line"], f["algorithm"]): f for f in source_findings if f.get("path") == rel_path}
    for item in sources:
        existing = held.get((item["line"], item["algorithm"]))
        if existing is not None:
            if existing.get("key_size") in (None, "undetermined") and item.get("key_size"):
                existing["key_size"] = item["key_size"]
            continue
        item.update(path=rel_path, in_test_code=in_test_code(rel_path))
        source_findings.append(item)
        held[(item["line"], item["algorithm"])] = item
    for asset in protocols:
        asset["path"] = rel_path
        protocol_findings.append(asset)


# Row 364: a SCHANNEL key whose "Enabled" value is 0 turns the cipher, hash, key exchange or
# protocol it names off. Microsoft Security Advisory 2868725 disables RC4 by setting `Enabled`
# to 0 under `SCHANNEL\Ciphers\RC4 128/128` (https://support.microsoft.com/en-us/kb/2868725;
# KB 245030, https://support.microsoft.com/kb/245030); for protocols, "change the DWORD
# registry value of Enabled to 0" (https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings).
_SCHANNEL_KEY = re.compile(
    r"^\s*\[-?HKEY_[^\]]*\\SCHANNEL\\(?:Ciphers|Hashes|KeyExchangeAlgorithms|Protocols)\\[^\]]+\]",
    re.IGNORECASE)
_ENABLED_OFF = re.compile(r'^\s*"?Enabled"?\s*=\s*(?:dword:)?0+\s*$', re.IGNORECASE)


def _schannel_disabled(found: list[dict[str, Any]], lines: list[str]) -> None:
    """The names on a SCHANNEL key's header line are a ban when the key sets Enabled to 0."""
    off: set[int] = set()
    header = None
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("["):
            header = number if _SCHANNEL_KEY.match(line) else None
        elif header is not None and _ENABLED_OFF.match(line):
            off.add(header)
    for item in found:
        if item.get("line") in off and item.get("evidence_kind") != "comment":
            item["evidence_kind"] = "ban"
            item["not_a_use_rule"] = "switch off"


# Row 222: the JDK's disabled-algorithm lists, continuation lines (`\` at the end) included.
# "Disabled algorithms will not be negotiated for SSL/TLS connections, even if they are
# enabled explicitly in an application" (OpenJDK, conf/security/java.security). Only the
# property's first line holds the word "disabled"; the lines after it were read as uses.
_JAVA_DISABLED = re.compile(r"^\s*jdk\.(tls|certpath)\.disabledAlgorithms\s*[=:]")


def _java_security_bans(found: list[dict[str, Any]], lines: list[str]) -> list[dict[str, Any]]:
    """Mark what the two lists name as bans; the TLS versions the TLS list disables."""
    banned: dict[int, str] = {}
    current = None
    for number, line in enumerate(lines, 1):
        if current is None:
            head = _JAVA_DISABLED.match(line)
            current = head.group(1) if head else None
        if current is not None:
            banned[number] = current
            if not line.rstrip().endswith("\\"):
                current = None
    if not banned:
        return []
    for item in found:
        if item.get("line") in banned and item.get("evidence_kind") != "comment":
            item["evidence_kind"] = "ban"
            item["not_a_use_rule"] = "ban list"
    out: list[dict[str, Any]] = []
    for number, kind in banned.items():
        if kind != "tls":
            continue
        for match in _TLS_VERSION.finditer(lines[number - 1]):
            name = _tls_version_name(match)
            out.append({
                "protocol": "tls", "version": name, "banned": True, "line": number,
                "basis": "configured_protocol", "deprecated": name in _DEPRECATED_TLS,
                "description": f"{name} is disabled here (jdk.tls.disabledAlgorithms)."})
    return out


# Row 331: in a JWK the size is the modulus, "The "n" (modulus) parameter contains the modulus
# value for the RSA public key" (RFC 7518 §6.3.1.1, https://www.rfc-editor.org/rfc/rfc7518#section-6.3.1.1),
# base64url-encoded; `kid` "is a hint indicating which specific key owner wishes to use"
# (RFC 7517 §4.5, https://www.rfc-editor.org/rfc/rfc7517#section-4.5), a free label. A `kid`
# of "rsa4096" on a 1024-bit key gave RSA 4096, high.
_JWK_KID = re.compile(r'^\s*"kid"\s*:\s*"[^"]*"\s*,?\s*$')
_JWK_KTY_RSA = re.compile(r'"kty"\s*:\s*"RSA"')
_JWK_N = re.compile(r'"n"\s*:\s*"([A-Za-z0-9_-]{16,})"')


def _jwk_sizes(found: list[dict[str, Any]], lines: list[str]) -> list[dict[str, Any]]:
    """Drop what a `kid` label named; give an RSA JWK's `kty` row the size of its `n`."""
    import base64
    kid_lines = {n for n, line in enumerate(lines, 1) if _JWK_KID.match(line)}
    found = [f for f in found if f.get("line") not in kid_lines]
    sizes: dict[int, int] = {}
    kty = None
    for number, line in enumerate(lines, 1):
        if _JWK_KTY_RSA.search(line):
            kty = number
        modulus = _JWK_N.search(line)
        if modulus and kty is not None:
            body = modulus.group(1)
            try:
                value = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            except (ValueError, TypeError):
                value = b""
            if value:
                sizes[kty] = int.from_bytes(value, "big").bit_length()
            kty = None
        if line.strip().startswith("}"):
            kty = None
    for f in found:
        if f.get("line") in sizes and f.get("algorithm") == "RSA":
            f["key_size"] = sizes[f["line"]]
    return found


# Row 338: an `ssh-rsa` public key carries its modulus: "string "ssh-rsa", mpint e, mpint n"
# (RFC 4253 §6.6, https://www.rfc-editor.org/rfc/rfc4253#section-6.6). Row 353: "Revoked keys are
# specified by including the "@revoked" marker ... Revoked keys are never accepted" (sshd(8),
# https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT): a ban, not a key in use.
_SSH_RSA_BLOB = re.compile(r"(?<![\w-])ssh-rsa\s+(AAAAB3NzaC1yc2E[A-Za-z0-9+/]*={0,2})(?![A-Za-z0-9+/=])")


def _ssh_rsa_bits(blob: str) -> int | None:
    import base64
    try:
        data = base64.b64decode(blob, validate=True)
    except (ValueError, TypeError):
        return None
    fields, at = [], 0
    while at + 4 <= len(data) and len(fields) < 3:
        size = int.from_bytes(data[at:at + 4], "big")
        fields.append(data[at + 4:at + 4 + size])
        at += 4 + size
    if len(fields) < 3 or fields[0] != b"ssh-rsa" or at > len(data):
        return None
    bits = int.from_bytes(fields[2], "big").bit_length()
    return bits or None


def _ssh_public_keys(found: list[dict[str, Any]], lines: list[str]) -> None:
    sizes: dict[int, int] = {}
    revoked: set[int] = set()
    for number, line in enumerate(lines, 1):
        if "ssh-" not in line and "ecdsa-" not in line:
            continue
        if line.lstrip().startswith("@revoked"):
            revoked.add(number)
        match = _SSH_RSA_BLOB.search(line)
        if match:
            bits = _ssh_rsa_bits(match.group(1))
            if bits:
                sizes[number] = bits
    for item in found:
        line = item.get("line")
        if line in sizes and item.get("algorithm") == "RSA":
            item["key_size"] = sizes[line]
        if line in revoked and item.get("evidence_kind") != "comment":
            item["evidence_kind"] = "ban"
            item["not_a_use_rule"] = "ban list"


def _device_grammar(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Rows 229 and 333: a FortiOS, Cisco IOS or Junos configuration is read in part."""
    found = grammar.device_grammar(lines)
    if found is None:
        return []
    read, not_read = grammar.READ_IN_PART[found[1]]
    return [{"path": rel_path, "line": found[0], "label": found[1], "reason": grammar.REASON,
             "read": read, "not_read": not_read}]


def _embedded_pem(path: Path, rel_path: str, raw: bytes, source_findings: list[dict[str, Any]],
                  key_findings: list[dict[str, Any]],
                  material_problems: list[dict[str, Any]]) -> None:
    """Fix list, 04.11.2026: a certificate in a JSON string (`"pem": "-----BEGIN ...\\n..."`)
    or an indented YAML block scalar was read as text and gave nothing; a key there gave
    "Embedded private key material" without its family. Rows 224 and 301: the same in any
    file read as text -- a FortiOS `set certificate "-----BEGIN ...`, a C# raw or verbatim
    string, a Go raw string constant. A block that does not parse is named, never silent;
    row 230: a key whose body did not parse says so rather than "key material parsed"."""
    if b" KEY BLOCK-----" in raw:                                  # row 865: OpenPGP armor
        rows, keys = openpgp.embedded(rel_path, raw)
        for row in rows:
            row["in_test_code"] = in_test_code(rel_path)
        source_findings.extend(rows)
        key_findings.extend(keys)
    in_secrets, unopened = k8ssecret.scan(rel_path, raw)             # M7 (0.63.0)
    material_problems.extend(unopened)
    if (b"-----BEGIN" not in raw and BASE64_PEM_MARK not in raw   # row 467: base64 of a PEM
            and b"0x30" not in raw):                                # row 717: a C byte array
        key_findings.extend(in_secrets)
        return
    rows, keys, problems = embedded_material(rel_path, raw)
    for row in rows:
        row["in_test_code"] = in_test_code(rel_path)
    source_findings.extend(rows)
    for item in key_findings:
        fields = keys.get(item.get("line"))
        if fields and ("key_algorithm" in fields or "key_unread" in fields):
            item.update(fields)
        if "key_algorithm" not in item and "key_unread" not in item:
            item["key_unread"] = KEY_BLOCK_NOT_WHOLE  # row 885: a body and no block to parse
    key_findings.extend(in_secrets)
    material_problems.extend(problems)


def _named_in(repo_path: Path, rel_path: str, lines: list[str]) -> set[tuple[int, str]]:
    """The line and algorithm of every use the pattern rules find in a file with these lines."""
    path = repo_path / rel_path
    source = pathname.suffix(path).lower() in SOURCE_EXTENSIONS
    rows = scan_source_file(path, rel_path, lines, cipher_exclusions=not source)
    if not source:
        rows += scan_iac_file(path, rel_path, lines)[0]
    return {(f["line"], f["algorithm"]) for f in rows
            if f.get("evidence_kind") not in ("comment", "ban")}


def _new_reading() -> dict[str, Any]:
    r: dict[str, Any] = {name: [] for name in _READING_LISTS}
    r.update({name: {} for name in _READING_COUNTS + _READING_MAPS + _READING_LIST_MAPS})
    r["files_scanned"] = {"source": 0, "ci_config": 0, "iac": 0, "config": 0, "certificate": 0}
    r["files_present"] = 0
    return r


def _join_reading(into: dict[str, Any], part: dict[str, Any]) -> None:
    """Add a later batch to what the earlier ones gathered, as if read after them."""
    for name in _READING_LISTS:
        into[name].extend(part[name])
    for name in _READING_COUNTS:
        for key, count in part[name].items():
            into[name][key] = into[name].get(key, 0) + count
    for name in _READING_MAPS:
        into[name].update(part[name])
    for name in _READING_LIST_MAPS:
        for key, items in part[name].items():
            into[name].setdefault(key, []).extend(items)
    into["files_present"] += part["files_present"]


def _read_batch(paths: list[Path], repo_path: Path, resolved_exclude: set[Path],
                config_excludes: list[str] | None, core: bool = False) -> dict[str, Any]:
    if core:
        LINE_GATE.compiled()    # a spawned process has not built it
    r = _new_reading()
    for path in paths:
        _read_one(r, path, repo_path, resolved_exclude, config_excludes)
    return r


def _jobs(files: int) -> int:
    """Processes to read with: QRP_MCP_JOBS when set, else one per available core for a
    tree big enough to repay starting them. The result does not depend on it."""
    wanted = os.environ.get("QRP_MCP_JOBS", "").strip()
    if wanted.isdigit() and int(wanted) >= 1:
        return int(wanted)
    if files < 200:
        return 1
    try:
        cores = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cores = os.cpu_count() or 1
    return max(1, min(cores, 8))


def _read_files(r: dict[str, Any], paths: list[Path], repo_path: Path,
                resolved_exclude: set[Path], config_excludes: list[str] | None) -> None:
    """Read every file of the walk into `r`, in the walk's order, in batches across
    processes where there is more than one core (release D). The batches are joined in
    order, so the result is the one a single pass gives; where processes cannot be
    started, the single pass is what runs."""
    core = len(paths) >= 200
    if core:
        # The compiled core's gate takes 0.1 s to build: repaid on a tree this size.
        LINE_GATE.compiled()
    jobs = _jobs(len(paths))
    if jobs > 1:
        import multiprocessing
        import threading
        from concurrent.futures import ProcessPoolExecutor
        from concurrent.futures.process import BrokenProcessPool
        # Batches of neighbouring files, closed at a share of the tree's bytes, so one
        # directory of large files does not become one long batch; the largest batch is
        # started first. The join below is in walk order whatever the order of reading.
        sizes = []
        for path in paths:
            try:
                sizes.append(path.stat().st_size)
            except OSError:
                sizes.append(0)
        budget = max(1, sum(sizes) // (jobs * 16))
        batches, weights, batch, weight = [], [], [], 0
        for path, size in zip(paths, sizes):
            batch.append(path)
            weight += size
            if weight >= budget or len(batch) >= 64:
                batches.append(batch)
                weights.append(weight)
                batch, weight = [], 0
        if batch:
            batches.append(batch)
            weights.append(weight)
        # fork shares the compiled rules, the core's gate among them, with no import; only
        # where it is safe to.
        method = ("fork" if sys.platform == "linux" and threading.active_count() == 1
                  else "spawn")
        # A spawned reader starts as `python -c ...`, which puts the working directory
        # first on sys.path: when that is the scanned tree, its own `multiprocessing/`
        # (or any module) is imported in the reader and runs. PYTHONSAFEPATH keeps the
        # working directory off sys.path; Python 3.10 has no such switch, so there a
        # tree that would need spawned readers is read in one pass instead.
        safe = method == "fork" or sys.version_info >= (3, 11)
        before = os.environ.get("PYTHONSAFEPATH")
        parts = None
        if safe:
            try:
                if method == "spawn":
                    os.environ["PYTHONSAFEPATH"] = "1"
                with ProcessPoolExecutor(jobs, mp_context=multiprocessing.get_context(method)) as pool:
                    started = {i: pool.submit(_read_batch, batches[i], repo_path, resolved_exclude,
                                              config_excludes, core)
                               for i in sorted(range(len(batches)), key=lambda i: -weights[i])}
                    parts = [started[i].result() for i in range(len(batches))]
            except (OSError, BrokenProcessPool):
                parts = None
            finally:
                if method == "spawn":
                    if before is None:
                        os.environ.pop("PYTHONSAFEPATH", None)
                    else:
                        os.environ["PYTHONSAFEPATH"] = before
        if parts is not None:
            for part in parts:
                _join_reading(r, part)
            return
    for path in paths:
        _read_one(r, path, repo_path, resolved_exclude, config_excludes)


def _mark_not_a_use(repo_path: Path, rows: list[dict[str, Any]], files_read: list[str],
                    skipped_files: list[str], undecoded: list[str]) -> None:
    """notuse.mark over the tree. Where a file makes it raise, file by file, so that only that
    file's rows stay as they were read, and it is named (S5)."""
    def mark(some: list[dict[str, Any]]) -> None:
        notuse.mark(repo_path, some, files_read, skipped_files, _PQC_SCHEMES,
                    functools.partial(_named_in, repo_path),
                    lambda rel: _read_lines(repo_path / rel))
    before = [dict(row) for row in rows]
    try:
        mark(rows)
        return
    except Exception:  # noqa: BLE001 -- found again below, by file
        pass
    by_file: dict[str, list[dict[str, Any]]] = {}
    for row, was in zip(rows, before):
        row.clear()
        row.update(was)
        by_file.setdefault(row["path"], []).append(row)
    for path, some in by_file.items():
        held = [dict(row) for row in some]
        try:
            mark(some)
        except Exception as exc:  # noqa: BLE001
            for row, was in zip(some, held):
                row.clear()
                row.update(was)
            print(f"qrp-mcp: {path} could not be read in full ({type(exc).__name__}); the scan "
                  "goes on", file=sys.stderr)
            if path not in undecoded:
                undecoded.append(path)


def scan_repo(repo_path: Path, exclude: Path | list[Path] | None = None,
              config_excludes: list[str] | None = None) -> dict[str, Any]:
    """`exclude` is a path (or a few) left out of the scan and named in the scope.

    The one caller that needs it is the CLI writing its own result inside the
    directory it just scanned: the second run then reads the first run's output,
    reports the findings quoted in it, and produces a different corpus digest for
    an unchanged tree. An independent analysis ran exactly that and saw one file
    become two. Excluding the same path on every run makes the runs comparable
    again, and the scope says the file was left out rather than not noticed. The baseline
    and the config file a run uses are left out the same way: a baseline is JSON naming
    families, and reading it would report them.

    `config_excludes` are the owner's patterns from `.qrp.toml`. A file they match is
    present and not examined, named under `files_excluded_by_config`, never dropped.
    """
    source_findings: list[dict[str, Any]] = []
    ci_findings: list[dict[str, Any]] = []
    iac_findings: list[dict[str, Any]] = []
    embedded_key_findings: list[dict[str, Any]] = []
    files_scanned = {"source": 0, "ci_config": 0, "iac": 0, "config": 0, "certificate": 0}

    unreadable: list[str] = []
    # Reports (CycloneDX documents, qrp-mcp results) read and recognised, not matched.
    reports: list[str] = []
    # Those of them another tool wrote about a product: declarations, not measurements.
    declarations: list[str] = []
    # Claimed file types that were opened and gave up nothing nameable.
    undecoded: list[str] = []
    # Blocks and files read that `cryptography` did not parse, each with its reason
    # (release C): a bundle with one broken certificate is not undecoded, and is not silent.
    material_problems: list[dict[str, Any]] = []
    # What this run actually read, and what it deliberately did not. A commit does
    # not identify either: two subdirectories of one commit are different corpora,
    # and a git-ignored file the scan reads leaves the tree reporting clean. So the
    # identity of the corpus is a digest of its contents -- an external audit of
    # 0.9.0 found all three ways the commit alone got this wrong.
    content_parts: list[str] = []
    # Assets present without an algorithm being written down. Separate from
    # the findings above because everything downstream keys on `algorithm`,
    # and these deliberately have none.
    protocol_findings: list[dict[str, Any]] = []
    dependency_findings: list[dict[str, Any]] = []
    # Classical TLS groups offered on their own beside the rest; see assets.scan_tls_groups.
    tls_group_findings: list[dict[str, Any]] = []
    # RSA key exchange enabled in a cipher-suite setting; see assets.scan_static_rsa_kex.
    static_rsa_findings: list[dict[str, Any]] = []
    # Hybrid groups in a TLS group setting, and the TLS server images the tree pins, so
    # the two can be put side by side; see assets.library_support.
    hybrid_places: list[tuple[str, int, str]] = []
    # Any hybrid named on a line, wherever (release A): the CBOM's hybrid components.
    hybrid_names: list[tuple[str, int, str]] = []
    pinned_images: list[dict[str, Any]] = []
    # The same for SSH: classical KexAlgorithms offered beside a hybrid; see assets.scan_ssh_kex.
    ssh_kex_findings: list[dict[str, Any]] = []
    # EC public keys whose private scalar is small enough to read off; see
    # certificates.small_scalar_keys.
    weak_key_findings: list[dict[str, Any]] = []
    # Key and certificate files read, by path, with the families found in each, so a
    # signing step can be joined to the key it names (_link_signing_keys).
    key_files: dict[str, list[str]] = {}
    # OpenSSL's FIPS provider brought in by an openssl.cnf; see assets.scan_openssl_fips.
    fips_findings: list[dict[str, Any]] = []
    # Packages pinned to one version: (ecosystem, package, version, manifest, line).
    pins: list[tuple[str, str, str, str, int]] = []
    # .properties assignments by key, and the getProperty reads that look them up (row 145).
    property_values: dict[str, list[tuple[str, str, int]]] = {}
    property_reads: list[dict[str, Any]] = []
    # The denominator. files_scanned says how much was read; on its own it does not
    # say how much there was. A file skipped because the tool does not claim its
    # type is not a failure, but leaving it uncounted turns coverage into a number
    # with no base -- which is the thing this scanner exists to refuse.
    files_present = 0
    skipped_kinds: dict[str, int] = {}
    skipped_files: list[str] = []
    present_kinds: dict[str, int] = {}
    excluded_dir_counts: dict[str, int] = {}

    walk_problems: list[tuple[str, str]] = []
    unreadable_dirs: list[str] = []
    left_out: list[str] = []
    # Every file actually read, by path. A count says how much was read; only the
    # names let a later run tell a file that was fixed from a file that is gone.
    files_read: list[str] = []
    # The SHA-256 of each file read, by path: the per-file part of content_parts, kept so
    # the CBOM can bind each cited file to the bytes that were read (release A).
    file_digests: dict[str, str] = {}
    file_digests_lf: dict[str, str] = {}
    # CODEOWNERS files read, by location (see CODEOWNERS_LOCATIONS).
    codeowners: dict[str, list[str]] = {}
    resolved_exclude: set[Path] = set()
    for one in ([] if exclude is None else exclude if isinstance(exclude, list) else [exclude]):
        try:
            resolved_exclude.add(Path(one).expanduser().resolve())
        except OSError:
            pass
    # `qrp:ignore` markers, read where the lines are; applied once the evidence is complete.
    markers: list[dict[str, Any]] = []
    excluded_by_config: list[str] = []
    # Cryptographic settings whose value is read at run time (runtime_choices).
    runtime_choices_found: list[dict[str, Any]] = []
    # One path per EC public point the small-scalar check compared (row 154).
    ec_points_checked: list[str] = []
    # The suites each cipher-suite setting enables, by name (rows 465, 475).
    cipher_suite_findings: list[dict[str, Any]] = []
    # Row 477: OIDs under an arc where algorithms are assigned that the table does not hold.
    oids_not_known: list[dict[str, Any]] = []
    # Row 489: KMS aliases written and the Terraform KMS aliases and keys (kms_references).
    kms_refs: list[dict[str, Any]] = []
    # Row 522: classical strongSwan proposals; see assets.scan_ike_proposals.
    ike_proposal_findings: list[dict[str, Any]] = []
    reading = dict(zip(_READING, (
        source_findings, ci_findings, iac_findings, embedded_key_findings, unreadable, reports,
        declarations, undecoded, content_parts, protocol_findings, dependency_findings,
        tls_group_findings, static_rsa_findings, hybrid_places, hybrid_names, pinned_images,
        ssh_kex_findings, weak_key_findings, fips_findings, pins, property_reads,
        skipped_files, left_out, files_read, markers, excluded_by_config, material_problems,
        runtime_choices_found, ec_points_checked, cipher_suite_findings, oids_not_known,
        kms_refs, ike_proposal_findings, [], files_scanned,
        skipped_kinds, present_kinds, key_files,
        file_digests, codeowners, file_digests_lf, property_values)))
    reading["files_present"] = files_present
    excluded_dir_paths: dict[str, list[str]] = {}
    walked = list(iter_repo_files(repo_path, excluded_dir_counts, walk_problems,
                                  excluded_dir_paths))
    stubs = _git_link_stubs(repo_path)
    if stubs:
        kept = []
        for one in walked:
            rel_one = Path(one).relative_to(repo_path).as_posix()
            if rel_one in stubs:
                walk_problems.append(("symlink_text", display_path(rel_one)))
            else:
                kept.append(one)
        walked = kept
    _read_files(reading, walked, repo_path, resolved_exclude, config_excludes)
    files_present = reading["files_present"]

    # Entries the walk could see but not read count as present and unreadable, so the
    # invariant still holds. Directories it could not enter have an unknown number of
    # files in them; they are listed separately and the scan cannot claim to account
    # for every file.
    symlinks: list[dict[str, str]] = []
    for kind, rel in walk_problems:
        if kind == "file":
            files_present += 1
            present_kinds["(unreadable entry)"] = present_kinds.get("(unreadable entry)", 0) + 1
            unreadable.append(rel)
        elif kind in {"symlink", "symlink_dir", "symlink_text"}:
            # A linked file is one of the files present -- it was seen -- and it was
            # not read, so it keeps the identity present = scanned + unreadable +
            # skipped + links. A linked directory holds an unknown number of files,
            # exactly like one that could not be entered, so it is not counted.
            is_dir = kind == "symlink_dir"
            if not is_dir:
                files_present += 1
                present_kinds["(symlink)"] = present_kinds.get("(symlink)", 0) + 1
            target = (_stub_target(repo_path, rel) if kind == "symlink_text"
                      else _link_target(repo_path, rel))
            symlinks.append({
                "path": rel + ("/" if is_dir else ""),
                "kind": "directory" if is_dir else "file",
                "target": target,
                "reason": "symlink_not_followed",
            })
            # Row 389: a directory link whose target is inside the root hides nothing; the
            # walk enters that directory under its own name.
            if is_dir and target != _OUTSIDE_ROOT:
                symlinks[-1]["points_into_tree"] = True
            if kind == "symlink_text":
                symlinks[-1]["checked_out_as_text"] = True
                symlinks[-1]["form"] = _LINK_STUB
        else:
            unreadable_dirs.append(rel + "/")
        # A stub is the link it records: the same corpus on either side of core.symlinks.
        content_parts.append(f"{rel}\0{'symlink' if kind == 'symlink_text' else kind}")

    _join_properties(property_reads, property_values, source_findings)
    generations = [f for f in ci_findings if f.get("_generation")]
    ci_findings[:] = [f for f in ci_findings if not f.get("_generation")]
    _link_signing_keys(ci_findings, key_files,
                       _generated_keys(generations + source_findings + ci_findings))
    _link_fwtool_signatures(ci_findings)
    # A macro, a constant or an entry of an enum, handed to the operation that takes it.
    more = handed.rows(source_findings, files_read, lambda rel: _read_lines(repo_path / rel), in_test_code)
    source_findings[:] = keyuse.settled(source_findings, more) + more
    owners_file = next((p for p in CODEOWNERS_LOCATIONS if p in codeowners), None)
    if owners_file:
        _attach_owners(
            source_findings + ci_findings + iac_findings + embedded_key_findings
            + protocol_findings + dependency_findings + tls_group_findings
            + static_rsa_findings + ssh_kex_findings + weak_key_findings
            + ike_proposal_findings,
            _read_codeowners(owners_file, codeowners[owners_file]))
    # Row 521: certificate, configuration and embedded-key rows had no `in_test_code`, and the
    # count read a missing flag as other code. Every row with a path says it, by the same rule.
    for row in (source_findings + ci_findings + iac_findings + embedded_key_findings
                + protocol_findings + dependency_findings + tls_group_findings
                + static_rsa_findings + ssh_kex_findings + weak_key_findings):
        if isinstance(row.get("path"), str) and "in_test_code" not in row:
            row["in_test_code"] = in_test_code(row["path"])
    # Row 787: Rust says it in the file, by an attribute, where the path says nothing.
    rust_tests.RustTests(repo_path, files_read).mark(
        source_findings + ci_findings + iac_findings + embedded_key_findings + protocol_findings
        + dependency_findings + tls_group_findings + static_rsa_findings + ssh_kex_findings
        + ike_proposal_findings + weak_key_findings + cipher_suite_findings + oids_not_known)
    # Row 1019: a word in a list, a description or a name is not a use.
    _mark_not_a_use(repo_path, source_findings + iac_findings, files_read, skipped_files, undecoded)
    narrowed.numbers(source_findings + iac_findings, lambda rel: _read_lines(repo_path / rel))
    _join_pins(source_findings + iac_findings, pins)
    _split_named_values(source_findings)  # row 794
    _split_named_values(iac_findings)
    _tag_parameter_sets(source_findings + iac_findings)
    _acme_key_sizes(source_findings + iac_findings)
    _tag_curves(source_findings + iac_findings)
    _tag_named_in_a_path(source_findings + iac_findings)
    _join_fips(source_findings + iac_findings, fips_findings)
    hybrids = [{"path": p, "line": n, "name": name,
                "halves": [list(h) for h in (HYBRIDS[name.lower()][1] if name.lower() in HYBRIDS
                                             else registry_hybrid(name))]}  # row 548
               for p, n, name in hybrid_names]
    _link_kms_keys(hybrids, kms_refs)
    return {
        "files_scanned": files_scanned,
        "files_read": sorted(files_read),
        # The CODEOWNERS file the owners on the evidence come from, or None.
        # Row 816: the files read as templates; absent where the tree has none.
        **({"templates": {"meaning": SAMPLES_MEANING, "count": len(reading["samples"]),
                          "files": sorted(reading["samples"], key=lambda s: s["path"])}}
           if reading["samples"] else {}),
        "codeowners": ({"path": owners_file,
                        "meaning": "owners on evidence items are this file's last matching "
                                   "line for the item's path: an assumption, not a fact"}
                       if owners_file else None),
        # Directories that could not be entered or listed; their files are unknown.
        "unreadable_directories": sorted(set(unreadable_dirs)),
        # Seen, not followed. Where the target sits is stated; the target path
        # itself is only given when it is inside the scanned directory, because
        # printing an outside path leaks the same thing reading it would.
        "symlinks_not_followed": sorted(symlinks, key=lambda entry: entry["path"]),
        # One value standing for everything above: the files read and their content,
        # the files not read and their size, and the entries skipped with the reason.
        # Two runs with the same digest read the same corpus, whatever it is called
        # and wherever it sits.
        "corpus_digest": "sha256:" + hashlib.sha256(
            "\n".join(sorted(content_parts)).encode("utf-8", "surrogatepass")).hexdigest(),
        # Row 749: the same, with each file read taken by its digest with CRLF folded to LF
        # (file_digests_lf, row 429): one tree checked out with CRLF on Windows and LF here.
        # Equal to corpus_digest where no file read holds a CRLF.
        "corpus_digest_crlf_as_lf": "sha256:" + hashlib.sha256("\n".join(sorted(
            _folded_part(part, file_digests, file_digests_lf) for part in content_parts
        )).encode("utf-8", "surrogatepass")).hexdigest(),
        # Files found under the path, excluding the vendored and build directories in
        # EXCLUDED_DIRS. present = scanned + unreadable + skipped, always.
        "files_present": files_present,
        "files_present_by_extension": present_kinds,
        # Not read because this tool does not claim the file type, counted by
        # extension. Not a gap in the scan -- a boundary of it, stated rather than
        # left for the reader to assume away.
        "files_left_out": left_out,
        # Present, not read, because the owner's `.qrp.toml` excluded them.
        "files_excluded_by_config": sorted(excluded_by_config),
        "suppression_markers": markers,
        # The same files by name. A count alone is not an accounting: a reader
        # given only "379 by extension" cannot ask about any one of them.
        "files_skipped": sorted(skipped_files),
        "files_skipped_by_type": dict(
            sorted(skipped_kinds.items(), key=lambda kv: kv[1], reverse=True)
        ),
        # Attempted and NOT read. files_scanned counts only files actually read, so
        # "0 findings" can be checked against a denominator instead of trusted.
        "unreadable_files": unreadable,
        "claimed_but_not_decoded": undecoded,
        "material_not_parsed": material_problems,
        # Read, recognised as a report about cryptography, and not matched (row 144).
        "report_documents": reports,
        "report_declarations": declarations,
        # Hybrids named on a line, with their halves; the CBOM keeps those a half of
        # which is in the inventory at that line.
        "file_digests": file_digests,
        "file_digests_lf": file_digests_lf,
        "hybrid_names": hybrids,
        "protocol_findings": protocol_findings,
        "dependency_findings": dependency_findings,
        "tls_group_findings": tls_group_findings,
        "static_rsa_kex_findings": static_rsa_findings,
        "cipher_suite_findings": cipher_suite_findings,
        "oids_not_known": oids_not_known,
        "library_support_findings": library_support(pinned_images, hybrid_places, files_read),
        "ssh_kex_findings": ssh_kex_findings,
        "ike_proposal_findings": ike_proposal_findings,
        "weak_key_findings": weak_key_findings,
        # The bound of that check, said where it ran even when it found nothing (row 154).
        "weak_key_check": ({
            "ec_public_keys_checked": len(ec_points_checked),
            "files": sorted(set(ec_points_checked)),
            "bound": SMALL_SCALAR_BOUND,
            "statement": (f"each EC public key read was compared with k*G for every k <= "
                          f"{SMALL_SCALAR_BOUND} (checked up to {SMALL_SCALAR_BOUND}); a "
                          f"private scalar above {SMALL_SCALAR_BOUND} is not found by this "
                          f"check"),
        } if ec_points_checked else None),
        "fips_provider_findings": fips_findings,
        "runtime_choices": runtime_choices_found,
        # Files removed by EXCLUDED_DIRS before files_present counted anything,
        # by the directory name that removed them. Counted so the denominator
        # can state what it left out instead of leaving it in the source.
        "files_excluded_by_dir": dict(
            sorted(excluded_dir_counts.items(), key=lambda kv: kv[1], reverse=True)
        ),
        "files_excluded_by_dir_path": excluded_dir_paths,
        "source_code_findings": source_findings,
        "ci_pipeline_findings": ci_findings,
        "iac_findings": iac_findings,
        "embedded_key_findings": embedded_key_findings,
        # A family named only in comments is not a family the code uses. It stays
        # in the evidence, marked as a comment, because a comment saying "we must
        # drop ECDSA" is worth reading -- but it does not put ECDSA in the
        # inventory or make the verdict quantum-vulnerable. Measured: the nearest
        # rival strips comments before matching, and this scanner's precision on
        # an independent corpus was 0.542 against its 0.93.
        "detected_algorithms": sorted(_families_in_use(source_findings + iac_findings)),
        # Named, and named apart: what the repository talks about or forbids but
        # does not do. A comment and a ban are different facts and both belong
        # here rather than in the inventory.
        # Test code, counted apart and never dropped. The rule is a path convention,
        # so it travels with the numbers it produced -- a reader who disagrees with the
        # rule can see exactly what it caught. Measured on certbot: 33 of 42
        # scanner-vs-classifier disagreements sat here, and no external corpus can
        # settle whether a fixture is an asset, because both are pure fixtures.
        "test_code": {
            "rule": TEST_PATH_RULE,
            "meaning": "whether the finding sits in test code; named, not excluded",
            "findings_in_test_code": sum(
                1 for f in source_findings + iac_findings if f.get("in_test_code")),
            "findings_in_other_code": sum(
                1 for f in source_findings + iac_findings if not f.get("in_test_code")),
        },
        "named_but_not_used": sorted(
            _families_named(source_findings + iac_findings)
            - _families_in_use(source_findings + iac_findings)),
        "named_but_not_used_lines": named_but_not_used_lines(source_findings + iac_findings),
        # The smallest size seen for a family, so a weak key anywhere is visible. A
        # size is a property of the key, not of the name, and without it every RSA
        # reads the same whether it is 1024 or 4096 bits.
        #
        # Measured over usable evidence only, the same filter the inventory uses.
        # An external retest of 0.11.0 found a file whose comment mentioned an old
        # 1024-bit example above a real 4096-bit key: the family was correctly kept
        # out of the comment's reach and the size was not, so the scan reported a
        # weak key that did not exist. Evidence excluded from the finding cannot be
        # allowed back in to grade it.
        "algorithm_key_sizes": {
            alg: min(sizes)
            for alg, sizes in _sizes_by_algorithm(
                [f for f in source_findings + iac_findings
                 if f.get("evidence_kind") not in {"comment", "ban"}]).items()
        },
        # Every size seen, not only the smallest. The minimum above answers "is
        # anything weak here"; this answers "which sizes are in use", and they are
        # different questions. The second one became the operational one when
        # RSA-896 was factored on a data-centre fleet: an auditor asking where
        # RSA-1024 still runs cannot be answered by a figure that reports the
        # minimum, nor by a family name with no size at all.
        #
        # Same filter as above, for the same reason: a size that was excluded from
        # the finding cannot come back in to describe it.
        "algorithm_key_sizes_observed": {
            alg: sorted(set(sizes))
            for alg, sizes in _sizes_by_algorithm(
                [f for f in source_findings + iac_findings
                 if f.get("evidence_kind") not in {"comment", "ban"}]).items()
        },
    }


# The end of the rules (see _warm.start_regex above).
_warm.stop_regex()
_warm.save()
