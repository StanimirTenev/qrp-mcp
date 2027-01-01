"""Wire the repo detectors into the classifier: directory in, findings out."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from . import (__version__, adaptive, assets, aws_tls, baseline as baseline_mod, certificates,
               confidence, config, coverage, declared, detectors, dnssec, engine, ike, opcua, operations,
               preproc,
               profiles, randomness, reached, remediation, suppression, symuse)
from .classifier import (_OID_FAMILIES, SIZED_FAMILIES, FingerprintRequest, classical_status, classify_algorithm,
                         fingerprint, known_algorithms, summarize)
from . import (agreed, handed, headline, inherited, literals, lowered, narrowed, notuse, offers, pathname, proven, rust_tests, unnamed, unrun,
               tlsservers, unseen)


def _version() -> str:
    """The version that did the reading: the running code's own `__version__`.

    Until 0.36.0 this read "0.36.0 (installed: 0.33.0)" whenever the distribution
    metadata disagreed (ZA-OPRAVYANE row 148). The 0.33.0 was written once by an
    editable install and never refreshed, so it described no code that ran; the
    disagreement is now said beside the version, in `_installed_distribution`.
    """
    return __version__


def _installed_distribution() -> dict[str, Any] | None:
    """What the installed distribution's metadata says, only where it disagrees with
    the code that is running. None when they agree or when nothing is installed."""
    try:
        installed = _pkg_version("qrp-mcp")
    except PackageNotFoundError:
        return None
    if installed == __version__:
        return None
    return {
        "version": installed,
        "matches_running_code": False,
        "meaning": (f"the code that ran is {__version__} (see source_commit); the "
                    f"installed distribution's metadata says {installed}. An editable "
                    f"install writes that metadata once, at install time, so it lags the "
                    f"source; a different package on the path would also show here"),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# `settings` not given: read `<root>/.qrp.toml` if there is one.
DISCOVER = object()


def _row_key_size_status(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Row 776(1): each row with a key size of a sized family says its own status, and `weak_key`
    where it is below the minimum; the family's finding merges every size it saw."""
    for row in rows:
        size = row.get("key_size")
        if isinstance(size, int) and row.get("algorithm") in SIZED_FAMILIES:
            status = classical_status(row["algorithm"], size)
            if status:
                row["key_size_status"] = status["status"]
                if status["status"] in ("disallowed", "broken_in_public"):
                    row["weak_key"] = True
    return rows


def _instrument_inputs() -> dict[str, Any]:
    """What coverage.instrument is built from: this version and the rules it carries. One
    place, so the block says the same whichever engine read the tree (engine.py)."""
    return dict(
        tool_version=_version(),
        installed_distribution=_installed_distribution(),
        ruleset={
            "algorithm_patterns": len(detectors.ALGORITHM_PATTERNS),
            "iac_algorithm_patterns": len(detectors.IAC_ALGORITHM_PATTERNS),
            "signing_command_patterns": len(detectors.SIGNING_COMMAND_PATTERNS),
            # Rules that are not line patterns and were missing from this count: the
            # object identifiers resolved inside certificates and the PEM labels that
            # name an algorithm on their own.
            "certificate_oid_names": len(_OID_FAMILIES),
            "pem_labels": len(certificates._LABEL_ALGORITHMS),
            "cipher_suite_components": len(detectors._SUITE_COMPONENT),
            "openssl3_fetch_names": len(detectors._FETCH_NAME_FAMILY),
            "jca_names": len(detectors._JCA_NAME_FAMILY),
            "tls_group_names": len(assets.CLASSICAL_GROUPS),
            # Names that stand for several algorithms at once, each from its own table.
            "opcua_security_policies": len(opcua.POLICIES),
            "aws_tls_policies": len(aws_tls.POLICIES),
            "ike_fragmentation_products": len(ike.PRODUCTS),
            "dnssec_algorithm_numbers": len(dnssec.ALGORITHMS),
        },
        claimed_types={
            "source": sorted(detectors.SOURCE_EXTENSIONS),
            "iac": sorted(detectors.IAC_EXTENSIONS),
            "config": sorted(detectors.CONFIG_EXTENSIONS),
            "config_filenames": sorted(detectors.CONFIG_FILENAMES),
            "config_filename_pattern": [detectors.CONFIG_FILENAME_PATTERN.pattern,
                                        detectors.DOTNET_CONFIG_NAME.pattern,
                                        dnssec.ZONE_FILE_NAME.pattern,
                                        dnssec.KEY_FILE_NAME.pattern],
            # A `.db` is read only when it starts like a DNS zone file (row 340).
            "config_when_a_zone_file": [".db"],
            "config_extensionless_in_directories": sorted(detectors.CONFIG_DIRECTORIES),
            # Row 634: under a crypto-policies directory only.
            "config_crypto_policies": ["crypto-policies/config", "crypto-policies/**/*.pol",
                                       "crypto-policies/**/*.pmod",
                                       "crypto-policies/back-ends/*.config",
                                       "crypto-policies/local.d/*.config"],
            # Read for owners only (ZA-OPRAVYANE row 94), never matched for algorithms.
            "codeowners": list(detectors.CODEOWNERS_LOCATIONS),
            "ci_filenames": sorted(detectors.CI_CONFIG_FILENAMES),
            # Read as bytes rather than lines, and missing from this list while the
            # scan was reporting findings from them.
            "certificate": sorted(certificates.CERTIFICATE_EXTENSIONS | {".snk"}
                                  | detectors.openpgp.KEY_EXTENSIONS
                                  | detectors.VBOOT_KEY_EXTENSIONS),
            # Row 507: a public key written as a byte array (MCUboot's `*_pub_key-rs.txt`).
            "key_byte_array_filename_pattern": [detectors.BYTE_ARRAY_KEY_NAME.pattern],
            "openpgp_key_filenames": ["KEYS"],
            # Apple property lists, XML or binary (row 306).
            "plist": [".plist"],
            # Read only when the file names an OPC UA SecurityPolicy URI; otherwise
            # counted under type_not_claimed like any other unclaimed file.
            "config_when_naming_opcua_security_policy": sorted(opcua.SNIFF_EXTENSIONS),
            # Read by the scan and missing here until a CAP-1 examiner counted 44 such
            # files in certbot as examined outside the declared types (13.10.2026).
            "yaml": [".yaml", ".yml"],
            "manifest": sorted(set(assets._NUGET_SUFFIXES) | set(assets._SUFFIX_ECOSYSTEMS)
                               | {".gradle.kts"}),
            "manifest_filenames": sorted(set(assets.MANIFEST_FILENAMES) | assets._NUGET_FILENAMES
                                         | set(assets._RESOLVED_NAMES)),
            # Read as the file they render (kragg-3); a template rendering documentation
            # (detectors.TEMPLATE_DOCUMENTS: .md, .rst, ...) is not claimed.
            "jinja_template": list(detectors.TEMPLATE_SUFFIXES),
            # A file no type claims is still read when its first bytes are a key.
            "any_type_beginning_with_key_material": ["*"],
        },
        excluded_dirs=[detectors.VENDOR_RULE if d == "vendor" else d
                       for d in detectors.EXCLUDED_DIRS],
    )


_KEPT_BYTES = 32_000_000


def _kept_lines(repo_path: Path) -> Callable[[str], list[str] | None]:
    """A file's lines, kept for the next reader while all that is kept is small."""
    kept: dict[str, list[str] | None] = {}
    size = 0

    def lines_of(rel: str) -> list[str] | None:
        nonlocal size
        if rel not in kept:
            try:
                lines = detectors._read_lines(repo_path / rel)
            except Exception:       # a file that could not be decoded: named by the reading, and no reason to stop here
                lines = None
            size += sum(map(len, lines or ()))
            if size > _KEPT_BYTES:
                kept.clear()
                size = 0
                return lines
            kept[rel] = lines
        return kept[rel]
    return lines_of


def scan_directory(path: str | Path, exclude: Path | list[Path] | None = None,
                   profile: str = "nist", *, settings: Any = DISCOVER,
                   baseline: str | Path | None = None,
                   use_baseline: bool = True, rust: bool = False,
                   symmetric: bool = False) -> dict[str, Any]:
    """Scan a directory for classical crypto usage and classify what was found.

    Everything runs locally: no network calls, no data leaves the machine.

    `settings` is a loaded `config.load(...)` (or None for none); left out, the tree's own
    `.qrp.toml` is read, so the MCP tools and the command line apply the same file. Its
    excludes and baseline apply here; profile and level are the caller's to read.
    `baseline` names a baseline file (the config's when not given); `use_baseline=False`
    applies none, for the run that writes a fresh one.
    `rust=True` lets the Rust core read the tree where it implements the run (engine.py); the
    result is the same, and `coverage.instrument.engine` says which engine ran.
    `symmetric=True` adds the `symmetric` section (symuse.py).
    """
    if profile not in profiles.names():
        raise ValueError(f"unknown profile {profile!r}; known: {', '.join(profiles.names())}")
    repo_path = Path(path).expanduser().resolve()
    if not repo_path.is_dir():
        raise NotADirectoryError(f"not a directory: {repo_path}")
    if settings is DISCOVER:
        settings = config.load(repo_path)
    values = (settings or {}).get("values", {})
    baseline_file = (baseline or values.get("baseline")) if use_baseline else None
    baseline_doc = baseline_mod.read(baseline_file) if baseline_file else None
    # Files this run reads for itself are not part of what it reads: the result, the config
    # and the baseline. Each is left out and named in files_left_out.
    left_out = [] if exclude is None else exclude if isinstance(exclude, list) else [exclude]
    left_out = [*left_out, *([settings["file"]] if settings else []),
                *([Path(values["baseline"])] if values.get("baseline") else []),
                *([Path(baseline)] if baseline else [])]
    fallback = None
    if rust:
        try:
            result = engine.rust_scan(repo_path, profile, settings, baseline_doc, left_out, symmetric)
        except engine.CoreFailed as failed:
            fallback = failed.record
        else:
            if result is not None:
                return result

    # The checkout's commit and state, asked now: its `git status` runs beside the reading
    # instead of after it (release 3c).
    corpus_pin = coverage.start_git_pin(repo_path)
    started_at, clock = _now(), time.monotonic()
    # Passed only when there is one, so every existing caller -- and every test
    # that substitutes this function -- keeps the one-argument shape it had.
    if values.get("exclude"):
        scan_result = detectors.scan_repo(repo_path, left_out or None, values["exclude"])
    elif left_out:
        scan_result = detectors.scan_repo(repo_path, left_out)
    else:
        scan_result = detectors.scan_repo(repo_path)
    seconds, finished_at = time.monotonic() - clock, _now()
    _upstream_verification_across_includes(scan_result, repo_path)
    roles = _read_roles(scan_result)
    roles_outside = _read_roles(scan_result, tests=False)        # before a label moves a row to another line, as in Rust
    _mark_unread_sizes(scan_result)
    _read_order(scan_result)
    _mark_standalone_pqc(scan_result)
    # Row 910: the preprocessor state of each row in a C or C++ file (preproc.py).
    preproc.mark(repo_path, scan_result)

    # Detected algorithms are passed as explicit algorithms so each one is classified.
    # (The gateway's ingest contract routes them through package_metadata instead, which
    # deliberately leaves them unclassified for server-side correlation -- not useful here.)
    # A family whose key size was read on the line travels with it, so the classifier
    # can call a 1024-bit RSA weak instead of reporting every RSA the same way.
    sizes = scan_result.get("algorithm_key_sizes", {})
    named = [f"{alg}-{sizes[alg]}" if alg in sizes else alg
             for alg in scan_result["detected_algorithms"]]

    request = FingerprintRequest(
        # A filesystem root has no name ("/" or "D:\\"); the model requires one.
        asset_name=detectors.display_path(repo_path.name or str(repo_path)),
        algorithms=named,
        crypto_evidence={"repo_scan": scan_result},
    )
    response = fingerprint(request)
    # The modules named for each family, from the lines that use it. Absent where
    # none was named: an empty list would read as "checked, none", which it is not.
    providers: dict[str, set[str]] = {}
    # The version pinned for a provider, and where OpenSSL's FIPS provider is activated,
    # by family: what the evidence items carry, said once on the finding.
    pins: dict[str, dict[str, set[str]]] = {}
    fips: dict[str, set[str]] = {}
    # Row 670: the parameter sets the rows read, by family, said on the finding as providers are.
    parameter_sets: dict[str, set[str]] = {}
    for item in scan_result["source_code_findings"] + scan_result["iac_findings"]:
        if item.get("provider"):
            providers.setdefault(item["algorithm"], set()).add(item["provider"])
        if item.get("parameter_set") and item.get("evidence_kind") not in ("comment", "ban"):
            parameter_sets.setdefault(item["algorithm"], set()).add(str(item["parameter_set"]))
        if item.get("provider_pin"):
            pin = item["provider_pin"]
            pins.setdefault(item["algorithm"], {}).setdefault(item["provider"], set()).add(
                f"{pin['version']} ({pin['pinned_in']})")
        if item.get("fips_provider_configured_in"):
            fips.setdefault(item["algorithm"], set()).update(item["fips_provider_configured_in"])
    detected_by_name = dict(zip(named, scan_result["detected_algorithms"]))
    # What the evidence says about a finding that the finding alone does not: a TLS
    # place the pinned image cannot negotiate. Joined here, where the evidence is, and
    # the summary counted again with it.
    notes, set_aside, protected = _what_the_evidence_adds(scan_result, response.findings,
                                                          detected_by_name)
    # Row 183: present, and compiled only under a build switch nothing in the tree turns on.
    for family, said in _build_gates(repo_path, scan_result, response.findings).items():
        notes.setdefault(family, {})["not_enabled"] = said
        set_aside.add(family)
    # Row 910: a post-quantum family none of whose rows is active in the preprocessor stays a
    # finding, with its rows' states, and is not counted towards readiness. Every family with a
    # row that is not active says how many of each.
    for family, (counts, counted) in _build_states(scan_result, response.findings,
                                                   detected_by_name).items():
        notes.setdefault(family, {})["build_states"] = counts
        if not counted:
            notes[family]["not_built_by_default"] = (
                f"{family} is named only on lines the build leaves out or builds only under a "
                f"condition nothing in the tree sets ({counts['conditional']} conditional, "
                f"{counts['off']} off: `#undef`, `#define … 0`, `#if 0`, `#ifdef X` with X unset, "
                f"a Kconfig option with `default n` or no default, a CMake `if()` on such an "
                f"option): not counted towards post-quantum readiness. Each row says its "
                f"`build_state` and `build_gate`.")
            set_aside.add(family)
    # Row 960: a PKCS#11 constant's definition offers its mechanism, whatever the family.
    preproc.mark_pkcs11_constants(repo_path, scan_result)
    # Batch 0.59.0 K1 part 2 (rows 851, 852, 892): available is not ready. A post-quantum family
    # whose every active row only offers it -- a constant, a C declaration at file scope or a
    # function's header line, a parameter set the standard does not have -- stays a finding,
    # says so, and is not counted towards readiness.
    for family, shapes in _offered_only(repo_path, scan_result, response.findings,
                                        detected_by_name, set_aside).items():
        notes.setdefault(family, {})["available_not_ready"] = (
            f"{family} is only offered on the active lines the scan read ("
            + ", ".join(f"{n} {shape}" for shape, n in sorted(shapes.items()))
            + "): available, not used, so not counted towards post-quantum readiness. Each such "
              "row says `offered`.")
        set_aside.add(family)
    # Row 182: the classical status of the smallest size read, with its source; row 185:
    # where ML-KEM stands in a configured order, or that it was seen in code only.
    sizes_read = scan_result.get("algorithm_key_sizes", {})
    for f in response.findings:
        name = detected_by_name.get(f.raw_value)
        status = classical_status(f.algorithm_family, sizes_read.get(name))
        if status and f.classification == "classical_vulnerable":
            notes.setdefault(f.algorithm_family, {})["classical_status"] = status
        if f.algorithm_family == "ML-KEM":
            notes.setdefault(f.algorithm_family, {})["negotiation"] = _negotiation(
                scan_result, name)
    # A family whose only use is identifier rows (release 3b/3e: `generate_rsa_keys`,
    # `RSAUtil`) stays a finding and says so, and is not counted: identifier rows are low
    # and never move the headline or by_role (rel3-rules; 20 of the 30 rows rel3e's mini
    # hold-out added were such names, none strong enough to decide anything).
    by_name_only = _identifier_only(scan_result)
    for f in response.findings:
        if detected_by_name.get(f.raw_value) in by_name_only:
            notes.setdefault(f.algorithm_family, {})["identifier_only"] = True
            # Row 463, decided 15.11.2026: a post-quantum family read from names alone does
            # not carry `pqc_ready` / `pqc_pre_standard` -- a CBOM consumer reads the
            # classification, not a side property. What it would be if used stays beside it.
            # A classical family keeps its class: a name over-reports a risk, never readiness.
            if f.classification in ("pqc_ready", "pqc_pre_standard"):
                notes[f.algorithm_family].update({
                    "classification": "identifier_only",
                    "classification_if_used": f.classification,
                    "reason": (f"{f.algorithm_family} is named only in identifiers this scan "
                               f"read as names, not uses (`mlkem_key`, `kyber_exchange`): "
                               f"not counted as post-quantum. Were it used, it would be "
                               f"{f.classification}. {f.reason}")})
    # Row 690: a post-quantum family whose every row is, in Python, an import or a type
    # annotation and no call (certbot's `Union[..., MLDSA44PublicKey, ...]`) is set aside from
    # the readiness headline and by_role, and says so. A classical family keeps its count.
    for family in _python_named_only(repo_path, scan_result):
        for f in response.findings:
            if (detected_by_name.get(f.raw_value) == family
                    and f.classification in ("pqc_ready", "pqc_pre_standard")):
                notes.setdefault(f.algorithm_family, {})["named_without_a_call"] = (
                    f"{f.algorithm_family} is named only in Python import statements and type "
                    f"annotations, with no call anywhere in the tree: not counted towards "
                    f"post-quantum readiness.")
                set_aside.add(f.algorithm_family)
    # Row 594, the owner's decision of 25.11.2026: a family whose every row is a decode that a
    # verification follows (`verified_after`) stays a finding, low, and is not counted -- neither
    # weak_count nor the high severity of an unverified token moves for it.
    verified_later = {name for name, items in _in_use(scan_result).items()
                      if all(i.get("verified_after") for i in items)}
    for f in response.findings:
        if detected_by_name.get(f.raw_value) in verified_later:
            f.severity = "low"
            notes.setdefault(f.algorithm_family, {})["verified_after_only"] = True
    coverage_block = coverage.build(
        repo_path=repo_path,
        scan_result=scan_result,
        started_at=started_at,
        finished_at=finished_at,
        seconds=seconds,
        corpus_pin=corpus_pin,
        **_instrument_inputs(),
    )
    if fallback:
        coverage_block["instrument"]["engine_fallback"] = fallback

    result = {
        "target": detectors.display_path(str(repo_path)),
        # One sentence for whoever signs the report rather than runs the tool.
        # The block below is the evidence for it.
        "verdict": coverage.verdict_line(coverage_block),
        # What was in scope, what was read, what was not and why, and what did the
        # reading. Emitted on every scan: a coverage figure without its conditions
        # is not comparable to another coverage figure.
        "coverage": coverage_block,
        "files_scanned": scan_result["files_scanned"],
        "files_present": scan_result["files_present"],
        # Named, not silently dropped: the one file a run is told to leave out is
        # its own output, and a scan that quietly omits a file is the defect this
        # tool spends its time finding in others.
        "files_left_out": scan_result.get("files_left_out", []),
        "files_skipped_by_type": scan_result["files_skipped_by_type"],
        # By name, beside the counts: what `prove_closure` needs to tell a fix from a
        # deleted file. Outside `coverage`, so it does not travel into the CBOM.
        "files_read": scan_result.get("files_read"),
        # Row 816: the files read as a template of the file that runs; absent where there is none.
        **({"templates": scan_result["templates"]} if scan_result.get("templates") else {}),
        # Test code is counted apart and never dropped: the rule travels with the
        # numbers it produced. Three outputs leave this tool and a field added to one
        # of them reaches nobody -- that cost a whole report on 2026-09-21.
        #
        # ⚠️ `counted: false` rather than two zeros when the result did not come from
        # `scan_repo`. A zero nobody counted is the same defect as a coverage figure
        # with no denominator: "none here" and "not measured" are different facts and
        # this tool exists to keep them apart.
        "test_code": scan_result.get("test_code", {
            "rule": detectors.TEST_PATH_RULE,
            "meaning": "whether the finding sits in test code; named, not excluded",
            "counted": False,
        }),
        # Where the tree configures TLS, and that a terminator outside it may negotiate
        # otherwise. None when nothing here configures TLS. Outside `coverage`, so it
        # does not travel into the CBOM.
        "tls_termination": assets.tls_termination(scan_result),
        # Where the owners on evidence items come from: a CODEOWNERS file, read as an
        # assumption about who owns a path. None when the tree has none.
        "codeowners": scan_result.get("codeowners"),
        # How far the recoverable-key check looks (evidence.weak_keys): k <= 256, said where
        # it ran, found or not (ZA-OPRAVYANE row 154). None when no EC public key was read.
        "weak_key_check": scan_result.get("weak_key_check"),
        "named_but_not_used": scan_result["named_but_not_used"],
        # Row 473: each line of those families, and of the identifier-only ones, with the rule
        # that closed it (removal list, ban list, switch off, comment, identifier).
        "named_but_not_used_lines": scan_result.get("named_but_not_used_lines", []),
        "unreadable_files": scan_result["unreadable_files"],
        "symlinks_not_followed": scan_result["symlinks_not_followed"],
        "claimed_but_not_decoded": scan_result["claimed_but_not_decoded"],
        "unreadable_directories": scan_result["unreadable_directories"],
        "detected_algorithms": scan_result["detected_algorithms"],
        # The smallest key size read for a family, where a line named one. A number
        # nobody can see is a number nobody can check.
        "algorithm_key_sizes": scan_result.get("algorithm_key_sizes", {}),
        "algorithm_key_sizes_observed": scan_result.get("algorithm_key_sizes_observed", {}),
        # A replacement travels with the finding it is for, and only where one is due;
        # a suggestion, never an action.
        "findings": [{**_with_providers(_with_replacement(f.model_dump(), roles, profile),
                                        providers, detected_by_name, pins, fips,
                                        parameter_sets),
                      **notes.get(f.algorithm_family, {})}
                     for f in response.findings],
        # Whose rules the replacements follow; NIST unless asked.
        "replacement_profile": profile,
        "summary": None,            # counted below, once every row says whether it is a use
        "evidence": {
            "source_code": _row_key_size_status(scan_result["source_code_findings"]),
            "ci_pipeline": scan_result["ci_pipeline_findings"],
            "iac": scan_result["iac_findings"],
            "embedded_keys": scan_result["embedded_key_findings"],
            # Assets with no algorithm of their own. Kept apart from the
            # findings above so that nothing downstream reads a protocol
            # version or an installed library as an observed algorithm.
            "protocols": scan_result["protocol_findings"],
            "dependencies": scan_result["dependency_findings"],
            # A classical group offered as a group of its own in a TLS group setting.
            # No excerpt: its identity is file, setting and group, so `closure` can
            # tell a removed fallback from an edited line.
            "tls_groups": scan_result.get("tls_group_findings", []),
            # The same for SSH, in a KexAlgorithms list. Apart from tls_groups: an
            # sshd_config is not a TLS configuration.
            "ssh_kex": scan_result.get("ssh_kex_findings", []),
            # The same for IKE (row 522): a strongSwan proposal that can be negotiated with a
            # classical key exchange alone.
            "ike_proposals": scan_result.get("ike_proposal_findings", []),
            # RSA key exchange (static RSA) enabled by a cipher-suite setting: AES256-SHA
            # names no key exchange and is TLS_RSA_WITH_AES_256_CBC_SHA.
            "static_rsa_kex": scan_result.get("static_rsa_kex_findings", []),
            # A TLS server image pinned in the tree beside the hybrid groups the tree
            # configures: whether that image's library can negotiate them, where known.
            "library_support": scan_result.get("library_support_findings", []),
            # An EC public key equal to k*G for a small k: the private key is recoverable
            # from it. Checked on the keys and certificates the scan opens as bytes.
            "weak_keys": scan_result.get("weak_key_findings", []),
            # OpenSSL's FIPS provider brought in by an openssl.cnf: activated in
            # configuration, never "validated".
            "fips_provider": scan_result.get("fips_provider_findings", []),
        },
        # Row 1031: how many of those rows are a use, a mention or not established, and why.
        "use_counts": None,
        # Hybrids named on a line with their two halves, for the CBOM's hybrid components
        # and their `dependencies`. Outside `evidence`: the halves are already there, and
        # counting the hybrid again would count one line twice.
        "hybrid_names": scan_result.get("hybrid_names", []),
        # Each cipher-suite setting's suites by name, IANA where OpenSSL's table gives it
        # (rows 465, 475), for the CBOM's protocolProperties.cipherSuites. Outside `evidence`
        # for the same reason: the families of each suite are already there.
        "cipher_suites": scan_result.get("cipher_suite_findings", []),
        # Row 477: an OID under 1.3.6.1.5.5.7.6 or 2.16.840.1.101.3.4.3 that this version has
        # no entry for, said rather than passed over: what it names is not read.
        "oids_not_known": scan_result.get("oids_not_known", []),
        # The SHA-256 of every file the evidence cites, as it was read (release A): what
        # lets a third party re-locate a finding and tell a moved line from another file.
        "evidence_file_sha256": _cited_digests(scan_result),
        # The same files, hashed with every CRLF folded to LF (row 429): equal for one commit
        # checked out on Windows and on Linux, which the raw digest above is not. The raw one
        # stays the integrity of the bytes that were read.
        "evidence_file_sha256_crlf_as_lf": _cited_digests(scan_result, "file_digests_lf"),
    }

    # Row 1031: use or mention, one decision for every row (`use`, `use_reason`); it moves no count.
    components_too = [p for p in scan_result.get("files_skipped") or []
                      if pathname.suffix(p).lower() in (".vue", ".svelte", ".astro")]
    lines_of = _kept_lines(repo_path)
    labelled = (result.get("files_read") or []) + components_too
    functions = notuse.functions_of(labelled, lines_of)
    result["use_counts"] = notuse.label(result["evidence"], labelled, lines_of, functions)
    # A name handed to a documented operation, then the net: a family only imported, defined or passed on
    # in a file, its consumer not seen.
    handed.label(result["evidence"], lines_of)
    inherited.label(result["evidence"], result.get("files_read") or [], lines_of)
    agreed.label(result["evidence"], lines_of)
    offered, where = offers.label(result["evidence"], result.get("files_read") or [], lines_of)      # W17: a list of defaults
    unseen.settle(result["evidence"], result["use_counts"], result.get("files_read") or [], lines_of)
    narrowed.label(result["evidence"], result["use_counts"], lines_of)      # a helper, a table, a stored name: no use
    proven.label(result["evidence"], result["use_counts"], lines_of, where) # W22: a public-key use is one whose operation was seen
    lowered.label(result["evidence"], result["use_counts"], lines_of)       # W26: 3DES beside DES, an empty structure, a command in a text
    unrun.label(result["evidence"], result["use_counts"], lines_of)         # W29: code that cannot run, a name bound again
    offered &= {str(r.get("algorithm")) for r in result["evidence"].get("source_code") or () if r.get("use") == "use"}
    if offered:
        unseen._count(result["evidence"], result["use_counts"])
        offers.is_ready_too({family_of_name for name, family_of_name in (
            (detected_by_name.get(f.raw_value), f.algorithm_family) for f in response.findings) if name in offered}, result["findings"], set_aside)
    # Before the suppression, so the inventory is the code as it is: a suppressed RSA is still RSA in
    # the code.
    family_of = {detected_by_name[f.raw_value]: f.algorithm_family for f in response.findings
                 if f.raw_value in detected_by_name}
    places = _places_by_use(result["evidence"], family_of)
    _count_uses(result, places)
    # W17: what the tree says without its test code, asked first.
    rest = _places_by_use(headline.rest(result["evidence"]), family_of)
    result["summary"] = _summary(scan_result, response.findings, places, (roles, roles_outside), detected_by_name, notes,
                                 set_aside, protected, by_name_only, verified_later,
                                 coverage_block, rest).model_dump()
    if result["summary"].get("test_code_set_aside") is None:
        result["summary"].pop("test_code_set_aside", None)
    _profile_parameter_sets(result, profile)
    # How sure the scan is of each occurrence, from what it read (release E); before the
    # suppression below, so a suppressed occurrence keeps its level.
    confidence.annotate(result["evidence"])
    held = suppression.apply(result["evidence"], scan_result.get("suppression_markers") or [],
                             family_of)
    result["suppressed"] = held
    coverage_block["suppressed"] = suppression.coverage_block(held)
    coverage_block["confidence"] = confidence.coverage_block(result["evidence"])
    if held["count"]:
        per_family: dict[str, int] = {}
        for items in held["evidence"].values():
            for item in items:
                name = family_of.get(item.get("algorithm"), item.get("algorithm"))
                per_family[name] = per_family.get(name, 0) + 1
        for finding in result["findings"]:
            if per_family.get(finding["algorithm_family"]):
                finding["suppressed_occurrences"] = per_family[finding["algorithm_family"]]
    if settings:
        coverage_block["config"] = config.coverage_block(settings)
    if baseline_doc is not None:
        result["baseline"] = baseline_mod.apply(result, baseline_doc, baseline_file)
        # Counted where the CBOM reads, as `suppressed` is; the rows and the file's path
        # stay in `baseline`, the path being this machine's.
        coverage_block["baseline"] = {k: result["baseline"][k] for k in
                                      ("meaning", "entries", "new", "baselined", "absent")}
    # Row 157: a declaration joined to the files that import it, and the packages declared
    # that the table does not know, named rather than left out.
    files_read = result.get("files_read") or []
    assets.join_imports(repo_path, files_read, result["evidence"]["dependencies"])
    # Row 554: the files read that import and call a Python module's cryptography.
    reached.annotate(repo_path, files_read, result["evidence"]["source_code"])
    result["dependencies_not_in_table"] = _declared_not_known(repo_path, files_read)
    # Row 974: files whose preprocessor/Kconfig/CMake state could not be read (preproc.mark);
    # their rows carry no build_state. Absent when every file was read.
    if scan_result.get("build_state_not_read"):
        result["build_state_not_read"] = scan_result["build_state_not_read"]
    # Rows 156, 176: where the algorithm is chosen outside the files read.
    places = scan_result.get("runtime_choices") or []
    result["chosen_outside_files"] = {
        "meaning": ("cryptographic settings whose value is read at run time -- from the "
                    "environment, a CI variable or a secrets store: the algorithm is not in "
                    "the files read, and no family is claimed for these lines -- except a "
                    "default written beside the read (`os.environ.get(NAME, \"RSA-PSS\")`): "
                    "its family is a finding, and the place says `default` and "
                    "`overridable: true`, since the environment can replace it. A place with "
                    "`kind: remote_signing` is a signature made by a KMS, Vault or an agent: "
                    "the key and its algorithm are there, not in the files (`key_location`). "
                    "A place with `kind: remote_timestamp` is an RFC 3161 time-stamp request: "
                    "the authority signs the token with its own key and algorithm "
                    "(`key_location: tsa`); `hash_choice` is the messageImprint hash the request "
                    "asks for, or the default of the library in use where none is written. "
                    "A place with `kind: go_setting` is a GODEBUG setting that switches the Go "
                    "standard library's cryptography (`tlsmlkem=0`, `fips140=only`) or a "
                    "GOFIPS140 build setting, written in go.mod, go.work, a //go:debug line or "
                    "an environment (`setting`, `value`); the GODEBUG the program runs with can "
                    "still replace it. A place with `kind: certificate_reference` is a certificate "
                    "an infrastructure file names by reference -- a Terraform variable, data "
                    "source or module, a CloudFormation parameter or import, a CDK fromArn, or an "
                    "ARN -- so the certificate, its key and their algorithms are in AWS "
                    "Certificate Manager or IAM (`key_location`), not in the files"),
        "count": len(places), "places": places}
    # Row 816: the sections below say what runs; a template is not among the files they read.
    files_read = result["files_read"]
    samples = {t["path"] for t in (scan_result.get("templates") or {}).get("files", ())}
    if samples:
        result["files_read"] = [p for p in files_read if p not in samples]
    _library_default_key_exchange(result, repo_path, lines_of)
    headline.go_default(result, lines_of)
    if because := agreed.say(result, result.get("files_read") or [], lines_of):
        _not_established(result["summary"], because)
    _authentication_not_read(result, repo_path)
    result["tls_listeners"] = _tls_listeners(result, repo_path)
    result["tls_client_groups"] = _tls_client_groups(result, repo_path)  # row 530
    result["trust_stores"] = _trust_stores(result, repo_path)
    _readiness_by_role(result)
    _unowned(result)
    result["layer_disagreements"] = _layer_disagreements(result)
    result["findings_fingerprint"] = findings_fingerprint(result)
    result["coverage_fingerprint"] = coverage_fingerprint(result["coverage"])
    _build_output(result, repo_path)  # row 780; after the fingerprint, which it does not move
    _tls13_off(result)                # row 772; the same
    # What this version was tested against, operation by operation (data/operations); after the
    # fingerprint and outside findings and evidence, so it can move neither.
    result["operation_closure"] = operations.closure_section()
    # Rows 531, 539: the random number generators the code calls, as context, for the same reason
    # outside findings and evidence and after the fingerprint.
    result["randomness"] = randomness.section(result, repo_path)
    result["files_read"] = files_read
    rust_tests.RustTests(repo_path, files_read or []).mark(      # row 787
        row for part in (result["randomness"] or {}).values() if isinstance(part, list)
        for row in part if isinstance(row, dict))
    if symmetric:       # after the fingerprint, outside findings and gates
        result["symmetric"] = symuse.section(files_read or [], detectors.text_reader(repo_path),
                                             (result["randomness"] or {}).get("calls") or [])
        rust_tests.RustTests(repo_path, files_read or []).mark(result["symmetric"]["places"])
        notuse.label_symmetric(result["symmetric"], labelled, lines_of, functions)
        narrowed.declarations(result["symmetric"], lines_of)
        lowered.label({"symmetric": result["symmetric"]["places"]}, result["symmetric"]["use_counts"], lines_of)
        unrun.label({"symmetric": result["symmetric"]["places"]}, result["symmetric"]["use_counts"], lines_of)
        notuse.settle_by_symmetric(result)
        coverage_block["claims"]["out_of_scope_by_design"] = {
            **coverage_block["claims"]["out_of_scope_by_design"], "what": [
                w for w in coverage_block["claims"]["out_of_scope_by_design"]["what"]
                if not w.startswith(("symmetric ciphers", "hashes and MACs", "key derivation"))]}
    # W25: the public-key operations whose algorithm no file names; the symmetric section says which hashes are a signature's.
    unnamed.say(result, _not_established)
    # Stage 3: the ecosystems used and how far the catalogue closes them, the angles that
    # contradict each other, the leads followed or not, and where to look first. Built here, after
    # the fingerprint and on the finished result, for the same reason: they can move nothing.
    adaptive.annotate(result, repo_path)
    if literals.take_gave_up():
        result["coverage"]["passes_not_finished"] = literals.GAVE_UP
        result["verdict"] += " " + literals.GAVE_UP
        result["coverage_fingerprint"] = coverage_fingerprint(result["coverage"])
    return result


# The TLS hybrid groups (detectors.HYBRIDS): what makes a group setting post-quantum.
_TLS_HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                      "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "curveSM2MLKEM768",
                      # Row 711: the registry's other ML-KEM hybrids (detectors.HYBRIDS).
                      "SecP256r1MLKEM512", "MLKEM512X25519", "MLKEM1024X448"}
LAYERS_GOVERN = ("the weaker value applies until the connection is measured on the wire: "
                 "which layer terminates the client's TLS, and what it negotiates, is not "
                 "stated by the files")


def _layer_disagreements(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Row 472: one repository configures TLS key exchange in two layers that disagree -- a
    terminator's group setting (nginx, HAProxy, Apache) offers a post-quantum hybrid and a load
    balancer's policy offers none, or the other way round. One open finding naming both, the
    weaker governing until measured, with the CODEOWNERS owner of the load balancer.

    No link between the two is claimed: this version does not read which listener, target group
    or upstream joins one to the other, and a shared port would join any two HTTPS services. So
    the finding is made at repository level and says the link is not established. Whatever a link
    could say, it never clears one. A layer in test code (detectors.in_test_code) is a fixture,
    not a layer of this repository's deployment, and is not compared."""
    in_use = {(i["path"], i["line"]) for i in result["evidence"]["source_code"]
              if i.get("evidence_kind") not in ("comment", "ban") and not i.get("in_test_code")}
    groups: dict[str, dict[str, Any]] = {}
    for h in result.get("hybrid_names") or []:
        if h["name"] in _TLS_HYBRID_GROUPS and (h["path"], h["line"]) in in_use:
            layer = groups.setdefault(h["path"], {"path": h["path"], "line": h["line"],
                                                  "setting": "TLS group setting", "value": [],
                                                  "post_quantum": True})
            layer["post_quantum"] = True
            layer["value"].append(h["name"])
    for g in result["evidence"].get("tls_groups") or []:
        if g.get("in_test_code"):
            continue
        layer = groups.setdefault(g["path"], {"path": g["path"], "line": g["line"],
                                              "setting": g.get("setting") or "TLS group setting",
                                              "value": [], "post_quantum": False})
        if g["group"] not in layer["value"]:
            layer["value"].append(g["group"])
    policies = [{"path": p["path"], "line": p["line"], "setting": "load balancer TLS policy",
                 "value": [p["policy"]], "post_quantum": bool(p["post_quantum"]),
                 "owners": p.get("owners"), "owners_source": p.get("owners_source")}
                for p in result["evidence"].get("protocols") or []
                if p.get("protocol") == "tls" and p.get("policy") and "post_quantum" in p
                and not detectors.in_test_code(p["path"])]
    layers = list(groups.values()) + policies
    if not policies or not groups or len({layer["post_quantum"] for layer in layers}) < 2:
        return []
    weaker = next(layer for layer in sorted(layers, key=lambda x: (x["path"], x["line"]))
                  if not layer["post_quantum"])
    owner = next((p for p in policies if p.get("owners")), None)
    group_paths = ", ".join(sorted(groups))
    policy_paths = ", ".join(sorted({p["path"] for p in policies}))
    return [{
        "status": "open",
        "question": "post-quantum key exchange",
        "layers": [{k: v for k, v in layer.items() if k not in ("owners", "owners_source")}
                   for layer in sorted(layers, key=lambda x: (x["path"], x["line"]))],
        "weaker": {"path": weaker["path"], "line": weaker["line"],
                   "value": weaker["value"], "post_quantum": False},
        "governs": LAYERS_GOVERN,
        "owners": owner["owners"] if owner else [],
        "owners_source": owner["owners_source"] if owner else None,
        "link": {"established": False,
                 "basis": f"link not established: this version does not read which listener, "
                          f"target group or upstream joins {group_paths} to {policy_paths}"},
    }]


# ZA-OPRAVYANE rows 164 and 167: a TLS server that sets no group negotiates
# whatever its library defaults to -- X25519 with OpenSSL 3.2, X25519MLKEM768 with 3.5 -- and
# the scan said nothing, with the same `unknown` an empty directory gets.
LIBRARY_DEFAULT_KEY_EXCHANGE = (
    "No TLS group or curve is set in the files read: the key exchange is the TLS library's "
    "default, which depends on the library version that runs (OpenSSL 3.5 offers a hybrid "
    "first, earlier versions a classical group), and this scan does not resolve it.")


def _upstream_verification_across_includes(scan_result: dict[str, Any], root: Path) -> None:
    """Review S2 (18.11): "<module>_ssl_verify not set" is a claim about one file, and nginx
    inherits the directive from the blocks around an include. A row in a file that a file read
    includes -- directly or through another include -- is dropped when one of those files sets
    the module's `*_ssl_verify`: `off` there is its own row on its own line, `on` is not a
    finding. Includes are resolved as `leads` resolves them (adaptive._resolve), before any
    digest, confidence, suppression or fingerprint is taken from the rows."""
    rows = scan_result.get("protocol_findings") or []
    claims = [r for r in rows if r.get("basis") == "configured_verification"
              and str(r.get("verification_setting", "")).endswith("_ssl_verify not set")]
    if not claims:
        return
    read = set(scan_result.get("files_read") or [])
    sets: dict[str, set[str]] = {}
    # A file's include links, each the files one `include` resolves to. A target resolves the
    # same from every file of a directory, so each (target, directory) is resolved once and its
    # list shared (third review of 0.50.0, 18.11: 3000 files that each `include *.conf;` were
    # 3000 globs and nine million links held twice).
    children: dict[str, list[list[str]]] = {}
    resolved: dict[tuple[str, str], list[str]] = {}
    for rel in sorted(read):
        if pathname.suffix(rel).lower() not in adaptive._INCLUDE_SUFFIXES:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "include" not in text:
            continue
        # Row 558: a `proxy_ssl_verify on;` after another statement on its line sets it too.
        sets[rel] = set(assets._NGINX_VERIFY_SET.findall("\n".join(
            st for raw in text.splitlines() for st in assets.nginx_statements(raw))))
        for raw in text.splitlines():
            m = adaptive._INCLUDE.match(raw)
            if not m or m.group(1) != "include":
                continue
            target = m.group(2).split("#", 1)[0].strip().rstrip(";").strip().strip("\"'")
            if not target:
                continue
            key = (target, rel.rsplit("/", 1)[0] if "/" in rel else "")
            if key not in resolved:
                resolved[key] = adaptive._resolve(target, rel, read, root, None).get("files") or []
            children.setdefault(rel, []).append(resolved[key])

    covered: dict[str, set[str]] = {}
    drop = set()
    for r in claims:
        module = r["verification_setting"].split("_ssl_verify", 1)[0]
        if module not in covered:
            covered[module] = _covered_below(children, [f for f in sets if module in sets[f]])
        if r["path"] in covered[module]:
            drop.add(id(r))
    if drop:
        rows[:] = [r for r in rows if id(r) not in drop]


def _covered_below(children: dict[str, list[list[str]]], setters: list[str]) -> set[str]:
    """The files that a setting file other than themselves includes, directly or through other
    includes (a file is not below itself, even through a cycle). One walk from all the setting
    files: each file keeps at most two of the setting files that reach it, which is enough to
    know whether one of them is not the file itself, so each file is expanded at most twice and
    the walk is linear in the include links (third review of 0.50.0, 18.11, item 5: the walk up
    from each row was repeated per row, quadratic, and did not end in 600 s on 3000 files)."""
    reached: dict[str, list[str]] = {}
    todo = [(setter, setter) for setter in setters]
    while todo:
        node, source = todo.pop()
        for group in children.get(node, ()):
            for child in group:
                have = reached.setdefault(child, [])
                if len(have) < 2 and source not in have:
                    have.append(source)
                    todo.append((child, source))
    return {f for f, have in reached.items() if any(s != f for s in have)}


def _declared_not_known(root: Path, files_read: list[str]) -> dict[str, Any]:
    packages = []
    for rel in files_read:
        name = rel.rsplit("/", 1)[-1]
        if name not in assets._REQUESTED_MANIFESTS:
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        packages += [{"path": rel, "line": n, "package": p}
                     for p, n in assets.declared_not_known(Path(rel), lines)]
    return {"meaning": ("packages declared in requirements.txt, pyproject.toml, Pipfile, "
                        "package.json, pom.xml or build.gradle(.kts) that this scan's library "
                        "table does not hold: whether "
                        "they carry cryptography -- a provider's SDK doing TLS or signing "
                        "inside -- is not determined"),
            "count": len(packages), "packages": packages}


# Row 772: where TLS 1.3 is off, no post-quantum hybrid group can be negotiated. The hybrid groups
# are defined for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05, abstract; draft-ietf-tls-hybrid-design-16
# section 1.4; read 22.12.2026); neither forbids TLS 1.2 in words, and that is not said either.
# Off: TLS 1.3 struck out on the line (`!TLSv1.3`, `-TLSv1.3`), or a setting that lists the enabled
# versions -- nginx ssl_protocols, Apache SSLProtocol without `all`, HAProxy ssl-max-ver -- without it.
_ENABLED_LIST_SETTING = re.compile(
    r"(?:^|\s)(?:\w*ssl_protocols|SSL(?:Proxy)?Protocol(?![^#\n]*\ball\b)|ssl-max-ver|max-ver)\s",
    re.IGNORECASE)
TLS13_OFF = ("TLS 1.3 is not enabled here. The post-quantum hybrid groups (X25519MLKEM768 and the "
             "others) are defined for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05), so none can be "
             "negotiated on what this setting governs.")


def _tls13_off(result: dict[str, Any]) -> None:
    by_line: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for row in result["evidence"].get("protocols") or []:
        version = row.get("version")
        if row.get("protocol") == "tls" and isinstance(version, str) and isinstance(row.get("line"), int):
            by_line.setdefault((row["path"], row["line"]), []).append(row)
    places = []
    for (path, line), rows in sorted(by_line.items()):
        banned = any(r.get("banned") and r["version"] == "TLSv1.3" for r in rows)
        enabled = {r["version"] for r in rows if not r.get("banned")}
        listed = bool(enabled) and "TLSv1.3" not in enabled and bool(
            _ENABLED_LIST_SETTING.search(" " + str(rows[0].get("excerpt") or "")))
        if not (banned or listed):
            continue
        for r in rows:
            r["post_quantum_key_exchange"] = "not_negotiable"
            r["post_quantum_key_exchange_basis"] = TLS13_OFF
        places.append({"path": path, "line": line,
                       "how": "TLS 1.3 struck out" if banned else "TLS 1.3 not among the versions set"})
    if places:
        result["summary"]["tls13_off"] = places


_TS_OUT_DIR = re.compile(r'"outDir"\s*:\s*"([^"]+)"')
_TS_ROOT_DIR = re.compile(r'"rootDir"\s*:\s*"([^"]+)"')
_TSCONFIG = re.compile(r"(?:^|/)tsconfig[\w.-]*\.json$")


def _build_output(result: dict[str, Any], repo_path: Path) -> None:
    """Row 780: the compiled copies of TypeScript sources. A tsconfig*.json whose directory sets
    `rootDir` (in it or a sibling it extends) names its `outDir` as build output; each row under it
    says so (`in_build_output`), beside `in_test_code`. Nothing is removed or recounted."""
    by_dir: dict[str, list[tuple[str, str]]] = {}
    roots: set[str] = set()
    for rel in result.get("files_read") or []:
        if not _TSCONFIG.search(rel):
            continue
        try:
            text = (repo_path / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        base = str(PurePosixPath(rel).parent)
        if _TS_ROOT_DIR.search(text):
            roots.add(base)
        for m in _TS_OUT_DIR.finditer(text):
            out = PurePosixPath(base, m.group(1)).as_posix()
            parts: list[str] = []
            for part in out.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    if parts:
                        parts.pop()
                    continue
                parts.append(part)
            if parts:
                by_dir.setdefault(base, []).append(("/".join(parts), rel))
    dirs = sorted({(d, rel) for base, outs in by_dir.items() if base in roots for d, rel in outs})
    if not dirs:
        return
    result["build_output"] = {
        "meaning": ("directories a tsconfig*.json compiles its rootDir into (outDir): the rows "
                    "under them are copies of the sources, marked in_build_output; nothing is "
                    "removed or recounted"),
        "directories": [{"path": d, "set_in": rel} for d, rel in dirs]}
    for items in result["evidence"].values():
        for item in items if isinstance(items, list) else []:
            path = item.get("path") if isinstance(item, dict) else None
            if not isinstance(path, str):
                continue
            for d, rel in dirs:
                if path.startswith(d + "/"):
                    item["in_build_output"] = rel
                    break


def _unowned(result: dict[str, Any]) -> None:
    """ZA-OPRAVYANE row 174 (Michael Wegger): with a CODEOWNERS file, an occurrence in a path
    no line covers had no owner and nothing said so. Each is marked with the file that does
    not cover it and counted; a comment is not an occurrence and is neither."""
    block = result.get("codeowners")
    if not block:
        return
    paths: set[str] = set()
    count = 0
    for items in result["evidence"].values():
        for item in items:
            if (not isinstance(item, dict) or not isinstance(item.get("path"), str)
                    or item.get("owners") or item.get("evidence_kind") == "comment"):
                continue
            item["unowned_by"] = block["path"]
            paths.add(item["path"])
            count += 1
    block["unowned"] = {
        "count": count, "paths": sorted(paths),
        "meaning": f"occurrences in paths no line of {block['path']} gives an owner: detected, "
                   f"and nobody named for them"}


KEY_EXCHANGE_NOT_SET = "library default, not resolved: no group is set in the files read"
KEY_EXCHANGE_NOT_SET_HERE = (
    "library default, not resolved: no group is set for this server in the files read")
# Row 1058: beside a server that has one.
LIBRARY_DEFAULT_KEY_EXCHANGE_IN_PART = (
    "No TLS group or curve is set in the files read for the servers in `not_settled`: their key "
    "exchange is the TLS library's default, which depends on the library version that runs "
    "(OpenSSL 3.5 offers a hybrid first, earlier versions a classical group), and this scan does "
    "not resolve it. The groups found are those of other servers.")


def _library_default_key_exchange(result: dict[str, Any], root: Path,
                                  lines_of: Callable[[str], list[str] | None] = lambda rel: None) -> None:
    """Asked of each server (row 1058, tlsservers.py): while one has no group set, the key exchange
    of the tree is not established, and the summary names that server."""
    tls = result.get("tls_termination")
    if not tls:
        return
    # Row 175: a vendor policy this scan has no table for leaves its listener undetermined.
    unknown = sorted({f"AWS TLS policy {a['policy']} at {a['path']}:{a['line']} is not in this "
                      f"scan's table; what it negotiates is not determined"
                      for a in result["evidence"]["protocols"] if a.get("policy_known") is False})
    if unknown:
        _not_established(result["summary"], unknown)
    unpoliced = [a for a in result["evidence"]["protocols"]
                 if a.get("protocol") == "tls" and a.get("tls_termination") and not a.get("policy")]
    in_part = any(place.get("basis") == "configured_group"
                  for place in tls.get("configured_in") or [])
    open_at = tlsservers.not_settled(result, root)
    if in_part and not open_at or unknown and not unpoliced:
        return
    tls["key_exchange"] = {
        "configured": "in_part" if in_part else False,
        "statement": LIBRARY_DEFAULT_KEY_EXCHANGE_IN_PART if in_part
        else LIBRARY_DEFAULT_KEY_EXCHANGE,
        "not_settled": [{k: x[k] for k in ("path", "line", "server")} for x in open_at],
        # The versions a manifest pins, which decide the default; named, not resolved.
        "libraries_pinned": [{"package": d["package"], "version": d["version"],
                              "path": d["path"], "line": d["line"]}
                             for d in result["evidence"]["dependencies"] if d.get("version")],
    }
    # On each TLS place, so the CBOM's protocol component carries it. Read from the rest of
    # the tree, not the line: closure and the baseline leave it out of an occurrence's identity.
    # A named vendor policy (AWS) decides its listener's groups: not a library default.
    for asset in result["evidence"]["protocols"]:
        if (asset.get("protocol") == "tls" and asset.get("tls_termination")
                and not asset.get("policy") and (not in_part or not asset.get("banned") and any(
                    x["path"] == asset["path"] and x["line"] <= asset["line"] <= x["end"]
                    for x in open_at))):
            asset["key_exchange"] = KEY_EXCHANGE_NOT_SET_HERE if in_part else KEY_EXCHANGE_NOT_SET
    summary = result["summary"]
    role = summary["by_role"]["key_establishment"]
    doubted = role.get("use_not_established") or []
    settled = set(role["families"]) - set(doubted)      # a family only named answers for no server
    reads_ready = role["pqc_readiness"] in (*_REASSURING, "hybrid_partial")
    # A group of another server, or a post-quantum family found elsewhere in the tree, does not
    # answer for a server that sets none.
    beside = bool(open_at) and (in_part or bool(settled) and reads_ready)
    if beside:
        named = [f"{x['server']} at {x['path']}:{x['line']}" for x in open_at]
        because = [
            f"{', '.join(named[:10])}"
            + (f" and {len(named) - 10} more" if len(named) > 10 else "")
            + ": TLS is configured and no key exchange is set for it in the files read: the TLS "
              "library's default applies and is not resolved (tls_termination.key_exchange)"]
        if role["pqc_readiness"] == "hybrid_partial" and summary["pqc_readiness"] == "hybrid_partial" \
                and not headline.holds_back(open_at, result["evidence"], lines_of):
            if not all(detectors.in_test_code(x["path"]) for x in open_at):
                summary["tls_question_open"] = {"because": because}
            return
        role["because"] = [*(role.get("because", []) if doubted else []), *because]
    elif settled:
        return
    else:
        because = ["TLS is configured and no key exchange is set in the files read: the TLS library's "
                   "default applies and is not resolved (tls_termination.key_exchange)"]
    if not settled or reads_ready:
        role["pqc_readiness"] = "not_established"
    if beside and summary["pqc_readiness"] == "hybrid_partial":      # as with a pinned image, row 117
        summary["readiness_not_established"] = {"would_read": "hybrid_partial", "because": because}
        summary["readiness_open"] = None
        summary["pqc_readiness"] = "not_established"
    _not_established(summary, because)


# ZA-OPRAVYANE row 200 (b); one pattern with row 491's mark (detectors).
_AUTHENTICATION_FILE = detectors.CERTIFICATE_FILE_SETTING


def _authentication_not_read(result: dict[str, Any], root: Path) -> None:
    """A TLS server that names its certificate in a file outside the files read: what signs
    is not in the scan, and `by_role.signature` said `none_found` as if nothing did. The places
    are listed, and the signature part -- and the headline where it said nothing classical --
    read `not_established`. A named file whose name is among the files read counts as read."""
    tls = result.get("tls_termination")
    if not tls:
        return
    files_read = result.get("files_read") or []
    names_read = {rel.rsplit("/", 1)[-1] for rel in files_read}
    configs = sorted({p["path"] for p in tls.get("configured_in") or []})
    places = []
    for rel in configs:
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, raw in enumerate(lines, 1):
            # Row 558: every statement of the line, as nginx reads them.
            for m in filter(None, map(_AUTHENTICATION_FILE.match, assets.nginx_statements(raw)
                                      if "ssl_cert" in raw else [raw])):
                named = m.group(2) or m.group(3)
                if named.rsplit("/", 1)[-1] not in names_read:
                    places.append({"path": rel, "line": n,
                                   "setting": m.group(1) or "crt", "file": named})
    if not places:
        return
    tls["authentication_not_read"] = {
        "meaning": ("certificates and keys a TLS server here is told to load, at paths that are "
                    "not among the files read: what signs on these servers was not read"),
        "count": len(places), "places": places}
    because = ["TLS certificate or key named outside the files read: "
               + ", ".join(f"{p['path']}:{p['line']}" for p in places)
               + " (tls_termination.authentication_not_read)"]
    summary = result["summary"]
    part = summary["by_role"]["signature"]
    doubted = part.get("use_not_established") if part["pqc_readiness"] == "not_established" else None
    if doubted or part["pqc_readiness"] in ("none_found", *_REASSURING):
        part["pqc_readiness"] = "not_established"
        part["because"] = [*(part.get("because", []) if doubted else []), *because]
        _not_established(summary, because)


# Row 490: an nginx `server` block that listens with ssl or quic, with the groups and the
# certificates set in it. Read from the block's own lines; a setting outside every block in the
# same file is said to be there, not resolved through nginx's inheritance; `include` is not read.
_NGINX_SERVER = re.compile(r"^\s*server\s*\{")
_NGINX_LISTEN = re.compile(r"^\s*listen\s+([^;]+);")
_NGINX_SERVER_NAME = re.compile(r"^\s*server_name\s+([^;]+);")
_NGINX_GROUPS = re.compile(r"^\s*ssl_ecdh_curve\s+[\"']?([^;\"'\s]+)")
_STANDALONE_MLKEM = re.compile(r"mlkem(512|768|1024)")
_PQ_HALVES = {"ML-KEM", "Kyber", "NTRU"}
LISTENERS_MEANING = (
    "nginx server blocks that listen with ssl or quic, each with the key-exchange groups "
    "(ssl_ecdh_curve) and the certificates (ssl_certificate[_key]) set for it in the files read: "
    "what each server asks for, not what a connection gets (tls_termination.statement). A setting "
    "outside every server block of the same file is reported as set there; `include` is not "
    "followed and other terminators are not listed here")


def _group_entry(name: str) -> dict[str, Any]:
    low = name.lower()
    key = low.replace("-", "").replace("_", "")
    if low in detectors.HYBRIDS:
        halves = detectors.HYBRIDS[low][1]
        return {"name": name, "families": [
            f"{f}-{p}" if p and f in ("ML-KEM", "Kyber") else f"{f} {p}" if p else f
            for f, p in halves], "post_quantum": any(f in _PQ_HALVES for f, _ in halves)}
    if key in assets.CLASSICAL_GROUPS:
        return {"name": name, "families": [assets.CLASSICAL_GROUPS[key]], "post_quantum": False}
    m = _STANDALONE_MLKEM.fullmatch(key)
    if m:
        return {"name": name, "families": [f"ML-KEM-{m.group(1)}"], "post_quantum": True}
    return {"name": name, "families": [], "post_quantum": None}


def _row_algorithms(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"family": r["algorithm"],
             **{k: r[k] for k in ("parameter_set", "key_size", "curve") if k in r},
             "confidence": r.get("confidence"),
             "named_in_a_path": bool(r.get("named_in_a_path"))}
            for r in rows if r.get("algorithm")]


def _tls_listeners(result: dict[str, Any], root: Path) -> dict[str, Any] | None:
    rows: dict[tuple[str, int], list[dict[str, Any]]] = {}
    parsed_in: dict[str, list[dict[str, Any]]] = {}
    for category in ("source_code", "iac"):
        for r in result["evidence"].get(category, []):
            rows.setdefault((r["path"], r["line"]), []).append(r)
            # The leaf: the first certificate of the file, not a chain's intermediates.
            if (r.get("certificate") or {}).get("index") == 1:
                parsed_in.setdefault(r["path"], []).append(r)
    read = set(result.get("files_read") or [])
    places = []
    for rel in result.get("files_read") or []:
        if not confidence._is_config(rel):
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        # Row 558: read statement by statement, so a block or two directives on one line are
        # read as nginx reads them; each keeps the line it is on.
        if not any("server" in raw for raw in lines):
            continue
        statements = [(n, s) for n, raw in enumerate(lines, 1)
                      for s in assets.nginx_statements(raw)]
        if not any(_NGINX_SERVER.match(line) for _, line in statements):
            continue
        blocks: list[dict[str, Any]] = []
        outside: dict[str, list[tuple[int, str]]] = {"groups": [], "certificates": []}
        depth, current = 0, None
        for n, line in statements:
            if current is None and _NGINX_SERVER.match(line):
                current = {"line": n, "depth": depth, "listen": [], "server_name": [],
                           "groups": [], "certificates": []}
            target = current
            listen = _NGINX_LISTEN.match(line)
            if target and listen:
                words = listen.group(1).split()
                if any(w in ("ssl", "quic") for w in words[1:]):
                    # Only a port that is written: an address alone or a unix socket has none.
                    tail = words[0].rsplit(":", 1)[-1] if not words[0].startswith("unix:") \
                        else ""
                    target["listen"].append({"line": n, "port": tail if tail.isdigit() else None})
            name = _NGINX_SERVER_NAME.match(line)
            if target and name:
                target["server_name"].extend(name.group(1).split())
            kind = ("groups" if _NGINX_GROUPS.match(line) else
                    "certificates" if _AUTHENTICATION_FILE.match(line)
                    and not line.lstrip().startswith("bind") else None)
            if kind:
                (target[kind] if target else outside[kind]).append((n, line))
            depth += line.count("{") - line.count("}")
            if current is not None and depth <= current["depth"]:
                blocks.append(current)
                current = None
        for block in blocks:
            if not block["listen"]:
                continue
            group_lines, where = block["groups"], "in this block"
            if not group_lines and outside["groups"]:
                group_lines, where = outside["groups"], (
                    "in this file, outside the server block: nginx applies it unless the "
                    "block or an included file sets its own")
            if group_lines:
                at, text = group_lines[-1]
                value = _NGINX_GROUPS.match(text).group(1)
                groups = {"line": at, "set": where,
                          "groups": [_group_entry(g) for g in value.split(":") if g]}
            else:
                groups = {"line": None, "groups": [], "set": (
                    "not in this file: an included file or the TLS library's default applies, "
                    "not resolved")}
            cert_lines, where = block["certificates"], "in this block"
            if not cert_lines and outside["certificates"]:
                cert_lines, where = outside["certificates"], (
                    "in this file, outside the server block")
            certificates = []
            for at, text in cert_lines:
                m = _AUTHENTICATION_FILE.match(text)
                named = m.group(2) or ""
                # Linked only where the written path is a file read: relative to the root or
                # to this file's directory. An absolute path, or a file of the same name
                # elsewhere, links nothing.
                # Row 754: as posix, the form `read` holds, on Windows too.
                linked = sorted({c for c in (named, str(PurePosixPath(rel).parent / named))
                                 if not named.startswith("/") and c in read})
                same_name = sorted(f for f in read if f.rsplit("/", 1)[-1]
                                   == named.rsplit("/", 1)[-1] and f not in linked)
                parsed = parsed_in.get(linked[0], []) if len(linked) == 1 else []
                algorithms = _row_algorithms(parsed or rows.get((rel, at), []))
                for a, r in zip(algorithms, parsed):
                    a["part"] = ("signature on the certificate" if a["family"] in
                                 r["certificate"].get("signature_algorithm", {}).get(
                                     "families", []) else "public key")
                certificates.append({
                    "line": at, "setting": m.group(1), "set": where,
                    "file_read": linked if parsed else [],
                    **({"same_file_name_read": {"paths": same_name, "linked": False,
                                                "basis": "same file name, not established"}}
                       if same_name else {}),
                    "algorithms": algorithms})
            places.append({"path": rel, "line": block["line"], "listen": block["listen"],
                           "server_name": block["server_name"], "groups": groups,
                           "certificates": certificates})
    if not places:
        return None
    return {"meaning": LISTENERS_MEANING, "count": len(places), "places": places}


# Row 530 (Rohan Ramesh, 17.11.2026): the groups the client side of a TLS connection asks for,
# beside the listeners, because which client reaches which listener is not in the files. HAProxy
# 3.0 `curves` on a server / default-server line and `ssl-default-server-curves`; nginx
# `proxy_ssl_conf_command Groups` ("when establishing a connection with the proxied HTTPS
# server", and its grpc_ / uwsgi_ twins); curl `--curves`; Python set_ecdh_curve and Go
# CurvePreferences only in a file that connects as a client and serves nothing.
_CLIENT_HAPROXY = re.compile(r"^\s*(server|default-server)\s.*?(?<!\S)curves\s+([^\s#]+)")
_CLIENT_HAPROXY_DEFAULT = re.compile(r"^\s*(ssl-default-server-curves)\s+([^\s#]+)")
_CLIENT_NGINX = re.compile(r"^\s*((?:proxy|grpc|uwsgi)_ssl_conf_command)\s+(Groups|Curves)\s+"
                           r"[\"']?([^\s;\"']+)", re.I)
_CLIENT_CURL = re.compile(r"\bcurl\b.*?\s--curves[\s=]+[\"']?([^\s\"']+)")
_CLIENT_PYTHON = re.compile(r"\.set_ecdh_curve\(\s*[\"']([^\"']+)[\"']")
_CLIENT_GO = re.compile(r"\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{([^}]*)\}")
_PY_CLIENT = re.compile(r"PROTOCOL_TLS_CLIENT|server_hostname\s*=|create_default_context\(")
_PY_SERVER = re.compile(r"PROTOCOL_TLS_SERVER|Purpose\.CLIENT_AUTH|server_side\s*=\s*True")
_GO_CLIENT = re.compile(r"\btls\.(?:Dial|DialWithDialer|Client)\(|\bTLSClientConfig\b")
_GO_SERVER = re.compile(r"\btls\.(?:Listen|NewListener|Server)\(|\bListenAndServeTLS\b|\bServeTLS\b")
CLIENT_GROUPS_MEANING = (
    "the key-exchange groups the client side of a TLS connection asks for in the files read -- "
    "HAProxy `curves` on a server or default-server line and ssl-default-server-curves, nginx "
    "[proxy_|grpc_|uwsgi_]ssl_conf_command Groups, curl --curves, and Python set_ecdh_curve or Go "
    "CurvePreferences in a file that connects as a client and serves nothing (`side`) -- listed "
    "beside tls_listeners. Which client connects to which listener is not in the files: whether "
    "these groups meet a listener's is not established, and no pair is drawn. Context only: it "
    "does not affect the findings, their fingerprint, a gate or the exit code")


def _tls_client_groups(result: dict[str, Any], root: Path) -> dict[str, Any] | None:
    places = []
    for rel in result.get("files_read") or []:
        suffix = pathname.suffix(rel).lower()
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not any(w in text for w in ("curves", "ssl_conf_command", "set_ecdh_curve",
                                       "CurvePreferences")):
            continue
        side = "client side by the setting"
        if suffix == ".py":
            if not (_PY_CLIENT.search(text) and not _PY_SERVER.search(text)):
                continue
            side = "client: the file connects as a client and serves nothing"
        if suffix == ".go":
            if not (_GO_CLIENT.search(text) and not _GO_SERVER.search(text)):
                continue
            side = "client: the file connects as a client and serves nothing"
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(("#", "//", ";")):
                continue
            found = None
            if suffix == ".py":
                m = _CLIENT_PYTHON.search(line)
                found = ("set_ecdh_curve", [m.group(1)]) if m else None
            elif suffix == ".go":
                m = _CLIENT_GO.search(line)
                found = ("CurvePreferences", [g.strip().removeprefix("tls.")
                                              for g in m.group(1).split(",") if g.strip()]) \
                    if m else None
            else:
                m = _CLIENT_HAPROXY.match(line)
                if m:
                    found = (f"{m.group(1)} ... curves", m.group(2).split(":"))
                m = None if found else _CLIENT_HAPROXY_DEFAULT.match(line)
                if m:
                    found = (m.group(1), m.group(2).split(":"))
                m = None if found else _CLIENT_NGINX.match(line)
                if m:
                    found = (f"{m.group(1)} {m.group(2)}", m.group(3).split(":"))
                m = None if found else _CLIENT_CURL.search(line)
                if m:
                    found = ("curl --curves", m.group(1).split(":"))
            if found:
                places.append({"path": rel, "line": n, "setting": found[0], "side": side,
                               "groups": [_group_entry(g) for g in found[1] if g],
                               "in_test_code": detectors.in_test_code(rel)})
    if not places:
        return None
    return {"meaning": CLIENT_GROUPS_MEANING, "meet_a_listener": "not established",
            "count": len(places), "places": places}


# Row 517 (Georgi Ivanov, 17.11.2026): the roots were read and nothing said who trusts them. A
# place that loads a trust store, in three forms: Python's `load_verify_locations` or
# `create_default_context` with `cafile`/`capath`, Go's `AppendCertsFromPEM` with the path of an
# `os.ReadFile` in the ten lines above it, nginx's `ssl_client_certificate` /
# `ssl_trusted_certificate`. The path is linked to a file read as tls_listeners links one.
_TRUST_PYTHON = re.compile(
    r"\b(load_verify_locations|create_default_context)\s*\([^)]*?\b(?:cafile|capath)\s*=\s*"
    r"[\"']([^\"']+)[\"']|\b(load_verify_locations)\s*\(\s*[\"']([^\"']+)[\"']")
_TRUST_GO = re.compile(r"\b(AppendCertsFromPEM)\s*\(")
_GO_READ_FILE = re.compile(r"\b(?:os|ioutil)\.ReadFile\(\s*\"([^\"]+)\"")
# nginx: ssl_client_certificate, ssl_trusted_certificate, and the upstream side's
# proxy_/grpc_/uwsgi_ssl_trusted_certificate ("Specifies a file with trusted CA certificates in
# the PEM format used to verify the certificate of the proxied ... server"). HAProxy: `ca-file`
# on a bind, server or default-server line ("a PEM file from which to load CA certificates used
# to verify server's certificate"; on bind, the client's).
_TRUST_NGINX = re.compile(
    r"^\s*(ssl_client_certificate|(?:proxy_|grpc_|uwsgi_)?ssl_trusted_certificate)\s+"
    r"[\"']?([^\s;\"']+)"
    r"|^\s*(?:bind|server|default-server)\s.*?(?<!\S)(ca-file)\s+[\"']?([^\s\"']+)")
TRUST_STORES_MEANING = (
    "places that load a trust store -- the certificates this code or server accepts as roots: "
    "the path each names, the files read that it is, and the anchors in them. Read in four "
    "forms (Python load_verify_locations/create_default_context cafile or capath, Go "
    "AppendCertsFromPEM after os.ReadFile, nginx ssl_client_certificate and "
    "[proxy_|grpc_|uwsgi_]ssl_trusted_certificate, HAProxy ca-file); "
    "a path outside the tree is said, not read; a system store used by default is not listed")


def _trust_stores(result: dict[str, Any], root: Path) -> dict[str, Any] | None:
    read = set(result.get("files_read") or [])
    anchors: dict[str, list[dict[str, Any]]] = {}
    for r in result["evidence"].get("source_code", []):
        if r.get("certificate") and r.get("certificate_role") == "subject_public_key":
            anchors.setdefault(r["path"], []).append(r)
    places = []
    for rel in result.get("files_read") or []:
        suffix = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if suffix not in ("py", "go") and not confidence._is_config(rel):
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        # Row 556: an Android network security configuration's trust anchors. A raw resource
        # (`@raw/my_ca`) is the file res/raw/my_ca.* beside the configuration's res/xml/.
        android = suffix == "xml" and any("<network-security-config" in t for t in lines)
        if android:
            res = str(PurePosixPath(rel).parent.parent)     # row 754: posix, as `read` is
            for n, src in assets.android_trust_anchors(lines):
                linked = sorted(f for f in read if src.startswith("@raw/")
                                and str(PurePosixPath(f).parent) == f"{res}/raw"
                                and pathname.stem(f) == src[len("@raw/"):])
                places.append(_trust_place(rel, n, "certificates src (Android network security "
                                           "configuration)", src, read, anchors, linked))
        for n, line in enumerate(lines, 1):
            loads: list[tuple[str, str | None]] = []
            m = _TRUST_PYTHON.search(line) if suffix == "py" else None
            if m:
                loads.append((m.group(1) or m.group(3), m.group(2) or m.group(4)))
            m = _TRUST_GO.search(line) if suffix == "go" else None
            if m:
                found = [f.group(1) for f in map(_GO_READ_FILE.search, lines[max(0, n - 11):n])
                         if f]
                loads.append((m.group(1), found[-1] if found else None))
            if android and "<certificates" in line:
                pass  # read below, from the whole file (row 556)
            elif suffix not in ("py", "go"):
                # Row 558: each nginx statement of the line.
                for m in filter(None, map(_TRUST_NGINX.match, assets.nginx_statements(line)
                                          if "_certificate" in line else [line.split("#", 1)[0]])):
                    loads.append((m.group(1) or m.group(3), m.group(2) or m.group(4)))
            for setting, named in loads:
                places.append(_trust_place(rel, n, setting, named, read, anchors))
    if not places:
        return None
    return {"meaning": TRUST_STORES_MEANING, "count": len(places), "places": places}


def _trust_place(rel: str, n: int, setting: str, named: str | None, read: set[str],
                 anchors: dict[str, list[dict[str, Any]]],
                 linked: list[str] | None = None) -> dict[str, Any]:
    if linked is None:
        # Row 754: as posix, the form `read` holds, on Windows too.
        linked = sorted({c for c in (named, str(PurePosixPath(rel).parent / named))
                         if named and not named.startswith("/") and c in read}) if named else []
    return {
        "path": rel, "line": n, "in_test_code": detectors.in_test_code(rel),
        "setting": setting, "file": named,
        "file_read": linked, "outside_the_tree": bool(named and named.startswith("/")),
        "anchors": [{"path": a["path"], "line": a["line"], "family": a["algorithm"],
                     **{k: a[k] for k in ("key_size", "curve") if k in a},
                     "subject": a["certificate"].get("subject"),
                     "self_signed": a["certificate"].get("self_signed")}
                    for f in linked for a in anchors.get(f, [])]}


def _readiness_by_role(result: dict[str, Any]) -> None:
    """ZA-OPRAVYANE row 200 (a): the headline is one word for the whole tree; next to it, the
    two parts' values, so a reader of the headline alone sees when they differ."""
    summary = result["summary"]
    parts = {part: summary["by_role"][part]["pqc_readiness"]
             for part in ("key_establishment", "signature", "vrf", "proof", "undetermined")
             if part in summary["by_role"]}
    rebuilt: dict[str, Any] = {}
    for key, value in summary.items():
        rebuilt[key] = value
        if key == "pqc_readiness":
            rebuilt["readiness_by_role"] = {
                **parts, "roles_differ": len(set(parts.values())) > 1}
    summary.clear()
    summary.update(rebuilt)


def _not_established(summary: dict[str, Any], because: list[str]) -> None:
    """The headline withheld for these reasons, where it would say nothing classical or nothing
    at all; added to the reasons where it is already withheld."""
    if summary["pqc_readiness"] == "not_established" and summary["readiness_not_established"]:
        said = summary["readiness_not_established"]["because"]
        said.extend(b for b in because if b not in said)
    elif summary["pqc_readiness"] in ("unknown", *_REASSURING):
        summary["readiness_not_established"] = {
            "would_read": summary["pqc_readiness"], "because": list(because)}
        summary["pqc_readiness"] = "not_established"


# ZA-OPRAVYANE row 178 (Mark McGovern, 29.10.2026): two scans of one commit matched in every
# field but the read window, yet the printed SHA-256 differed, because it is the digest of the
# whole file, times included. That digest stays -- it is the file's integrity. Beside it, a
# fingerprint of the findings alone, normalised by these rules, says whether two runs reached
# the same result.
FINGERPRINT_FORMAT = "qrp-mcp findings fingerprint 1"
FINGERPRINT_RULES = (
    "each finding as [algorithm_family, raw_value, classification, severity]",
    "each evidence occurrence as [category, path, line, family, role, key_size]; family is "
    "algorithm, else family, type, protocol, command_type or package; an absent field is null",
    "left out: the read window (start, end, duration), excerpts (they differ by --level), "
    "confidence, owners, baseline state, mandate clauses, suppressed rows, coverage, the "
    "target's absolute path and the tool's version",
    "both lists sorted; serialised as JSON with sorted keys, separators ',' and ':', UTF-8, "
    "no ASCII escaping; SHA-256 of those bytes, in hex",
)


def findings_fingerprint(result: dict[str, Any]) -> dict[str, Any]:
    """The SHA-256 of the normalised findings (FINGERPRINT_RULES), with the rules beside it."""
    import hashlib
    import json

    def family(item: dict[str, Any]) -> Any:
        for key in ("algorithm", "family", "type", "protocol", "command_type", "package"):
            if item.get(key):
                return item[key]
        return None

    findings = sorted([f.get("algorithm_family"), f.get("raw_value"), f.get("classification"),
                       f.get("severity")] for f in result["findings"])
    # None before any value, numbers before words, so a row with no size (or "undetermined")
    # can share its place with one that has a size (a certificate decoded on a line that also
    # names the family). Where the plain sort worked the order is the same, and so is the
    # fingerprint.
    occurrences = sorted(
        ([category, item.get("path"), item.get("line"), family(item), item.get("role"),
          item.get("key_size")]
         for category, items in result["evidence"].items() for item in items
         if isinstance(item, dict)),
        key=lambda row: [(0,) if v is None else (1, 0, v) if isinstance(v, (int, float))
                         else (1, 1, str(v)) for v in row])
    material = json.dumps({"findings": findings, "evidence": occurrences}, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False, default=str)
    return {"sha256": hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest(),
            "format": FINGERPRINT_FORMAT, "rules": list(FINGERPRINT_RULES),
            "meaning": ("the same findings give the same fingerprint on every run and at every "
                        "--level; the sha256 printed for the file is its integrity, which the "
                        "read times change")}


COVERAGE_FINGERPRINT_FORMAT = "qrp-mcp coverage fingerprint 1"
COVERAGE_FINGERPRINT_RULES = (
    "one entry for each file, directory or link that was not read: [reason, path], as `coverage` lists it; a file read "
    "in part has [reason, path, label, line], and a pass that gave up is [\"pass_not_finished\", \"\"]",
    "a directory left out by name lists its first files, and then how many more it has and the SHA-256 of their sorted paths as a "
    "JSON list: [\"excluded directory\", directory, count, sha256]; `.git` is not among them, because it differs between two "
    "clones of one commit",
    "a link that was not followed is entered by its own path; where it points is in `coverage.symlinks_not_followed`, not here",
    "the entries sorted, each once; serialised as JSON with separators ',' and ':', UTF-8, no ASCII escaping; SHA-256 of those "
    "bytes, in hex",
)


def coverage_fingerprint(coverage: dict[str, Any]) -> dict[str, Any]:
    """The SHA-256 of what was not read, and why (COVERAGE_FINGERPRINT_RULES), which `findings_fingerprint` leaves out."""
    import hashlib
    import json
    entries: list[list[str]] = []
    for part in coverage["not_examined"]:
        paths = part.get("paths") or []
        entries += [[part["reason"], path] for path in paths]
        if len(paths) < part["count"]:
            entries.append([part["reason"], "", str(part["count"] - len(paths))])
    entries += [["directory_not_entered", path] for path in coverage["directories_not_entered"]["paths"]]
    entries += [["symlink_not_followed", link["path"]] for link in coverage["symlinks_not_followed"]["paths"]]
    entries += [["examined_without_result", path] for path in coverage["examined_without_result"]["paths"]]
    entries += [[item["reason"], item["path"], item["label"] or "", str(item["line"] or "")]
                for item in coverage["examined_partly"]["items"]]
    for left_out in coverage["scope"]["files_excluded_before_counting"]["directories"]:
        entries += [["excluded directory", path] for path in left_out["paths"]]
        if left_out.get("paths_not_listed"):
            entries.append(["excluded directory", left_out["directory"], str(left_out["paths_not_listed"]), left_out["paths_not_listed_sha256"]])
    if coverage.get("passes_not_finished"):         # which file is not known
        entries.append(["pass_not_finished", ""])
    material = json.dumps(sorted({tuple(e) for e in entries}), separators=(",", ":"), ensure_ascii=False)
    return {"sha256": hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest(),
            "format": COVERAGE_FINGERPRINT_FORMAT, "rules": list(COVERAGE_FINGERPRINT_RULES),
            "meaning": ("two scans with the same value left out the same files for the same reasons; it does not say that "
                        "they read the same content (`coverage.corpus.content_digest` does)")}


def _cited_digests(scan_result: dict[str, Any], key: str = "file_digests") -> dict[str, str]:
    digests = scan_result.get(key) or {}
    cited = {item["path"] for key, items in scan_result.items()
             if key.endswith("_findings") and isinstance(items, list)
             for item in items if isinstance(item, dict) and isinstance(item.get("path"), str)}
    cited.update(item["path"] for item in scan_result.get("hybrid_names", []))
    return {path: digests[path] for path in sorted(cited) if path in digests}


# strongSwan's `ppk_required = no` (its default) and a PPK switched off outright: the value,
# not the key, says whether the preshared key is required.
_PPK_NOT_REQUIRED = re.compile(r"(?<![A-Za-z])ppk(?:_required)?\s*=\s*(?:no|false|never)\b",
                               re.IGNORECASE)
# strongSwan's connection options. `ppk_required` defaults to `no` (swanctl.opt:
# "connections.<conn>.ppk_required = no"), so a `ppk_id` without `ppk_required = yes` is an
# optional PPK too (ZA-OPRAVYANE row 89).
_PPK_ID = re.compile(r"(?<![A-Za-z])ppk_id\s*=", re.IGNORECASE)
_PPK_REQUIRED = re.compile(r"(?<![A-Za-z])ppk_required\s*=\s*(?:yes|true)\b", re.IGNORECASE)
# Libreswan's `ppk=`: only `insist` requires the PPK; "propose or yes (the default)" proposes
# it and `never`/`no` turns it off (ipsec.conf(5), v3.32-v4.12; ZA-OPRAVYANE row 109).
_LIBRESWAN_PPK = re.compile(r"(?<![A-Za-z_])ppk\s*=\s*(\w+)", re.IGNORECASE)


# Values that say nothing classical is present. Each is withheld while the scan did not
# read every file or did not determine a private key's algorithm (ZA-OPRAVYANE rows 52,
# 62): `pqc_ready` beside an unread Caddyfile was about the one file not opened.
_REASSURING = ("pqc_ready", "pqc_pre_standard", "mechanism_protected",
               "no_quantum_vulnerable_detected")


def _unestablished_negotiation(summary: Any, notes: dict[str, dict[str, Any]],
                               set_aside: set[str]) -> None:
    """ZA-OPRAVYANE row 117: a post-quantum family whose every use is a TLS place served by a
    pinned image whose support is not established does not make the headline: whether that
    image negotiates it is not known, and the headline says so."""
    because = [f"{', '.join(note['negotiation_not_established_by'])} pinned beside {family}: "
               f"whether that image can negotiate it is not established "
               f"(evidence.library_support)"
               for family, note in sorted(notes.items())
               if note.get("negotiation_not_established_by") and family not in set_aside]
    if not because:
        return
    if summary.pqc_readiness == "not_established" and summary.readiness_not_established:
        summary.readiness_not_established["because"].extend(because)
    elif summary.pqc_readiness in (*_REASSURING, "hybrid_partial"):
        summary.readiness_not_established = {"would_read": summary.pqc_readiness,
                                             "because": because}
        summary.pqc_readiness = "not_established"
    else:
        return
    part = summary.by_role["key_establishment"]
    if part["pqc_readiness"] in (*_REASSURING, "hybrid_partial"):
        part["pqc_readiness"] = "not_established"


def _withhold_reassurance(summary: Any, block: dict[str, Any], scan_result: dict[str, Any],
                          findings: list[Any]) -> None:
    if summary.pqc_readiness not in _REASSURING:
        return
    because: list[str] = []
    scope = block["scope"]
    hidden = (block.get("directories_not_entered") or {}).get("count", 0)
    if hidden:
        because.append(f"{hidden} director{'y' if hidden == 1 else 'ies'} could not be entered")
    linked = (block.get("symlinks_not_followed") or {}).get("directories", 0)
    if linked:
        because.append(f"{linked} linked director{'y was' if linked == 1 else 'ies were'} "
                       f"not followed")
    if not block["accounts_for_every_file"]:
        because.append("the reasons given for files not read do not add up to the files "
                       "present")
    # A report found in the tree was read and recognised (row 144): nothing in it is
    # unread code, so it does not withhold the headline on its own.
    unread = scope["files_not_examined"] - sum(
        r["count"] for r in block["not_examined"] if r["reason"] == "report_document")
    if unread:
        pct = scope["coverage_pct"]
        because.append(f"{unread} of {scope['files_present']} files were not read"
                       + (f" ({pct}% read)" if pct is not None else "")
                       + "; see coverage.not_examined")
    # Row 816: a template names what a file outside the tree would set.
    named = sum(1 for t in (scan_result.get("templates") or {}).get("files", ())
                if t["algorithms"] or t["settings"])
    if named:
        because.append(f"{named} template{'' if named == 1 else 's'} of a file that is not known "
                       f"to run as written name{'s' if named == 1 else ''} cryptography; see templates")
    # A zone signed with an algorithm number this scan gives no family (row 102). 0 is
    # DELETE, a signal and not an algorithm.
    for asset in scan_result.get("protocol_findings") or []:
        if asset.get("dnssec_algorithm") not in (None, 0):
            because.append(f"DNSSEC algorithm {asset['dnssec_algorithm']} at "
                           f"{asset['path']}:{asset['line']} is not named by this scan")
    # A key whose algorithm no line of the same place names: what it is was not determined.
    named_at = {(i["path"], i["line"]) for items in _in_use(scan_result).values()
                for i in items}
    # Row 526: a PPK's secret is a shared secret of a known kind, not a key of unknown family.
    named_at |= {(k["path"], k["line"]) for k in scan_result.get("embedded_key_findings") or []
                 if k.get("key_material") == "shared secret"}
    for f in findings:
        if f.algorithm_family == "private_key" and f.classification == "unknown":
            path, _, line = f.location.rpartition(":")
            if (path, int(line) if line.isdigit() else line) not in named_at:
                because.append(f"a private key at {f.location} whose algorithm was not "
                               f"determined")
    if because:
        summary.readiness_not_established = {"would_read": summary.pqc_readiness,
                                             "because": because}
        summary.pqc_readiness = "not_established"


def _summary(scan_result: dict[str, Any], findings: list[Any], places: dict[str, dict[str, list[str]]],
             both_roles: tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]], detected_by_name: dict[str, str],
             notes: dict[str, dict[str, Any]], set_aside: set[str], protected: set[str],
             by_name_only: set[str], verified_later: set[str],
             coverage_block: dict[str, Any], rest: dict[str, dict[str, list[str]]] | None = None) -> Any:
    """The summary, after every row has its `use`: `places` is `_places_by_use`, `rest` the same without test code."""
    roles, roles_outside = both_roles                               # of every row, and of those outside test code
    # Batch 0.59.0 K26a (rows 799, 783, 627, 446, 765): the summary, by_role and the reason the
    # headline is withheld are counted from the findings the result lists -- the same list as
    # total_findings. A classical family named only by identifiers (row 799: DSA in
    # src/dsa/dsa_utils.cpp) is a quantum-vulnerable finding and counts as one: a name over-reports
    # a risk, never readiness. A post-quantum family named only so is set aside (row 463), and one
    # read only before a verification keeps out of weak_count (row 594).
    counted = list(findings)
    for f in counted:
        if (detected_by_name.get(f.raw_value) in by_name_only
                and f.classification in ("pqc_ready", "pqc_pre_standard")):
            set_aside.add(f.algorithm_family)
    not_weak = {f.algorithm_family for f in counted
                if detected_by_name.get(f.raw_value) in verified_later}
    summary = summarize(counted, set_aside, protected, not_weak)
    everywhere, rest = places, places if rest is None else rest
    outside = _outside_tests(counted, places, rest)
    # Task F (0.63.0): the counts above are of the findings listed; the readiness is of what is used.
    # A family named only in mentions says nothing of it, one whose use no row settles is a doubt.
    counted, doubt = _by_use(counted, places)
    open_everywhere = doubt
    summary.by_role = _by_role(counted, doubt, roles, detected_by_name, set_aside, protected,
                               {f.algorithm_family for f in counted
                                if detected_by_name.get(f.raw_value) in by_name_only},
                               outside, roles_outside, places)
    summary.pqc_readiness, would_read = _settled(counted, doubt, set_aside, protected)
    said, would = _settled(*outside, set_aside, protected)
    if said in headline.SAYS:                                   # W17: test code decides only where nothing else does
        if summary.pqc_readiness != said:
            summary.test_code_set_aside = {"would_read": summary.pqc_readiness, "families": sorted(
                {f.algorithm_family for f in counted if f.algorithm_family not in doubt} - {
                    f.algorithm_family for f in outside[0] if f.algorithm_family not in outside[1]})}
        summary.pqc_readiness, would_read, places = said, would, rest
        counted, doubt = outside
    fallbacks = {family: note["fallback_beside_hybrid"] for family, note in sorted(notes.items())
                 if note.get("fallback_beside_hybrid")}
    if fallbacks:
        part = summary.by_role["key_establishment"]
        part["fallback_beside_hybrid"] = fallbacks
        # Row 522: an IKE hybrid's classical half is not a key-establishment family here, so a
        # classical proposal beside it left the part `pqc_ready`. A fallback offered alone is
        # not ready: the part says the hybrid is partial, as a TLS fallback's does.
        if part["pqc_readiness"] == "pqc_ready":
            part["pqc_readiness"] = "hybrid_partial"
            part["because"] = ["a classical key exchange is offered alone beside the hybrid: "
                               + ", ".join(p for places in fallbacks.values() for p in places)]

    standalone = {family: note["standalone_pqc"] for family, note in sorted(notes.items())
                  if note.get("standalone_pqc")}
    if standalone:
        summary.by_role["key_establishment"]["standalone_pqc"] = standalone

    _withhold_reassurance(summary, coverage_block, scan_result, findings)
    _unestablished_negotiation(summary, notes, set_aside)
    if summary.readiness_not_established:
        for part in ("key_establishment", "signature"):
            if summary.by_role[part]["pqc_readiness"] in _REASSURING:
                summary.by_role[part]["pqc_readiness"] = "not_established"
    if summary.pqc_readiness in _DECIDED:
        summary.readiness_open = _open(counted, doubt, set_aside, protected, places, summary.pqc_readiness)
    if would_read:
        said = (summary.readiness_not_established or {}).get("because") or []
        summary.readiness_not_established = {
            "would_read": would_read,
            "because": [*said, *(_doubted(family, places) for family in sorted(doubt))]}
        summary.pqc_readiness = "not_established"
    if (unproven := _calls_of_no_proven_family(scan_result, counted, set_aside, protected)):
        before = summary.readiness_open or {}
        summary.readiness_open = {"could_read": unproven["could_read"], "places": before.get("places", 0) + unproven["places"],
                                  "because": [*before.get("because", []), *unproven["because"]]}
    for part in summary.by_role.values():
        if isinstance(part, dict) and part.pop("in_doubt", False):
            part["because"] = [*part.get("because", []),
                               *(_doubted(family, everywhere if family in open_everywhere else rest)
                                 for family in part["use_not_established"])]
    # ZA-OPRAVYANE row 63: evidence.protocols said TLSv1.0 was enabled; the summary did not.
    summary.deprecated_protocols = sorted({
        p["version"] for p in scan_result["protocol_findings"]
        if p.get("deprecated") and not p.get("banned") and p.get("version")})

    return summary


def _places_by_use(evidence: dict[str, list[dict[str, Any]]],
                   family_of: dict[str, str]) -> dict[str, dict[str, list[str]]]:
    """By family, the places of its rows under `use`, `mention` and `not_established`. A group, a
    proposal and a key name their family too and are always a use; a package is none of an
    algorithm."""
    out: dict[str, dict[str, list[str]]] = {}
    for category in _SAYS_A_FAMILY:
        for item in evidence.get(category) or ():
            name = item.get("algorithm") or item.get("family") or item.get("key_algorithm")
            if name:
                out.setdefault(family_of.get(name, name), {}).setdefault(item["use"], []).append(
                    f"{item['path']}:{item['line']}")
    return out


_SAYS_A_FAMILY = ("source_code", "iac", "tls_groups", "ssh_kex", "ike_proposals", "static_rsa_kex", "weak_keys",
                  "embedded_keys")
_USES = ("use", "mention", "not_established")


def _count_uses(result: dict[str, Any], places: dict[str, dict[str, list[str]]]) -> None:
    """On each finding, how many of its rows are a use, a mention and not established."""
    at: dict[str, dict[str, int]] = {}
    for category in ("ci_pipeline", "embedded_keys"):       # a command's or a key's finding has its place
        for item in result["evidence"].get(category) or ():
            here = at.setdefault(f"{item['path']}:{item['line']}", dict.fromkeys(_USES, 0))
            here[item["use"]] += 1
    for f in result["findings"]:
        said = places.get(f["algorithm_family"]) or {}
        f["use_counts"] = (dict(at.get(f["location"]) or dict.fromkeys(_USES, 0)) if str(f["source"]).startswith("repo_")
                           else {use: len(said.get(use, ())) for use in _USES})


def _by_use(findings: list[Any], places: dict[str, dict[str, list[str]]]) -> tuple[list[Any], set[str]]:
    """The findings that may decide the readiness, and the families of them whose use no row settles.
    Left out: a family whose every row is a mention. A hash or a cipher in doubt is no doubt here:
    the readiness asks of public-key and post-quantum algorithms, and used or not it answers neither."""
    counted, doubt = [], set()
    for f in findings:
        said = places.get(f.algorithm_family)
        if not said or said.get("use"):
            counted.append(f)
        elif said.get("not_established"):
            counted.append(f)
            if (f.quantum_vulnerable or _post_quantum(f)
                    or f.classification == "quantum_resistant_mechanism"):
                doubt.add(f.algorithm_family)
    return counted, doubt


def _outside_tests(findings: list[Any], places: dict[str, dict[str, list[str]]],
                   rest: dict[str, dict[str, list[str]]]) -> tuple[list[Any], set[str]]:
    """`_by_use` of the tree without its test code: a family that only test code names is not in it."""
    return _by_use([f for f in findings if f.algorithm_family in rest or f.algorithm_family not in places], rest)


# Values that name something found in use: a doubt beside them takes nothing away.
_DECIDED = ("classical_only", "hybrid_partial", "hybrid_pre_standard", "broken_pqc_present")


def _settled(findings: list[Any], doubt: set[str], set_aside: set[str], protected: set[str],
             nothing: str = "unknown") -> tuple[str, str | None]:
    """The readiness of what is used, and -- where the families in doubt would change a value that
    names nothing in use -- what they would make of it."""
    sure = [f for f in findings if f.algorithm_family not in doubt]
    said = summarize(sure, set_aside, protected).pqc_readiness if sure else nothing
    if len(sure) == len(findings) or said in _DECIDED:
        return said, None
    whole = summarize(findings, set_aside, protected).pqc_readiness
    return said, whole if whole != said else None


def _open(findings: list[Any], doubt: set[str], set_aside: set[str], protected: set[str],
          places: dict[str, dict[str, list[str]]], said: str) -> dict[str, Any] | None:
    """`classical_only` beside a post-quantum family in doubt: the word "only" is not settled, and this says so."""
    post_quantum = {f.algorithm_family for f in findings if _post_quantum(f)} & doubt - set_aside
    could = summarize([f for f in findings if f.algorithm_family not in doubt - post_quantum],
                      set_aside, protected).pqc_readiness if post_quantum else said
    return None if could == said else {
        "could_read": could, "places": sum(len(places[family]["not_established"]) for family in post_quantum),
        "because": [_doubted(family, places) for family in sorted(post_quantum)]}


def _calls_of_no_proven_family(scan_result: dict[str, Any], counted: list[Any], set_aside: set[str],
                               protected: set[str]) -> dict[str, Any] | None:
    """`crypto_kem_keypair(pk, sk)` under `/* Kyber */`: a key encapsulation runs outside test code, and no code names its
    family. The family is counted nowhere; `readiness_open` says that the call is there and what the tree could read with it."""
    at: dict[tuple[str, str], list[str]] = {}
    for item in scan_result["source_code_findings"] + scan_result["iac_findings"]:
        if item.get("family_named_by") and item.get("use") != "mention" and not item.get("in_test_code"):
            at.setdefault((item["algorithm"], item["family_named_by"]), []).append(f"{item['path']}:{item['line']}")
    if not at:
        return None
    kinds = {a["family"]: a["kind"] for a in known_algorithms()}
    found = {name: classify_algorithm(name, "unknown", source="repo_source", location=where[0]) for (name, _), where in sorted(at.items())}
    because = []
    for (name, by), where in sorted(at.items()):
        what = "a key encapsulation" if kinds.get(found[name].algorithm_family) == "key_exchange" else "a signature scheme"
        more = f" and {len(where) - 1} more" if len(where) > 1 else ""
        because.append(f"{what} runs at {where[0]}{more}, and only {'a comment' if by == 'comment' else 'a name'} gives its family, {name}")
    return {"could_read": summarize([*counted, *found.values()], set_aside, protected).pqc_readiness,
            "places": sum(map(len, at.values())), "because": because}


def _doubted(family: str, places: dict[str, dict[str, list[str]]]) -> str:
    at = places[family]["not_established"]
    more = f" and {len(at) - 1} more" if len(at) > 1 else ""
    return f"{family} is named at {at[0]}{more}, and no row settles that it is used"


def _by_role(findings: list[Any], doubt: set[str], roles: dict[str, dict[str, int]],
             detected_by_name: dict[str, str], set_aside: set[str],
             protected: set[str], named_only: set[str] = frozenset(),
             outside: tuple[list[Any], set[str]] | None = None,
             roles_outside: dict[str, dict[str, int]] | None = None,
             places: dict[str, dict[str, list[str]]] | None = None) -> dict[str, Any]:
    """Readiness for key establishment and for signatures apart (ZA-OPRAVYANE row 100: nginx
    with X25519MLKEM768 and an ECDSA certificate read only `hybrid_partial`, which says
    nothing about which half is post-quantum).

    A family's role is the classifier's own `kind`. RSA and EC have none of their own; they
    go where the lines read for them showed a role (`_read_roles`), to both where both, and
    are named under `role_not_determined` where any line's role could not be read. The
    readiness of each part is `summarize` over that part's findings only, those `outside` test code
    first; `none_found` where the part has none. `use_not_established` names its families in `doubt`."""
    kinds = {a["family"]: a["kind"] for a in known_algorithms()}
    parts: dict[str, list[Any]] = {"key_establishment": [], "signature": []}
    undetermined: set[str] = set()
    # Row 535: a VRF is its own part, present only where one is found.
    vrf = [f for f in findings if kinds.get(f.algorithm_family) == "vrf"]
    # Rows 562, 563: so is a pairing-based proof or commitment (zk-SNARK, KZG).
    proof = [f for f in findings if kinds.get(f.algorithm_family) == "proof"]
    for f in findings:
        kind = kinds.get(f.algorithm_family)
        # K26a: a family named only by identifiers is counted, but a name does not say the role
        # (row 703: `ecdhCurve` validating an ECDSA key is not key establishment).
        if f.algorithm_family in named_only:
            if kind in ("key_exchange", "signature", "public_key"):
                undetermined.add(f.algorithm_family)
            continue
        if kind == "key_exchange":
            parts["key_establishment"].append(f)
        elif kind == "signature":
            parts["signature"].append(f)
        elif kind == "public_key":
            seen = roles.get(detected_by_name.get(f.raw_value, f.algorithm_family)) or {}
            for part in parts:
                if seen.get(part):
                    parts[part].append(f)
            if seen.get("undetermined") or not (seen.get("key_establishment")
                                                or seen.get("signature")):
                undetermined.add(f.algorithm_family)
    def of_the_rest(f: Any, part: str | None) -> bool:
        if kinds.get(f.algorithm_family) != "public_key" or part is None or roles_outside is None:
            return True
        return bool((roles_outside.get(detected_by_name.get(f.raw_value, f.algorithm_family)) or {}).get(part))

    def unsettled(said: str, chosen: list[Any], part: str | None, open_here: set[str]) -> dict[str, Any] | None:
        """W22: the families of this role that only rows without proof name, and those whose role no row shows: what the role
        could read with them, how many places that is and where."""
        maybe = [f for f in findings if f.algorithm_family in open_here - set_aside and (
            f in chosen or part is not None and f.algorithm_family in undetermined and kinds.get(f.algorithm_family) == "public_key")]
        if not maybe or places is None:
            return None
        named = {f.algorithm_family for f in maybe}
        sure = [f for f in chosen if f.algorithm_family not in open_here]
        could = summarize([*sure, *maybe], set_aside, protected).pqc_readiness
        at = sorted(family for family in named if (places.get(family) or {}).get("not_established"))
        return None if could == said or not at else {
            "could_read": could, "places": sum(len(places[family]["not_established"]) for family in at),
            "because": [_doubted(family, places) for family in at]}

    the_rest_says = outside is not None and _settled(*outside, set_aside, protected)[0] in headline.SAYS

    def told(chosen: list[Any], part: str | None = None) -> dict[str, Any]:
        said, would_read = _settled(chosen, doubt, set_aside, protected, "none_found")
        open_here, only_tests = doubt, []
        if outside is not None:
            held = {f.algorithm_family for f in outside[0]}
            first = _settled([f for f in chosen if f.algorithm_family in held and of_the_rest(f, part)], outside[1],
                             set_aside, protected, "none_found")
            if first[0] in headline.SAYS or first[1] and (said != "classical_only" or the_rest_says):    # a doubt outside the tests stays one
                said, would_read, open_here = *first, doubt | outside[1]
            elif the_rest_says and chosen and first[0] == "none_found" and said not in ("none_found", "unknown"):
                only_tests = [headline.only_tests(f.algorithm_family for f in chosen)]
        here = {f.algorithm_family for f in chosen}
        return {"families": sorted(here), "pqc_readiness": "not_established" if would_read or only_tests else said,
                **({"use_not_established": sorted(here & open_here)} if here & open_here else {}),
                **({"in_doubt": True} if would_read else {}), **({"because": only_tests} if only_tests else {}),
                **({"readiness_open": still} if (still := unsettled(said, chosen, part, open_here)) else {})}

    out: dict[str, Any] = {part: told(chosen, part) for part, chosen in parts.items()}
    if vrf:
        out["vrf"] = told(vrf)
    if proof:
        out["proof"] = told(proof)
    # Batch 0.59.0 K26a (rows 627, 446): RSA or EC whose role could not be read is counted as a
    # part of its own, `undetermined`, with its readiness -- not dropped. It is not put into both
    # parts (row 446's proposal): that would undo row 703 (EC point validation is not key
    # establishment) and row 522 (a hybrid's classical half), PARTIDA §6 item 3.
    if undetermined:
        out["undetermined"] = told([f for f in findings if f.algorithm_family in undetermined])
    out["role_not_determined"] = sorted(undetermined)
    return out


def _build_states(scan_result: dict[str, Any], findings: list[Any],
                  detected_by_name: dict[str, str]
                  ) -> dict[str, tuple[dict[str, int], bool]]:
    """Row 910: by family, the count of its rows in each preprocessor state -- a row the pass did
    not mark (not in a C or C++ file) is active -- and whether the family still counts: a
    post-quantum family counts only with an active row. Only families with a row that is not
    active."""
    names: dict[str, set[str]] = {}
    pqc: set[str] = set()
    for f in findings:
        names.setdefault(f.algorithm_family, set()).add(detected_by_name.get(f.raw_value, f.raw_value))
        if _post_quantum(f):
            pqc.add(f.algorithm_family)
    counts: dict[str, dict[str, int]] = {}
    # The rows _in_use reads; named_but_not_used_lines holds copies of some of them, unmarked.
    for name, items in _in_use(scan_result).items():
        for item in items:
            counts.setdefault(name, {preproc.ACTIVE: 0, preproc.CONDITIONAL: 0, preproc.OFF: 0})[
                item.get("build_state", preproc.ACTIVE)] += 1
    out: dict[str, tuple[dict[str, int], bool]] = {}
    for family, of in names.items():
        total = {preproc.ACTIVE: 0, preproc.CONDITIONAL: 0, preproc.OFF: 0}
        for name in of:
            for state, n in counts.get(name, {}).items():
                total[state] += n
        if total[preproc.CONDITIONAL] or total[preproc.OFF]:
            out[family] = (total, family not in pqc or total[preproc.ACTIVE] > 0)
    return out


def _post_quantum(f: Any) -> bool:
    """A post-quantum finding: ready, pre-standard, or a scheme withdrawn, broken or eliminated
    (step 6 of batch 0.59.0 P3: `broken_pqc_count` is set aside as pqc_ready is)."""
    return (f.classification in ("pqc_ready", "pqc_pre_standard")
            or (f.pqc_status in ("withdrawn", "broken", "eliminated") and bool(f.pqc_family)))


def _offered_only(repo_path: Path, scan_result: dict[str, Any], findings: list[Any],
                  detected_by_name: dict[str, str], set_aside: set[str]
                  ) -> dict[str, dict[str, int]]:
    """Post-quantum families not already set aside whose every active row is `offered`
    (preproc.mark_offered), with the count of each shape."""
    names: dict[str, set[str]] = {}
    for f in findings:
        if _post_quantum(f) and f.algorithm_family not in set_aside:
            names.setdefault(f.algorithm_family, set()).add(
                detected_by_name.get(f.raw_value, f.raw_value))
    if not names:
        return {}
    preproc.mark_offered(repo_path, scan_result, set().union(*names.values()))
    uses = _in_use(scan_result)
    out: dict[str, dict[str, int]] = {}
    for family, of in names.items():
        active = [i for name in of for i in uses.get(name, [])
                  if i.get("build_state", preproc.ACTIVE) == preproc.ACTIVE]
        if active and all(i.get("offered") for i in active):
            shapes: dict[str, int] = {}
            for i in active:
                shapes[i["offered"]] = shapes.get(i["offered"], 0) + 1
            out[family] = shapes
    return out


def _in_use(scan_result: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Occurrences that are neither a comment nor a ban, by the detector's family name."""
    out: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["source_code_findings"] + scan_result["iac_findings"]:
        if item.get("evidence_kind") not in {"comment", "ban"} and item.get("algorithm"):
            out.setdefault(item["algorithm"], []).append(item)
    return out


def _python_named_only(repo_path: Path, scan_result: dict[str, Any]) -> set[str]:
    """Row 690: families, by the detector's name, whose every use is a row in a Python file on
    a line of an import statement none of whose names is called in the file, or of a type
    annotation that no call starts on and whose value names no algorithm in a string
    (`alg: str = "ML-KEM-768"` chooses one: row 1017). A file that does not parse answers no."""
    import ast
    import warnings
    spans: dict[str, tuple[set[int], set[int]] | None] = {}

    def named_only(path: str, line: int) -> bool:
        if path not in spans:
            try:
                # A scanned file's invalid escape (`"\d"`) made the parse print a SyntaxWarning on
                # the scan's stderr; a parse that runs out of memory answers no as well.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse((repo_path / path).read_bytes())
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
                spans[path] = None
            else:
                names: set[int] = set()
                calls: set[int] = set()
                called: set[str] = set()
                imports: list[ast.AST] = []
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        imports.append(node)
                    elif isinstance(node, ast.Call):
                        calls.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                        func = node.func
                        while isinstance(func, ast.Attribute):
                            called.add(func.attr)
                            func = func.value
                        if isinstance(func, ast.Name):
                            called.add(func.id)
                    annotations = (
                        [node.annotation] if isinstance(node, (ast.arg, ast.AnnAssign)) else
                        [node.returns] if isinstance(node, (ast.FunctionDef,
                                                            ast.AsyncFunctionDef)) else [])
                    for a in filter(None, annotations):
                        names.update(range(a.lineno, (a.end_lineno or a.lineno) + 1))
                # An import whose name is called (`generate_keypair()` from pqcrypto's ml_kem)
                # is a use; one whose names only annotate is not.
                for node in imports:
                    bound = {(a.asname or a.name).split(".")[0] for a in node.names}
                    # `from m import *` binds names this cannot list: a use, not set aside.
                    if "*" not in bound and not bound & called:
                        names.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                spans[path] = (names, calls)
        got = spans[path]
        return got is not None and line in got[0] and line not in got[1]

    def chosen(item: dict[str, Any]) -> bool:
        text = (repo_path / item["path"]).read_bytes().decode("utf-8", "replace")
        return declared.value_names(text, item["line"], item["algorithm"])

    return {name for name, items in _in_use(scan_result).items()
            if items and all(str(i.get("path", "")).endswith(".py")
                             and named_only(i["path"], i["line"]) for i in items)
            and not any(chosen(i) for i in items)}


def _identifier_only(scan_result: dict[str, Any]) -> set[str]:
    """Families, by the detector's name, whose every use is an identifier row."""
    return {name for name, items in _in_use(scan_result).items()
            if all(i.get("evidence_kind") == "identifier" for i in items)}


def _what_the_evidence_adds(scan_result: dict[str, Any], findings: list[Any],
                            detected_by_name: dict[str, str]
                            ) -> tuple[dict[str, dict[str, Any]], set[str], set[str]]:
    """Fields to add to findings, by family, and the families the summary sets aside.

    A post-quantum family whose every use is a TLS place that a pinned image cannot
    negotiate (`evidence.library_support`, not_negotiable) is named with the image and
    not counted as ready (ZA-OPRAVYANE row 55). Only where every use is such a place:
    the image limits the place, not ML-KEM used by the code beside it.

    An RFC 8784 preshared key `protects` the families used in the files that configure
    it, and nothing in a file where it is optional or off (`ppk_required = no`, or a
    strongSwan `ppk_id` without `ppk_required = yes`): ZA-OPRAVYANE rows 57, 58 and 89. A
    family is protected only when every use of it is in such a file (row 92)."""
    family_of = {detected_by_name[f.raw_value]: f.algorithm_family for f in findings
                 if f.raw_value in detected_by_name}
    pqc = {f.algorithm_family for f in findings
           if f.classification in ("pqc_ready", "pqc_pre_standard")}
    uses = _in_use(scan_result)
    notes: dict[str, dict[str, Any]] = {}
    set_aside: set[str] = set()

    unable: dict[str, list[str]] = {}
    for item in scan_result.get("library_support_findings") or []:
        if item.get("not_negotiable"):
            for place in item.get("group_places") or []:
                unable.setdefault(place, []).append(
                    f"{item['image']} ({item['path']}:{item['line']})")
    for name, items in uses.items():
        family = family_of.get(name)
        if family not in pqc or not unable:
            continue
        places = {f"{i['path']}:{i['line']}" for i in items}
        if places <= set(unable):
            notes.setdefault(family, {})["not_negotiable_by"] = sorted(
                {image for place in places for image in unable[place]})
            set_aside.add(family)

    # Row 99: a classical group or SSH key exchange offered alone on a line that also offers
    # a hybrid is the hybrid's classical fallback. It stays a classical finding and says so;
    # a pure hybrid gets nothing, so the two read apart.
    hybrid_lines = {(h["path"], h["line"]) for h in scan_result.get("hybrid_names") or []}
    for item in ((scan_result.get("tls_group_findings") or [])
                 + (scan_result.get("ssh_kex_findings") or [])
                 + (scan_result.get("ike_proposal_findings") or [])):
        if (item["path"], item["line"]) in hybrid_lines:
            family = family_of.get(item["family"], item["family"])
            places = notes.setdefault(family, {}).setdefault("fallback_beside_hybrid", [])
            place = f"{item['path']}:{item['line']}"
            if place not in places:
                places.append(place)

    # Row 555: the places where a post-quantum family stands with no classical half.
    for key in ("source_code_findings", "iac_findings"):
        for item in scan_result.get(key) or []:
            if item.get("standalone_pqc"):
                family = family_of.get(item["algorithm"], item["algorithm"])
                places = notes.setdefault(family, {}).setdefault("standalone_pqc", [])
                place = f"{item['path']}:{item['line']}"
                if place not in places:
                    places.append(place)
                    places.sort()

    # Row 117: the same, where what the image carries is not in this scan's table
    # (`support: not_established`). Not set aside -- nothing says it cannot -- but named, and
    # the headline withheld for it (_unestablished_negotiation).
    unsure: dict[str, list[str]] = {}
    for item in scan_result.get("library_support_findings") or []:
        if item.get("support") == "not_established":
            for place in item.get("group_places") or []:
                unsure.setdefault(place, []).append(
                    f"{item['image']} ({item['path']}:{item['line']})")
    for name, items in uses.items():
        family = family_of.get(name)
        if family not in pqc or family in set_aside or not unsure:
            continue
        places = {f"{i['path']}:{i['line']}" for i in items}
        if places <= set(unsure):
            notes.setdefault(family, {})["negotiation_not_established_by"] = sorted(
                {image for place in places for image in unsure[place]})

    # A family found only in test code says so on its finding, and a post-quantum one is
    # not counted as deployed: the CBOM already marked it `scope: excluded` while the
    # summary said hybrid_partial (ZA-OPRAVYANE row 62). Never the other way round: test-only
    # classical still counts as vulnerable.
    # Row 521: by family, over every name of it. A composite ML-DSA-44-Ed25519 key in a test
    # fixture is a name of the ML-DSA family; once fixture files carried the flag, it marked the
    # whole family test-only and set aside ML-DSA used outside tests.
    by_family: dict[str, list[dict[str, Any]]] = {}
    for name, items in uses.items():
        if family_of.get(name):
            by_family.setdefault(family_of[name], []).extend(items)
    for family, items in by_family.items():
        if all(i.get("in_test_code") for i in items):
            notes.setdefault(family, {})["in_test_code"] = True
            if family in pqc:
                set_aside.add(family)

    # A private key recoverable from its public key raises the finding of its family,
    # so the finding, weak_count and the severity say what evidence.weak_keys says
    # (ZA-OPRAVYANE row 51: 4*G on P-384 beside an EC finding with weak_key false).
    recoverable: dict[str, list[str]] = {}
    weak_places: dict[tuple[str, int], str] = {}
    for weak in scan_result.get("weak_key_findings") or []:
        said = f"{weak['path']}:{weak['line']} ({weak['scalar']}*G on {weak['curve']})"
        recoverable.setdefault(weak["algorithm"], []).append(said)
        weak_places[(weak["path"], weak["line"])] = said
    # ZA-OPRAVYANE row 155: a self-signed certificate whose signature verifies is signed by
    # the same key, so the signature's family is recoverable too. An issuer's signature is
    # another key and stays as it is.
    for item in scan_result.get("source_code_findings") or []:
        cert = item.get("certificate") or {}
        said = weak_places.get((item.get("path"), item.get("line")))
        if (said and cert.get("self_signature_verified")
                and item.get("algorithm") in cert.get("signature_algorithm", {}).get("families", [])[:1]
                and item.get("algorithm") not in recoverable):
            recoverable[item["algorithm"]] = [f"{said}, the same key that signs this "
                                              f"self-signed certificate"]
    for f in findings:
        if f.raw_value in detected_by_name and detected_by_name[f.raw_value] in recoverable:
            f.weak_key = True
            f.severity = "critical"
            f.reason += (" Private key recoverable from the public key at "
                         + ", ".join(recoverable[detected_by_name[f.raw_value]])
                         + "; see evidence.weak_keys.")

    protected: set[str] = set()
    ppk_files: dict[str, bool] = {}
    with_id: set[str] = set()
    required: set[str] = set()
    for item in uses.get("PPK", []):
        excerpt = item.get("excerpt") or ""
        libreswan = _LIBRESWAN_PPK.search(excerpt)
        optional = bool(_PPK_NOT_REQUIRED.search(excerpt)) or bool(
            libreswan and libreswan.group(1).lower() != "insist")
        ppk_files[item["path"]] = ppk_files.get(item["path"], False) or optional
        if _PPK_ID.search(excerpt):
            with_id.add(item["path"])
        if _PPK_REQUIRED.search(excerpt):
            required.add(item["path"])
    for path in with_id - required:
        ppk_files[path] = True
    if ppk_files:
        # Every use of the family, not any: EC in a second tunnel with no PPK is not
        # covered by the PPK of the first (ZA-OPRAVYANE row 92).
        for name, items in uses.items():
            if name != "PPK" and name in family_of and all(
                    ppk_files.get(i["path"]) is False for i in items):
                protected.add(family_of[name])
        mechanism = family_of.get("PPK")
        if mechanism:
            notes.setdefault(mechanism, {})["protects"] = sorted(protected)
            # Row 526: where the PPK's secret comes from, as far as the files read say.
            inline = [f"{k['path']}:{k['line']}"
                      for k in scan_result.get("embedded_key_findings") or []
                      if k.get("type") == "strongSwan PPK secret"]
            notes[mechanism]["ppk_source"] = (
                f"in the files read: {', '.join(inline)} (a swanctl secrets ppk section holds "
                f"the secret itself -- committed key material, see evidence.embedded_keys)"
                if inline else
                "not in the files read: the secret is configured elsewhere (a secrets file "
                "outside the tree, an include, a plugin) or fetched at run time, for instance "
                "from a QKD key management entity; where it comes from, and how it is "
                "distributed, is not read (a QKD client is out of scope)")
            if not protected and all(ppk_files.values()):
                set_aside.add(mechanism)
                notes[mechanism]["reason"] = (
                    "RFC 8784 postquantum preshared key, configured as optional or switched "
                    "off (ppk_required = no): the exchange falls back to classical key "
                    "derivation when the peer has no PPK, so it protects nothing here.")
    return notes, set_aside, protected


def _read_roles(scan_result: dict[str, Any], tests: bool = True) -> dict[str, dict[str, int]]:
    """Mark each RSA and EC occurrence with the role its line shows, and count them per
    family. Read here, before any level masks the line, so masking never changes a role.
    Comments carry a role but are not counted: what a comment says is not what the code does.
    Nor are identifier rows: a name is too weak to set a role (rel3-rules). Without `tests`, the
    rows outside test code are counted."""
    counts: dict[str, dict[str, int]] = {}
    # Row 692: the classical half of a hybrid named on its own line (strongSwan
    # `ecp521-ke1_mlkem768`, whose row is EC) is read for its role -- key establishment -- but
    # not counted: the hybrid is the line's key exchange, as nginx `X25519MLKEM768` is.
    halves: dict[tuple[Any, Any], set[str]] = {}
    for h in scan_result.get("hybrid_names") or []:
        names = {str(n) for n, _ in h.get("halves") or []}
        if "ECDH" in names:
            names.add("EC")
        elif names & {"X25519", "X448"}:
            names.add("ECDH")
        halves.setdefault((h.get("path"), h.get("line")), set()).update(names)
    for key in ("source_code_findings", "ci_pipeline_findings", "iac_findings",
                "embedded_key_findings"):
        for item in scan_result.get(key) or []:
            # Row 480: verify beside sign. A ci_pipeline step's own `operation` is kept.
            operation = remediation.operation_of(item)
            if operation and "operation" not in item:
                item["operation"] = operation
            role = remediation.role_of(item)
            if role is None:
                continue
            item["role"] = role
            if item.get("algorithm") in halves.get((item.get("path"), item.get("line")), ()):
                continue
            if item.get("evidence_kind") not in ("comment", "identifier") and (tests or not headline.is_test(item)):
                fam = counts.setdefault(item["algorithm"], {
                    "signature": 0, "key_establishment": 0, "undetermined": 0})
                fam[role] += 1
    return counts


def _mark_unread_sizes(scan_result: dict[str, Any]) -> None:
    """ZA-OPRAVYANE row 181: an RSA, DSA, DH or EC occurrence whose line gave no size says
    `key_size: "undetermined"` instead of leaving the field out, which read the same as a
    field nobody looked for. A curve or a parameter set already names the size."""
    for key in ("source_code_findings", "iac_findings"):
        for item in scan_result.get(key) or []:
            if (item.get("algorithm") in SIZED_FAMILIES and "key_size" not in item
                    and not item.get("curve") and not item.get("parameter_set")):
                item["key_size"] = "undetermined"


# -- ML-KEM: offered or preferred (ZA-OPRAVYANE row 185) ----------------------------------
#
# Read from the configured list on the line, never from a connection. SSH: RFC 4253 Sec. 7.1
# (read 01.11.2026) -- "The first algorithm MUST be the preferred (and guessed) algorithm"
# and, failing a common guess, the first algorithm on the CLIENT's list that the server also
# supports is chosen. So the head of an ssh_config list is what that client asks for first,
# and the head of an sshd_config list is the server's preference only. TLS: the position in
# the group list is stated; who decides is the TLS library's setting and is not read here.
_SSH_ORDER_NOTE = {
    "server": ("server's list (sshd_config): under RFC 4253 Sec. 7.1 the client's order "
               "chooses among the algorithms both sides support, so this order does not by "
               "itself decide what a connection uses"),
    "client": ("client's list (ssh_config): under RFC 4253 Sec. 7.1 the first algorithm on "
               "this list that the server also supports is chosen"),
    None: ("whose list this is is not known from the file name; under RFC 4253 Sec. 7.1 the "
           "client's order chooses"),
}
_TLS_ORDER_NOTE = ("position in the configured group list; whether this side's order decides "
                   "the group is set by the TLS library and its server-preference option, "
                   "which is not read")


def _ssh_side(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    if name.startswith("sshd_config"):
        return "server"
    if name.startswith("ssh_config") or path.endswith(".ssh/config"):
        return "client"
    return None


def _order_on_line(path: str, excerpt: str) -> dict[str, Any] | None:
    """Where the first ML-KEM entry stands in an SSH KexAlgorithms or TLS group list on this
    line, or None where the line holds no such list."""
    if detectors._excerpt_is_comment(path, excerpt):
        return None
    ssh = assets._SSH_KEX_SETTING.search(excerpt)
    if ssh:
        value = ssh.group(1)
        prefix, names = value[:1] if value[:1] in "+-^" else "", value.lstrip("+-^").split(",")
        names = [n.strip() for n in names if n.strip()]
        at = next((i for i, n in enumerate(names) if "mlkem" in n.lower()), None)
        if at is None or prefix == "-":
            return None
        order: dict[str, Any] = {"setting": "KexAlgorithms",
                                 "position": at + 1, "of": len(names), "first": names[0],
                                 "preferred": at == 0, "note": _SSH_ORDER_NOTE[_ssh_side(path)]}
        if prefix == "+":
            # sshd_config(5): '+' appends to the default set, which the line does not name.
            order.update(position=None, of=None, first=None, preferred=None,
                         note="appended after the default list, which this line does not "
                              "name: the position is not established; " + order["note"])
        elif prefix == "^":
            order["note"] = ("placed at the head of the default list; " + order["note"])
        return order
    setting = assets._group_setting(excerpt)
    if setting:
        # The setting's one value, not the rest of the line: `curves A:B alpn h2` on an
        # HAProxy bind line, or a trailing comment, is not part of the list.
        value = _GROUP_VALUE.match(excerpt, setting.end())
        names = [n.lstrip("*") for n in re.split(r"[:,/]", value.group(1) if value else "")
                 if n and n[0] not in "-!"]
        names = [n for n in names if assets._GROUP_TOKEN.fullmatch(n)]
        at = next((i for i, n in enumerate(names) if "mlkem" in n.lower()), None)
        if at is None:
            return None
        return {"setting": " ".join(setting.group(0).replace("=", " ").split()),
                "position": at + 1, "of": len(names), "first": names[0],
                "preferred": at == 0, "note": _TLS_ORDER_NOTE}
    return None


_GROUP_VALUE = re.compile(r"""[\s=:(\"']*([^\s;"')]+)""")


def _read_order(scan_result: dict[str, Any]) -> None:
    """Mark each ML-KEM occurrence on a configured list with its place in the order. Read
    here, before any level masks the line, like the roles."""
    for key in ("source_code_findings", "iac_findings"):
        for item in scan_result.get(key) or []:
            if item.get("algorithm") == "ML-KEM" and item.get("evidence_kind") not in (
                    "comment", "ban"):
                order = _order_on_line(item.get("path", ""), str(item.get("excerpt") or ""))
                if order:
                    item["order"] = order


# -- ML-KEM with no classical half (ZA-OPRAVYANE row 555) ---------------------------------
#
# `ssl_ecdh_curve MLKEM768` and Go's `mlkem.GenerateKey768()` were "ML-KEM usage", the same rows as a
# hybrid's ML-KEM half. On the day a weakness in lattices is announced, the places where ML-KEM
# stands alone are the ones whose key exchange it breaks. Pure groups from IANA's TLS Supported
# Groups (MLKEM512, MLKEM768, MLKEM1024) in a group setting; Go's crypto/mlkem constructors and
# crypto/tls's `MLKEM1024` CurveID (pkg.go.dev). Said of the line: Go code that combines ML-KEM with
# a classical KEM by hand elsewhere is not read as a hybrid.
_PURE_MLKEM_GROUP = re.compile(r"mlkem(?:512|768|1024)", re.IGNORECASE)
_GO_MLKEM_ALONE = re.compile(
    r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?:768|1024)\b|"
    r"\btls\.MLKEM(?:512|768|1024)\b")


def _standalone_on_line(path: str, excerpt: str) -> str | None:
    if detectors._excerpt_is_comment(path, excerpt):
        return None
    if path.endswith(".go"):
        m = _GO_MLKEM_ALONE.search(excerpt)
        return (f"{m.group(0)} uses ML-KEM as a KEM of its own on this line, with no classical "
                f"half; a classical KEM combined with it by hand elsewhere in the code is not "
                f"read") if m else None
    setting = assets._group_setting(excerpt)
    if not setting:
        return None
    value = _GROUP_VALUE.match(excerpt, setting.end())
    names = [n.lstrip("*") for n in re.split(r"[:,/]", value.group(1) if value else "")
             if n and n[0] not in "-!"]
    pure = [n for n in names if _PURE_MLKEM_GROUP.fullmatch(n.replace("-", "").replace("_", ""))]
    if not pure:
        return None
    where = " ".join(setting.group(0).replace("=", " ").split())
    return (f"{pure[0]} is offered in {where} as a group of its own: ML-KEM with no classical "
            f"half, so this key exchange rests on ML-KEM alone")


def _mark_standalone_pqc(scan_result: dict[str, Any]) -> None:
    for key in ("source_code_findings", "iac_findings"):
        for item in scan_result.get(key) or []:
            if item.get("algorithm") != "ML-KEM" or item.get("evidence_kind") in ("comment", "ban"):
                continue
            basis = _standalone_on_line(item.get("path", ""), str(item.get("excerpt") or ""))
            if basis:
                item["standalone_pqc"] = True
                item["standalone_basis"] = basis


def _negotiation(scan_result: dict[str, Any], name: str | None) -> dict[str, Any]:
    ordered = [i for i in _in_use(scan_result).get(name or "", []) if i.get("order")]
    if not ordered:
        return {"configured_order_read": False,
                "statement": ("seen in code only, or in a list this scan does not read as an "
                              "order: whether it is negotiated is not established; no "
                              "connection is made")}
    first = [i for i in ordered if i["order"]["preferred"]]
    return {"configured_order_read": True,
            "places": len(ordered), "first_in_list_at": len(first),
            "statement": (f"named in {len(ordered)} configured list(s), first in {len(first)}; "
                          f"see `order` on each occurrence for whose list it is. Configured, "
                          f"not negotiated: no connection is made")}


# -- Present, not enabled (ZA-OPRAVYANE row 183) -------------------------------------------
#
# A family compiled only under a build switch. One switch, verified at the source: OpenSSH
# portable at V_9_9_P1 (53a80ba, 2024-09-20) wraps every XMSS file and the XMSS entries of
# `keyimpls[]` in sshkey.c in `#ifdef WITH_XMSS`, and neither configure.ac nor Makefile.in
# names the macro, so a default build has no XMSS key type. Raised only where the tree has
# a preprocessor condition on the macro and NO other line in any file present names it: a
# `#define`, `-DWITH_XMSS`, `AC_DEFINE`, a CMake or meson line is taken as a possible
# definer and nothing is said. Other gates are not judged.
BUILD_GATES = {"XMSS": "WITH_XMSS"}
_CONDITIONAL = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b")


def _build_gates(repo_path: Path, scan_result: dict[str, Any],
                 findings: list[Any]) -> dict[str, dict[str, Any]]:
    families = {f.algorithm_family for f in findings
                if f.algorithm_family in BUILD_GATES
                and f.classification in ("pqc_ready", "pqc_pre_standard")}
    out: dict[str, dict[str, Any]] = {}
    for family in sorted(families):
        macro = BUILD_GATES[family]
        token = macro.encode()
        conditions: list[str] = []
        other = False
        # The files this scan read or skipped by type: every exclusion the scan made holds,
        # and its own output (left out) is never read back -- a second run with `--out`
        # inside the tree would otherwise find this very sentence and unflag it.
        for rel in sorted(set(scan_result.get("files_read") or [])
                          | set(scan_result.get("files_skipped") or [])):
            try:
                data = (repo_path / rel).read_bytes()
            except OSError:
                continue
            if token not in data:
                continue
            for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), start=1):
                if macro in line:
                    if _CONDITIONAL.match(line):
                        conditions.append(f"{rel}:{n}")
                    else:
                        other = True
        if conditions and not other:
            out[family] = {
                "gate": macro,
                "conditions": len(conditions),
                "first_condition": conditions[0],
                "basis": (f"built only where {macro} is defined: {len(conditions)} "
                          f"preprocessor conditions name it (first at {conditions[0]}), and "
                          f"no other line in the files the scan read or skipped by type does -- no "
                          f"#define, -D{macro}, AC_DEFINE, CMake or meson line. OpenSSH "
                          f"puts every {family} file and key type under this switch (checked "
                          f"at V_9_9_P1), so a default build has no {family}. A builder can "
                          f"still pass -D{macro}; the files cannot show whether one does"),
            }
    return out


def _profile_parameter_sets(result: dict[str, Any], profile: str) -> None:
    """ZA-OPRAVYANE row 210: ML-KEM-768 under au-ism read `pqc_ready` with nothing said, though
    the ISM approves it only until 2030. The classification stays (detection is the same under
    every profile); the finding and its role's part quote what the profile says of each
    parameter set read, with the places."""
    limits = profiles.PROFILES.get(profile, {}).get("parameter_sets") or {}
    if not limits:
        return
    places: dict[str, dict[str, list[str]]] = {}
    for items in result["evidence"].values():
        for item in items:
            if (not isinstance(item, dict) or not item.get("parameter_set")
                    or item.get("evidence_kind") in ("comment", "ban")):
                continue
            name = profiles.parameter_set_name(item)
            if name in limits:
                places.setdefault(item["algorithm"], {}).setdefault(name, []).append(
                    f"{item['path']}:{item['line']}")
    kinds = {a["family"]: a["kind"] for a in known_algorithms()}
    for finding in result["findings"]:
        family = finding["algorithm_family"]
        if family not in places or finding.get("classification") != "pqc_ready":
            continue
        said = [{"parameter_set": name, "standing": limits[name], "profile": profile,
                 "places": where} for name, where in sorted(places[family].items())]
        finding["profile_parameter_sets"] = said
        part = {"key_exchange": "key_establishment",
                "signature": "signature"}.get(kinds.get(family, ""))
        if part:
            result["summary"]["by_role"][part].setdefault("profile_parameter_sets", []).extend(said)


def _with_providers(finding: dict[str, Any], providers: dict[str, set[str]],
                    detected_by_name: dict[str, str],
                    pins: dict[str, dict[str, set[str]]] | None = None,
                    fips: dict[str, set[str]] | None = None,
                    parameter_sets: dict[str, set[str]] | None = None) -> dict[str, Any]:
    family = detected_by_name.get(finding.get("raw_value"))
    if family in providers:
        finding["providers"] = sorted(providers[family])
    if (parameter_sets or {}).get(family):
        finding["parameter_sets"] = sorted(parameter_sets[family],
                                           key=lambda p: (len(p), p))
    # One version per provider, or none: two pins for the same provider are not chosen.
    pinned = {name: next(iter(said)) for name, said in ((pins or {}).get(family) or {}).items()
              if len(said) == 1}
    if pinned:
        finding["provider_pins"] = pinned
    if (fips or {}).get(family):
        finding["fips_provider_configured_in"] = sorted(fips[family], key=_by_place)
    return finding


def _by_place(where: str) -> tuple[str, int]:
    path, _, line = where.rpartition(":")
    return path, int(line) if line.isdigit() else 0


def _with_replacement(finding: dict[str, Any],
                      roles: dict[str, dict[str, int]] | None = None,
                      profile: str = "nist") -> dict[str, Any]:
    suggestion = remediation.suggest(finding, (roles or {}).get(finding.get("algorithm_family")),
                                     profile)
    if suggestion is not None:
        finding["replacement"] = suggestion
    # A family the chosen profile recommends beyond NIST's standards (ZA-OPRAVYANE row 101:
    # Classic McEliece under de-bsi read only "candidate").
    said = profiles.standing(profile, finding.get("algorithm_family"))
    if said:
        finding["profile_standing"] = said
    return finding

