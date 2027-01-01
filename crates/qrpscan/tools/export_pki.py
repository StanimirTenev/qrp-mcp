r"""Export the tables qrp-mcp 0.57.0's certificate, key and OpenPGP readers use (data, not code).

Run with the reference venv:  venv-0570\Scripts\python.exe -I export_pki.py OUT.json
`cryptography_oid_names` is the name `cryptography` gives an object identifier
(`ObjectIdentifier._name`), which qrp-mcp prints as a certificate's signature name."""
import json, sys
import qrp_mcp
from qrp_mcp import certificates as c, oids, classifier, cyclonedx, keydetails, openpgp
from cryptography.hazmat._oid import _OID_NAMES

out = {
    "qrp_mcp_version": qrp_mcp.__version__,
    "oids": {k: {"families": list(v[0]), "name": v[1]} for k, v in oids.OIDS.items()},
    "oid_families": [list(e) for e in classifier._OID_FAMILIES],
    "composite_ml_dsa": {k: {"name": v[0], "halves": [list(h) for h in v[2]]} for k, v in oids.COMPOSITE_ML_DSA.items()},
    "pqc_oid": [[list(k), v] for k, v in cyclonedx._PQC_OID.items()],
    "cryptography_oid_names": {o.dotted_string: n for o, n in _OID_NAMES.items()},
    "label_algorithms": c._LABEL_ALGORITHMS,
    "ssh_key_types": c._SSH_KEY_TYPES,
    "openssh_key_types": {k: list(v) for k, v in c._OPENSSH_KEY_TYPES.items()},
    "pkcs12_pbe": {k: list(v) for k, v in c._PKCS12_PBE.items()},
    "pkcs12_key_bags": sorted(c._PKCS12_KEY_BAGS),
    "pkcs12_markers": sorted(c._PKCS12_MARKERS),
    # Row 1023: keydetails.py's tables.
    "curve_oids": {k: list(v) for k, v in c.CURVE_OIDS.items()},
    "key_locks": {k: [list(v[0]), v[1]] for k, v in keydetails._LOCKS.items()},
    "openpgp": {"algorithms": openpgp._ALGORITHMS, "hashes": openpgp._HASHES,
                "curves": {k.hex(): list(v) for k, v in openpgp._CURVES.items()}},
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# indirection.py: _vocabulary() and detectors._VALUE_FAMILY (for _is_algorithm_name).
from qrp_mcp import indirection, detectors
out["indirection"] = {"vocabulary": sorted(indirection._vocabulary()),
                      "value_family": dict(detectors._VALUE_FAMILY)}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# remediation.role_of / operation_of, and the classifier's tables (classify_algorithm).
from qrp_mcp import remediation, classifier as K
def _rx(p):
    import re as _re
    return {"pattern": p.pattern, "flags": ("i" if p.flags & _re.I else "")}
out["roles"] = {
    "role_families": list(remediation.ROLE_FAMILIES),
    "operation_families": list(remediation.OPERATION_FAMILIES),
    "pq_signature_families": sorted(remediation.PQ_SIGNATURE_FAMILIES),
    "signature": _rx(remediation._SIGNATURE), "key_establishment": _rx(remediation._KEY_ESTABLISHMENT),
    "ike_proposal_line": _rx(remediation._IKE_PROPOSAL_LINE), "generic_rsa": _rx(remediation._GENERIC_RSA),
    "cipher_list": _rx(remediation._CIPHER_LIST), "operation": _rx(remediation._OPERATION),
    "excerpt_limit": remediation._EXCERPT_LIMIT, "either_name": remediation._EITHER_NAME,
}
out["classifier"] = {
    "public_key_families": [list(e) for e in K._PUBLIC_KEY_FAMILIES],
    "pqc_schemes": {k: list(v) for k, v in K._PQC_SCHEMES.items()},
    "pqc_unsafe": list(K._PQC_UNSAFE), "broken_note": K._BROKEN_NOTE,
    "pre_standard_note": K._PRE_STANDARD_NOTE,
    "structured_lattice_noted": sorted(K._STRUCTURED_LATTICE_NOTED),
    "structured_lattice_note": K._STRUCTURED_LATTICE_NOTE,
    "weak_tokens": [list(e) for e in K._WEAK_TOKENS], "weak_family": K._WEAK_FAMILY,
    "symmetric_tokens": [list(e) for e in K._SYMMETRIC_TOKENS],
    "hash_tokens": [list(e) for e in K._HASH_TOKENS], "draft_notes": K._DRAFT_NOTES,
    "wordlike_suffix": K._WORDLIKE_SUFFIX, "severity_rank": K._SEVERITY_RANK,
    "min_bits": K._MIN_BITS, "broken_in_public_bits": K._BROKEN_IN_PUBLIC_BITS,
    "record": K._RECORD, "tables": K._TABLES, "sp800_131a": K._SP800_131A,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# detectors' row tags after the reading (_tag_parameter_sets, _acme_key_sizes, _tag_curves).
from qrp_mcp import ike
out["tags"] = {
    "parameter_sets": {k: _rx(v[0]) for k, v in detectors._PARAMETER_SETS.items()},
    "nist_curve": _rx(detectors._NIST_CURVE), "nist_curve_oid": _rx(detectors._NIST_CURVE_OID),
    "curve_of_oid": detectors._CURVE_OF_OID, "secp256k1": _rx(detectors._SECP256K1),
    "secp256k1_only": _rx(detectors._SECP256K1_ONLY), "secp256k1_rule": detectors.SECP256K1_RULE,
    "brainpool": _rx(detectors._BRAINPOOL_CURVE), "curve_size": detectors._CURVE_SIZE,
    "ecdsa_size_name": _rx(detectors._ECDSA_SIZE_NAME), "dotnet_ec_size": _rx(detectors._DOTNET_EC_SIZE),
    "acme_key_type": detectors.ACME_KEY_TYPE, "acme_value": _rx(detectors._ACME_VALUE),
    "ike_keyword": _rx(ike._KEYWORD), "strongswan_groups": ike.STRONGSWAN_GROUPS,
    "ike_groups": {str(k): list(v) for k, v in ike.IKE_GROUPS.items()},
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# key_size_on_line and the rule loop's curve tables.
from qrp_mcp import registry
out["sizes"] = {
    "key_size": _rx(detectors._KEY_SIZE), "key_size_generic": _rx(detectors._KEY_SIZE_GENERIC),
    "modp_group": _rx(detectors._MODP_GROUP), "dh_named_group": _rx(detectors._DH_NAMED_GROUP),
    "cryptgenkey_hex": _rx(detectors._CRYPTGENKEY_HEX), "dkim_key": _rx(detectors._DKIM_KEY),
    "sizes": sorted(registry._SIZES), "digest_lengths": sorted(detectors._DIGEST_LENGTHS),
    "dnssec_curves": {k: list(v) for k, v in detectors.DNSSEC_CURVES.items()},
    "pairing_curves": detectors.PAIRING_CURVES,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# assets.scan_protocols / scan_security_level (the per-line asset loop).
from qrp_mcp import assets as A
out["protocols"] = {
    "tls_version": _rx(A._TLS_VERSION), "tls_context": _rx(A._TLS_CONTEXT),
    "ssh_protocol": _rx(A._SSH_PROTOCOL), "ssh_key_line": _rx(A._SSH_KEY_LINE),
    "version_macro": _rx(A._VERSION_MACRO), "deprecated_tls": sorted(A._DEPRECATED_TLS),
    "method_function": _rx(A._METHOD_FUNCTION), "ssl_protocol_all": _rx(A._SSL_PROTOCOL_ALL),
    "all_versions": list(A._ALL_VERSIONS), "bare_tls_version_setting": _rx(A._BARE_TLS_VERSION_SETTING),
    "protocol_words": list(A._PROTOCOL_WORDS), "host_pattern_start": _rx(A._HOST_PATTERN_START),
    "comment_start": list(A._COMMENT_START), "seclevel_setting": _rx(A.SECLEVEL_SETTING),
    "seclevel_says": {str(k): v for k, v in A._SECLEVEL_SAYS.items()},
}
for k in ("tls_version", "tls_context", "ssh_protocol", "ssh_key_line", "method_function", "ssl_protocol_all"):
    p = getattr(A, {"tls_version": "_TLS_VERSION", "tls_context": "_TLS_CONTEXT", "ssh_protocol": "_SSH_PROTOCOL",
                    "ssh_key_line": "_SSH_KEY_LINE", "method_function": "_METHOD_FUNCTION",
                    "ssl_protocol_all": "_SSL_PROTOCOL_ALL"}[k])
    import re as _re
    if p.flags & (_re.M | _re.S | _re.X):
        raise SystemExit(f"flags not exported for {k}")
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# assets.scan_static_rsa_kex, scan_tls_groups, scan_ssh_kex.
out["kex"] = {
    "static_rsa": _rx(A._STATIC_RSA), "other_kex": sorted(A._OTHER_KEX),
    "classical_groups": A.CLASSICAL_GROUPS, "group_token": _rx(A._GROUP_TOKEN),
    "group_constant": _rx(A.GROUP_CONSTANT), "constant_definition": _rx(A._CONSTANT_DEFINITION),
    "tls_group_setting": _rx(A._TLS_GROUP_SETTING), "haproxy_line": _rx(A._HAPROXY_LINE),
    "nts_line": _rx(A._NTS_LINE), "nts_curves": _rx(A._NTS_CURVES), "nts_value": _rx(A._NTS_VALUE),
    "haproxy_curves": _rx(A._HAPROXY_CURVES), "classical_ssh_kex": A.CLASSICAL_SSH_KEX,
    "ssh_kex_setting": _rx(A._SSH_KEX_SETTING),
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# scan_ci_file: signing and public-key encryption commands.
out["ci"] = {
    "signing": [[t, _rx(p)] for t, p in detectors.SIGNING_COMMAND_PATTERNS],
    "encryption": [[t, _rx(p)] for t, p in detectors.ENCRYPTION_COMMAND_PATTERNS],
    "windows_tools": sorted(detectors._WINDOWS_SIGNING_TOOLS), "script_comment": _rx(detectors._SCRIPT_COMMENT),
    "signing_digest": {k: _rx(v) for k, v in detectors._SIGNING_DIGEST.items()},
    "strong_name_modes": [[m, _rx(r)] for m, r in detectors._STRONG_NAME_MODES],
    "signing_script_extensions": sorted(detectors.SIGNING_SCRIPT_EXTENSIONS | {".ps1", ".psm1"}),
    "public_key_encryption": detectors.PUBLIC_KEY_ENCRYPTION,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# cyclonedx.build's tables (phase 2b).
from qrp_mcp import cyclonedx as X, assets as A2
out["cbom"] = {
    "primitive_by_kind": X._PRIMITIVE_BY_KIND, "kem_families": sorted(X._KEM_FAMILIES),
    "primitive_by_family": X._PRIMITIVE_BY_FAMILY, "oid_by_family": X._OID_BY_FAMILY,
    "pqc_category": [[list(k), v] for k, v in X._PQC_CATEGORY.items()],
    "shor_broken": sorted(X._SHOR_BROKEN), "ifc_ffc_strength": {str(k): v for k, v in X._IFC_FFC_STRENGTH.items()},
    "ifc_ffc": sorted(X._IFC_FFC), "ecc": sorted(X._ECC), "ecc_strength": [list(e) for e in X._ECC_STRENGTH],
    "fixed_strength": X._FIXED_STRENGTH, "fixed_curve": X._FIXED_CURVE, "fixed_size": X._FIXED_SIZE,
    "group_size": _rx(X._GROUP_SIZE), "ssh_modp": X._SSH_MODP,
    "functions_by_primitive": X._FUNCTIONS_BY_PRIMITIVE, "functions_by_family": X._FUNCTIONS_BY_FAMILY,
    "protocol_fields": list(X._PROTOCOL_FIELDS), "cdx_protocols": sorted(X._CDX_PROTOCOLS),
    "provider_validation": X.PROVIDER_VALIDATION, "window_not_carried": X.WINDOW_NOT_CARRIED,
    "target_basis": X.TARGET_BASIS, "curve_bits": X._CURVE_BITS,
    "tls_hybrids": sorted(X._TLS_HYBRIDS),
    "occurrence_fields": [list(f) for f in X._OCCURRENCE_FIELDS],
    "tls_groups": {"iana": X._IANA_GROUPS, "classical": sorted(X.CLASSICAL_GROUPS)}, "not_algorithms": sorted(X._NOT_ALGORITHMS),
    "composites": {k: list(v) for k, v in X._COMPOSITES.items()},
    "tls_setting_note": A2.TLS_SETTING_NOTE,
    "pq_operation_families": sorted(detectors.PQ_OPERATION_FAMILIES),
    "spec_version": X.SPEC_VERSION,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# coverage.py: the claims block, the corpus pin's git guard (phase 2b).
from qrp_mcp import coverage as CV, control as CT
out["coverage_text"] = {
    "axes": CV.AXES, "out_of_scope_by_design": CV.OUT_OF_SCOPE_BY_DESIGN,
    "control_absent": CV.CONTROL_ABSENT, "not_run": CT.not_run(), "pin_absent": CV.PIN_ABSENT,
    "disarmed": list(CV._DISARMED), "repo_program_keys": CV._REPO_PROGRAM_KEYS,
    "repo_scopes": sorted(CV._REPO_SCOPES),
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
out["coverage_text"].update({"reasons": CV.REASONS, "supplier_declaration": CV.SUPPLIER_DECLARATION,
                             "link_stub": detectors._LINK_STUB, "excluded_paths_listed": CV.EXCLUDED_PATHS_LISTED})
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# remediation.suggest (profile nist) and detectors._attach_providers (phase 2b).
out["remediation"] = {
    "by_family": remediation._BY_FAMILY, "weak": remediation._WEAK, "unstandardised_pqc": remediation._UNSTANDARDISED_PQC,
    "hybrid": remediation._HYBRID, "weak_rsa": remediation._WEAK_RSA, "sources": {k: list(v) for k, v in remediation.SOURCES.items()},
}
out["providers"] = {"patterns": [[n, _rx(p)] for n, p in detectors.PROVIDER_PATTERNS], "group": detectors._PROVIDER_GROUP}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
out["tls_termination"] = {"statement": A2.TLS_TERMINATION, "setting_note": A2.TLS_SETTING_NOTE,
                          "comment_start": list(A2._COMMENT_START)}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)

# The rule loop's identifier tests (rows 368, 421, 463) (phase 2b).
import re as _re2
def _rxf(p):
    f = ""
    if p.flags & _re2.I: f += "i"
    if p.flags & _re2.M: f += "m"
    if p.flags & _re2.S: f += "s"
    return {"pattern": p.pattern, "flags": f}
out["identifiers"] = {
    "switch_name": _rxf(detectors._SWITCH_NAME), "switch_name_camel": _rxf(detectors._SWITCH_NAME_CAMEL),
    "assigned_after_name": _rxf(detectors._ASSIGNED_AFTER_NAME), "string_literal": _rxf(detectors._STRING_LITERAL),
    "defines": _rxf(detectors._DEFINES), "assigned_names": _rxf(detectors._ASSIGNED_NAMES),
    "declared_before": r"[\w\s.<>\[\],?]*", "assignment_follows": r"\s*=(?!=)",
    "sha1_compound_name": detectors.SHA1_COMPOUND_NAME, "pqc_names": sorted(detectors._pqc_names()),
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
out["join_imports"] = {"py_import": _rxf(A2._PY_IMPORT), "js_import": _rxf(A2._JS_IMPORT), "js_suffixes": list(A2._JS_SUFFIXES)}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
out["join_imports"]["py_import_names"] = A2._PY_IMPORT_NAMES
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
D = detectors
out["ban"] = {k: _rxf(getattr(D, n)) for k, n in (
    ("denial_words", "_DENIAL_WORDS"), ("algorithm_list_line", "_ALGORITHM_LIST_LINE"),
    ("condition_opener", "_CONDITION_OPENER"), ("rejection_test", "_REJECTION_TEST"),
    ("test_def", "_TEST_DEF"), ("docstring_open", "_DOCSTRING_OPEN"), ("nested_def", "_NESTED_DEF"),
    ("rejection_with", "_REJECTION_WITH"), ("switch_set_off", "_SWITCH_SET_OFF"),
    ("switch_echoed_off", "_SWITCH_ECHOED_OFF"), ("disable_cmdlet", "_DISABLE_CMDLET"),
    ("ssh_removal_list", "_SSH_REMOVAL_LIST"), ("kconfig_not_set", "_KCONFIG_NOT_SET"),
    ("remove_define", "_REMOVE_DEFINE"))}
out["ban"]["negated_call"] = r"!\s*\w+\s*\("
out["ban"]["entry_stops"] = ",;:=([{ \t\"'"
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
