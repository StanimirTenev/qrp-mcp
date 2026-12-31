r"""Export the tables phase 2c ports (data, not code) from the installed qrp-mcp 0.57.0.

Run with the reference venv:  venv-0570\Scripts\python.exe -I export_2c.py OUT.json
"""
import json, sys
from pathlib import Path
import qrp_mcp.detectors as d
import qrp_mcp.ike as ike


def rx(p):
    flags = ""
    import re
    if p.flags & re.I: flags += "i"
    if p.flags & re.M: flags += "m"
    if p.flags & re.S: flags += "s"
    return {"pattern": p.pattern, "flags": flags}


out = {}
out["suite_table"] = json.loads((Path(d.__file__).with_name("data") / "tls_cipher_suites.json")
                                .read_text(encoding="utf-8"))["openssl_to_iana"]
out["hybrids"] = {k: [v[0], [list(h) for h in v[1]]] for k, v in d.HYBRIDS.items()}
out["hybrid_name"] = rx(d._HYBRID_NAME)
out["strongswan_groups"] = sorted(ike.STRONGSWAN_GROUPS)
out["registry_hybrid"] = rx(d._REGISTRY_HYBRID)
out["registry_pq_half"] = [[rx(p)["pattern"], rx(p)["flags"], fam] for p, fam, _ in d._REGISTRY_PQ_HALF]
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

import qrp_mcp.scan as s
texts = {}
for name in ("LISTENERS_MEANING", "LIBRARY_DEFAULT_KEY_EXCHANGE", "LIBRARY_DEFAULT_KEY_EXCHANGE_IN_PART",
             "KEY_EXCHANGE_NOT_SET", "KEY_EXCHANGE_NOT_SET_HERE"):
    texts[name] = getattr(s, name)
out["texts"] = texts
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# Phase 2c step 4: signing keys (_generated_keys, _link_signing_keys, _link_recipient_key,
# _recipient_file) and the chosen_outside_files readers. Patterns by name, compiled as Python has them.
RX = ["_OPTION_WITH_VALUE", "_KEY_FILE", "_SIGNING_KEY_ARG", "_SIGNING_ALGO_ARG", "_KEY_URI",
      "_PIN_ATTRIBUTE", "_KEY_ENGINE", "_TPM2_SCHEME", "_JAVA_PKCS11", "_P11_MECHANISM",
      "_WHOLE_VARIABLE", "_GEN_IMGTOOL", "_GEN_GENPKEY", "_GEN_GENRSA", "_GEN_ECPARAM", "_GEN_SSH",
      "_SSH_SIGN_KEY", "_CERT_KEY_OPTION", "_GEN_REQ_NEWKEY", "_KEYTOOL_GEN", "_KEYTOOL_OPTION",
      "_COSIGN_GEN", "_GPG_QUICK_UID", "_GPG_SIGNER_UID", "_GPG_RECIPIENT_UID", "_GPG_ALGO",
      "_JARSIGNER_KEYSTORE",
      "_RUNTIME_REFERENCE", "_RUNTIME_SETTING", "_RUNTIME_ASSIGNMENT", "_RUNTIME_CRYPTO_CALL",
      "_RUNTIME_JCA", "_RUNTIME_ENV_NAME", "_NOT_A_CHOICE", "_RUNTIME_DEFAULT", "_SPRING_DEFAULT",
      "_DEFAULT_SHAPE", "_JOSE_DEFAULT", "_CMAKE_VARIABLE", "_GO_STRING_CONST", "_GO_ENV_BY_CONST",
      "_GO_ENVIRON_NAME", "GO_SETTING_BYTES", "_GO_DEBUG_DIRECTIVE", "_GO_MOD_GODEBUG",
      "_GO_MOD_GODEBUG_LINE", "_GO_ENV_SETTING", "CERTIFICATE_REFERENCE_BYTES", "_TF_CERT",
      "_TF_OUTSIDE", "_CFN_CERT", "_CFN_OUTSIDE", "_CFN_NEXT", "_CFN_CERT_RESOURCE", "_CDK_CERT",
      "_ARN_SERVICE", "TIMESTAMP_BYTES", "_OPENSSL_TS_QUERY", "_OPENSSL_DIGEST_FLAG",
      "_OPENSSL_VARIABLE_FLAG", "_RFC3161NG", "_HASHNAME", "_BC_TSP_GENERATE", "_BC_TSP_DECLARED",
      "_OPENSSL_TS_PRINT", "_BC_DIGEST_NAME", "_DOTNET_TSP", "_HASH_ALGORITHM_NAME"]


def rxb(p):
    r = rx(p)
    if isinstance(r["pattern"], bytes):
        r["pattern"] = r["pattern"].decode("latin-1")
    return r


out["rx"] = {n: rxb(getattr(d, n)) for n in RX}
out["remote_signing"] = [[rx(p), where, loc, rx(n) if n is not None else None]
                         for p, where, loc, n in d._REMOTE_SIGNING]
out["remote_sign_bytes"] = [b.decode() for b in d._REMOTE_SIGN_BYTES]
out["runtime_bytes"] = [b.decode() for b in d._RUNTIME_BYTES]
out["tables"] = {
    "gpg_curves": d._GPG_CURVES, "imgtool_types": d._IMGTOOL_TYPES, "ssh_types": d._SSH_TYPES,
    "keytool_algs": d._KEYTOOL_ALGS, "keytool_curves": d._KEYTOOL_CURVES,
    "tpm2_family": d._TPM2_FAMILY, "kms_schemes": sorted(d._KMS_SCHEMES),
    "jarsigner_valued": sorted(d._JARSIGNER_VALUED), "cert_key_order": list(d._CERT_KEY_ORDER),
    "cert_setting_location": d._CERT_SETTING_LOCATION, "digest_names": sorted(d._DIGEST_NAMES),
    "godebug_crypto": list(__import__("qrp_mcp.buildgap", fromlist=["x"])._GODEBUG_CRYPTO),
}
out["texts"].update({"KEY_NOT_READ": d.KEY_NOT_READ, "KEY_LOCATION_UNKNOWN": d.KEY_LOCATION_UNKNOWN,
                     "GPG_UID": d.GPG_UID, "_HASH_NOT_A_VALUE": d._HASH_NOT_A_VALUE,
                     "_HASH_NOT_READ": d._HASH_NOT_READ})
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# chosen_outside_files.meaning is written inline in scan.py: taken from qrp-mcp 0.57.0's own output.
import os
ref = json.load(open(os.environ["QRP_REF_SCAN"], encoding="utf-8"))
out["texts"]["CHOSEN_OUTSIDE_MEANING"] = ref["chosen_outside_files"]["meaning"]
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# Phase 2c step 5: randomness.py (rows 531, 539).
import qrp_mcp.randomness as rnd
R = {}
for n in ("_STRING", "_LITERAL_ARG", "_PY_CALL", "_PY_IMPORT", "_PY_FROM", "_GO_IMPORT",
          "_JAVA_UTIL_IMPORT", "_JAVA_NEW_RANDOM", "_JAVA_NEW_SECURE", "_JAVA_GET_INSTANCE",
          "_JAVA_SET_SEED", "_JS_NODE", "_C_OPENSSL", "_C_EVP_RAND", "_C_SECOND_STRING",
          "_NET_NEW_RANDOM", "_PHP_CALL", "_PHP_DECLARATION", "_CALLED", "_ASSIGNED", "_NAME_PARTS",
          "_NOT_HEADER", "_PQC_CALLED", "_PQC_HANDLE"):
    R[n] = rx(getattr(rnd, n))
out["rnd"] = {
    "rx": R,
    "java_rules": [[rx(p), api, cls] for p, api, cls in rnd._JAVA_RULES],
    "js_rules": [[rx(p), api, cls, extra] for p, api, cls, extra in rnd._JS_RULES],
    "c_rules": [[rx(p), api, cls, extra] for p, api, cls, extra in rnd._C_RULES],
    "net_rules": [[rx(p), api, cls] for p, api, cls in rnd._NET_RULES],
    "suffixes": rnd._SUFFIXES, "file_hints": rnd._FILE_HINTS,
    "py_random": sorted(rnd._PY_RANDOM), "py_secrets": sorted(rnd._PY_SECRETS),
    "py_modules": list(rnd._PY_MODULES), "py_seeding": sorted(rnd._PY_SEEDING),
    "go_exports": {k: sorted(v) for k, v in rnd._GO_EXPORTS.items()},
    "go_seeding": sorted(rnd._GO_SEEDING),
    "java_secure_random_names": sorted(rnd._JAVA_SECURE_RANDOM_NAMES),
    "openssl_drbg": rnd._OPENSSL_DRBG,
    "seen_words": sorted(rnd._SEEN_WORDS), "seen_inside": list(rnd._SEEN_INSIDE),
    "seen_hints": list(rnd._SEEN_HINTS), "key_words": sorted(rnd._KEY_WORDS), "word": rnd._WORD,
    "anchor_classes": sorted(rnd._ANCHOR_CLASSES),
    "pqc_no_draw": sorted(rnd._PQC_NO_DRAW), "pqc_encaps": sorted(rnd._PQC_ENCAPS),
    "pqc_keygen": list(rnd._PQC_KEYGEN),
    "MEANING": rnd.MEANING, "PLACES_MEANING": rnd.PLACES_MEANING, "PQC_MEANING": rnd.PQC_MEANING,
    "COUNTS_MEANING": rnd.COUNTS_MEANING, "NOT_READ": rnd.NOT_READ,
    "FIPS_203": rnd._FIPS_203, "FIPS_204_XI": rnd._FIPS_204_XI,
    "FIPS_204_XI_44": rnd._FIPS_204_XI_44, "FIPS_204_RND": rnd._FIPS_204_RND,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# Phase 2c step 5: adaptive.py (ecosystems, angles, leads, where_to_look) and operations.
import qrp_mcp.adaptive as ad
import qrp_mcp.operations as ops
import qrp_mcp.assets as a
A = {}
for n in ("_DNSSEC_RECORD", "_INCLUDE", "_CONFIG_KEY_SETTING", "_SSH_KEY_SETTING", "_CODE_LOAD",
          "_PATH_JOIN", "_LITERAL_KEY_PATH", "_ENV_KEY_READ", "_JAVA_SECURITY_PROPERTIES",
          "_SWANCTL_CREDENTIAL", "_FIXED_SPACE_SETTING", "_FIXED_SSH_SETTING", "_FIXED_CODE_LOAD",
          "_TEMPLATED"):
    A[n] = rx(getattr(ad, n))
out["adaptive"] = {
    "rx": A,
    "content_rules": [[rx(p), eco] for p, eco in ad._CONTENT_RULES],
    "config_patterns": [[rx(p), eco] for p, eco in ad._CONFIG_PATTERNS],
    "known_operations": {k: list(v) for k, v in ad.KNOWN_OPERATIONS.items()},
    "code_suffixes": {k: list(v) for k, v in ad._CODE_SUFFIXES.items()},
    "found_only": ad._FOUND_ONLY, "not_in_status": sorted(ad._NOT_IN_STATUS),
    "package_ecosystem": ad._PACKAGE_ECOSYSTEM, "config_names": ad._CONFIG_NAMES,
    "config_suffixes": ad._CONFIG_SUFFIXES, "config_dirs": ad._CONFIG_DIRS,
    "key_suffixes": list(ad.KEY_SUFFIXES), "seen_as": {k: sorted(v) for k, v in ad._SEEN_AS.items()},
    "not_a_call_site": list(ad._NOT_A_CALL_SITE), "imports_read": list(ad._IMPORTS_READ),
    "angle_rules": ad.ANGLE_RULES, "lead_rules": ad.LEAD_RULES, "kind_order": list(ad.KIND_ORDER),
    "include_suffixes": list(ad._INCLUDE_SUFFIXES), "not_including": sorted(ad._NOT_INCLUDING),
    "swanctl_dirs": ad._SWANCTL_DIRS, "comment": list(ad._COMMENT),
    "ECOSYSTEMS_MEANING": ad.ECOSYSTEMS_MEANING, "NOT_ATTRIBUTED_MEANING": ad.NOT_ATTRIBUTED_MEANING,
    "ANGLES_MEANING": ad.ANGLES_MEANING, "LEADS_MEANING": ad.LEADS_MEANING,
    "WHERE_MEANING": ad.WHERE_MEANING, "WHERE_ORDER": ad.WHERE_ORDER,
    "catalogue": [{"operation": d["operation"],
                   "ecosystems": [{"ecosystem": e["ecosystem"], "scope": e.get("scope")}
                                  for e in d["ecosystems"]]} for d in ops.catalogue()],
    "operation_closure": ops.closure_section(),
    "py_import": rx(a._PY_IMPORT), "js_import": rx(a._JS_IMPORT), "js_suffixes": list(a._JS_SUFFIXES),
    "dependency_families": {k: list(a.DEPENDENCY_FAMILIES[k]) for k in ("pypi", "npm")},
    "py_module": {p: a._py_module(p) for p in a.DEPENDENCY_FAMILIES["pypi"]},
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# Phase 2c step 6: the remaining top-level keys.
out["step6"] = {"TEST_PATH_RULE": d.TEST_PATH_RULE, "FINGERPRINT_RULES": list(s.FINGERPRINT_RULES),
                "COVERAGE_FINGERPRINT_RULES": list(s.COVERAGE_FINGERPRINT_RULES),
                "TLS_HYBRID_GROUPS": sorted(s._TLS_HYBRID_GROUPS), "LAYERS_GOVERN": s.LAYERS_GOVERN,
                "OIDS_NOT_KNOWN": __import__("qrp_mcp.oids", fromlist=["x"]).NOT_KNOWN}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)

# tls_client_groups (row 530) and trust_stores (rows 517, 556).
TC = {}
for n in ("_CLIENT_HAPROXY", "_CLIENT_HAPROXY_DEFAULT", "_CLIENT_NGINX", "_CLIENT_CURL",
          "_CLIENT_PYTHON", "_CLIENT_GO", "_PY_CLIENT", "_PY_SERVER", "_GO_CLIENT", "_GO_SERVER",
          "_TRUST_PYTHON", "_TRUST_GO", "_GO_READ_FILE", "_TRUST_NGINX"):
    TC[n] = rx(getattr(s, n))
TC["NSC_CERTIFICATES"] = rx(a.NSC_CERTIFICATES)
TC["_XML_COMMENT"] = rx(a._XML_COMMENT)
out["tlsclients"] = {"rx": TC, "CLIENT_GROUPS_MEANING": s.CLIENT_GROUPS_MEANING,
                     "TRUST_STORES_MEANING": s.TRUST_STORES_MEANING}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)
