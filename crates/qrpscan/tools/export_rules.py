r"""Export qrp-mcp's rule tables to JSON for the Rust engine (data, not code).

Run with the reference venv:  venv-0570\Scripts\python.exe -I export_rules.py OUT.json
The tables are read from the installed qrp-mcp at run time, so the Rust engine carries the
same patterns, in the same order, as the version that produced the reference outputs.
"""
import json, re, sys
import qrp_mcp
import qrp_mcp.detectors as d
import qrp_mcp.assets as a
import qrp_mcp.certificates as c
import qrp_mcp.openpgp as pgp
import qrp_mcp.opcua as opcua
import qrp_mcp.dnssec as dnssec
import qrp_mcp.libcalls as libcalls
import qrp_mcp.registry as registry
import qrp_mcp.secsettings as ss
import qrp_mcp.jskeys as jskeys
import qrp_mcp.oldtls as oldtls
import qrp_mcp.protover as protover
import qrp_mcp.versionrole as versionrole
import qrp_mcp.serverxml as serverxml


def rx(p):
    flags = p.flags
    prefix = ("i" if flags & re.I else "") + ("m" if flags & re.M else "") + ("s" if flags & re.S else "")
    if flags & re.X:
        raise SystemExit("verbose pattern not supported: " + p.pattern[:80])
    return {"pattern": p.pattern if isinstance(p.pattern, str) else p.pattern.decode("latin-1"),
            "flags": prefix, "bytes": isinstance(p.pattern, bytes)}


out = {
    "qrp_mcp_version": qrp_mcp.__version__,
    "patterns": [{"algorithm": alg, "description": desc, **rx(p), "literals": list(lits) if lits else []}
                 for alg, desc, p, lits in d._FILTERED_PATTERNS],
    "libraries": [{"lang": lib.lang, "modules": list(lib.modules), "family": lib.family, "curve": lib.curve,
                   "what": lib.what, "classes": list(lib.classes), "functions": list(lib.functions),
                   "methods": list(lib.methods), "binds": list(lib.binds), "import_row": lib.import_row,
                   "go_names": dict(lib.go_names), "skip_sub": list(lib.skip_sub),
                   # qrp-mcp 0.59.0 (rows 641, 636): C entries' family and size from the file.
                   **({"family_in_file": [list(x) for x in lib.family_in_file]}
                      if getattr(lib, "family_in_file", ()) else {}),
                   **({"size_in_file": lib.size_in_file} if getattr(lib, "size_in_file", None) else {}),
                   # Row 894: ethers v5's `utils`.
                   **({"namespaces": list(lib.namespaces)} if getattr(lib, "namespaces", ()) else {}),
                   **({"dot_only": True} if getattr(lib, "dot_only", False) else {}),
                   # The entries that libpaths.py reads.
                   **({"exact": True, "curves": lib.curves, "sized": lib.sized, "needs": list(lib.needs), "never": list(lib.never),
                       "given": list(lib.given)} if getattr(lib, "exact", False) else {})}
                  for lib in libcalls.LIBRARIES],
    # Row 1021: secsettings.py's patterns and tables.
    "secsettings": {**{n: rx(getattr(ss, n)) for n in ("_WIFI", "_WIFI_SETTING", "_SNMP", "_WORD", "_USM", "_SMB_GLOBAL",
                                                       "_SMB_SETTING", "_CHANNEL", "_SSH1", "_ANY", "_STRONG")},
                    "wifi_known": sorted(ss._WIFI_KNOWN), "auth": ss._AUTH, "priv": ss._PRIV, "usm_auth": ss._USM_AUTH,
                    "usm_priv": ss._USM_PRIV, "mq_ssl3": ss._MQ_SSL3},
    # Row 1020: oldtls.py's patterns.
    "oldtls": {**{n: rx(p) for n, p in vars(oldtls).items() if isinstance(p, re.Pattern)},
               **{n: rx(p) for n, p in {**oldtls._LISTS, **oldtls._LISTS_1015, **oldtls._BANS_1015}.items()}},
    # Row 1074: what a protocol version is called.
    "versionrole": {"_NAME": rx(versionrole._NAME)},
    # Row 1015: the patterns of protover.py and jskeys.py.
    "protover": {n: rx(p) for n, p in vars(protover).items() if isinstance(p, re.Pattern)},
    "jskeys": {n: rx(p) for n, p in vars(jskeys).items() if isinstance(p, re.Pattern)},
    # Row 1022: serverxml.py's patterns and the settings it reads.
    "serverxml": {"attributes": serverxml.ATTRIBUTES, "texts": serverxml.TEXTS,
                  "patterns": {n: rx(p) for n, p in vars(serverxml).items() if isinstance(p, re.Pattern)}},
    # Row 1048: who owns a module and where it is served from.
    "owner_names": [rx(p) for p in d._OWNER_NAMES],
    "jca": {"call": rx(d._JCA_CALL), "name_family": dict(d._JCA_NAME_FAMILY)},
    "pem_labels": dict(registry.table()["pem_labels"]),
    "claim": {
        "excluded_dirs": sorted(d.EXCLUDED_DIRS),
        "source_extensions": sorted(d.SOURCE_EXTENSIONS),
        "config_extensions": sorted(d.CONFIG_EXTENSIONS),
        "config_filenames": sorted(d.CONFIG_FILENAMES),
        "config_filename_pattern": rx(d.CONFIG_FILENAME_PATTERN),
        "config_directories": sorted(d.CONFIG_DIRECTORIES),
        "dotenv_name": rx(d.DOTENV_NAME),
        "dotnet_config_name": rx(d.DOTNET_CONFIG_NAME),
        "crypto_policies_dir": d.CRYPTO_POLICIES_DIR,
        "iac_extensions": sorted(d.IAC_EXTENSIONS),
        "certificate_extensions": sorted(c.CERTIFICATE_EXTENSIONS),
        "manifest_filenames": sorted(a.MANIFEST_FILENAMES),
        "nuget_filenames": sorted(a._NUGET_FILENAMES),
        "nuget_suffixes": sorted(a._NUGET_SUFFIXES),
        "resolved_names": sorted(a._RESOLVED_NAMES),
        "suffix_ecosystems": sorted(a._SUFFIX_ECOSYSTEMS),
        "project_lock": rx(a._PROJECT_LOCK),
        "lockfiles": sorted(a._LOCKFILES),
        "openpgp_key_extensions": sorted(pgp.KEY_EXTENSIONS),
        "vboot_key_extensions": sorted(d.VBOOT_KEY_EXTENSIONS),
        "byte_array_key_name": rx(d.BYTE_ARRAY_KEY_NAME),
        "defconfig_name": rx(d.DEFCONFIG_NAME),
        "device_tree_extensions": sorted(d.DEVICE_TREE_EXTENSIONS),
        "template_suffixes": list(d.TEMPLATE_SUFFIXES),
        "template_documents": sorted(d.TEMPLATE_DOCUMENTS),
        "ci_config_filenames": sorted(d.CI_CONFIG_FILENAMES),
        "codeowners_locations": list(d.CODEOWNERS_LOCATIONS),
        "config_filename": d.CONFIG_FILENAME,
        "sniff_extensions": list(opcua.SNIFF_EXTENSIONS),
        "opcua_marker": opcua.SNIFF_MARKER.decode(),
        "android_nsc_marker": d.ANDROID_NSC_MARKER.decode(),
        "zone_file_name": rx(dnssec.ZONE_FILE_NAME),
        "dnssec_key_file_name": rx(dnssec.KEY_FILE_NAME),
        "zone_file_start": rx(dnssec.ZONE_FILE_START),
        "key_peek_max_bytes": c.KEY_PEEK_MAX_BYTES,
        "key_header": rx(c._KEY_HEADER),
        "key_body_line": rx(c._KEY_BODY_LINE),
        "key_body_min_chars": c.KEY_BODY_MIN_CHARS,
        "test_dirs": sorted(d._TEST_DIRS),
        "test_file": rx(d._TEST_FILE),
        "test_path_rule": d.TEST_PATH_RULE,
    },
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)
print(len(out["patterns"]), "patterns")
