r"""Export the tables qrp-mcp 0.57.0's dependency readers use (data, not code):
`assets.scan_manifest`, `assets.pinned_versions` and `assets.os_packages`.

Run with the reference venv:
    venv-0570\Scripts\python.exe -I export_deps.py ..\rules\deps.json
Every pattern is written as {"pattern", "flags"}, flags a subset of "ims"; a verbose (re.X)
or ASCII pattern is refused, since the Rust side translates only plain Python syntax."""
import inspect
import json
import keyword
import re
import sys

import qrp_mcp
from qrp_mcp import assets as a


def rx(p: re.Pattern) -> dict:
    if not isinstance(p.pattern, str):
        raise SystemExit(f"bytes pattern refused: {p.pattern!r}")
    if p.flags & (re.X | re.A | re.L):
        raise SystemExit(f"re.X/re.A/re.L pattern refused: {p.pattern!r}")
    flags = "".join(c for c, f in (("i", re.I), ("m", re.M), ("s", re.S)) if p.flags & f)
    return {"pattern": p.pattern, "flags": flags}


def inline(function, literal: str) -> dict:
    """A pattern written inline in a function body: exported only after checking the
    installed source still has it, so a change in qrp-mcp fails here, not silently."""
    if repr(literal) not in inspect.getsource(function) and f'r"{literal}"' not in inspect.getsource(function):
        raise SystemExit(f"inline pattern {literal!r} not found in {function.__name__}")
    return {"pattern": literal, "flags": ""}


REGEXES = [
    "_GEMSPEC_DEP", "_PODSPEC_DEP", "_GO_REQUIRE", "_PY_REQUIREMENT", "_CARGO_DEP",
    "_MAVEN_ARTIFACT", "_GRADLE_DEP", "_GRADLE_MAP", "_GRADLE_BARE", "_GRADLE_LOCK", "_CATALOG_VERSION", "_GEM", "_NUGET_PACKAGE", "_LOCK_NPM_PATH", "_LOCK_YARN",
    "_LOCK_TOML_NAME", "_LOCK_GEM", "_LOCK_PNPM", "_PROJECT_LOCK", "_GO_SUM_LINE",
    "_GO_VENDOR_MODULE", "_GO_MOD_DIRECTIVE", "_GO_REPLACE", "_TOML_TABLE", "_TOML_ARRAY_KEY",
    "_TOML_KEY_VALUE", "_TOML_STRING", "_PEP508", "_INLINE_VERSION", "_KEY_VALUE_TABLES",
    "_CFG_SECTION", "_CFG_KEY", "_PY_TOKEN", "_PY_PIN", "_GO_PIN", "_EXACT_REQUEST",
    "_OS_INSTALL",
    "_LOCK_JSON_KEY", "_LOCK_JSON_VERSION", "_LOCK_YARN_VERSION", "_LOCK_TOML_VERSION", "_RELEASE",
    "_REPOSITORY", "_BARE_VERSION", "_LITERAL_VERSION", "_CARGO_REQUEST", "_RUBY_REQUEST",
    "_RUBY_NAME_END", "_NUGET_NEXT", "_NUGET_VERSION", "_POM_BLOCK", "_POM_GROUP", "_GRADLE_GROUP",
]

out = {
    "qrp_mcp_version": qrp_mcp.__version__,
    "dependency_families": {eco: {pkg: list(f) for pkg, f in table.items()}
                            for eco, table in a.DEPENDENCY_FAMILIES.items()},
    "manifest_filenames": dict(a.MANIFEST_FILENAMES),
    "nuget_suffixes": list(a._NUGET_SUFFIXES),
    "suffix_ecosystems": dict(a._SUFFIX_ECOSYSTEMS),
    "resolved_names": dict(a._RESOLVED_NAMES),
    "nuget_filenames": sorted(a._NUGET_FILENAMES),
    "lockfiles": sorted(a._LOCKFILES),
    "setup_names": sorted(a._SETUP_NAMES),
    "py_keywords": sorted(a._PY_KEYWORDS),
    "setup_keeps": sorted(a._SETUP_KEEPS),
    "os_ecosystem": dict(a._OS_ECOSYSTEM),
    "os_crypto_packages": [{**rx(p), "families": list(f)} for p, f in a._OS_CRYPTO_PACKAGES],
    "regexes": {name.lstrip("_").lower(): rx(getattr(a, name)) for name in REGEXES},
    "exact": {name: rx(p) for name, p in a._EXACT.items()},
    "purl_types": dict(a._PURL_TYPES),
    "inline": {
        "requirement_split": inline(a._requirement_request, r"\s--|\s#"),
        "shell_split": inline(a.os_packages, r"&&|;|\|"),
    },
}
assert a._PY_KEYWORDS == frozenset(keyword.kwlist) - {"None", "True", "False"}
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=1, ensure_ascii=False)
    f.write("\n")
