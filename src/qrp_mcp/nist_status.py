"""NIST's status for one public-key occurrence: what its page "Transition Timelines" says of the
algorithm, the parameter and the use, and from which day (row 1171).

The table is `data/nist_status.json`, copied from NIST's own data file by
tools/nist_transitions.py; no status and no date is written here. The page of 30.12.2026
supersedes the dates of NIST IR 8547 and SP 800-131A, and its dates depend on the curve, the
size and the use, not on the security strength alone.

Three answers, and none of them is silence:

* a record of NIST's applies: its dates. Where the line does not show the use (signing or
  verifying, a new key or an old one), the stricter is taken and both are named (`by_use`);
* a record applies and the line does not show the size, the curve, the group or the padding that
  decides: `not_established`, with every date that is possible. The latest of them is certain,
  and only that one counts as a date (`at_the_latest`);
* NIST has no record of the algorithm or the curve (X25519, X448, secp256k1, brainpool,
  pairing): `no_entry`, with the general rule of the page or the file that reaches it, quoted.

NIST gives no day for a status that is already in force. Such a date is the day of the page's last
update, and `date_as_written` says so.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

TABLE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "data" / "nist_status.json").read_text(encoding="utf-8"))
PAGE_DAY: str = TABLE["last_updated"]
PAGE = f"{TABLE['document']} (last updated {PAGE_DAY})"
RULES = TABLE["rules"]
COMPOSITE = next(c for c in TABLE["records"]["ecdh"]["status"][2]["conditions"] if "(hybrid)" in c)
AS_WRITTEN = (f"in force already: NIST's file gives no day it began; {PAGE_DAY} is the day of the "
              f"page's last update")

# The statement of five US agencies of the same day, for what NIST's file does not name. Read on
# 01.01.2027; the words are fragments of its list and of the sentence after it.
AGENCIES = {
    "document": "ODNI, ONCD, NSA, CISA and NIST, follow-on joint statement on post-quantum "
                "cryptography (30 December 2026)",
    "url": "https://www.cisa.gov/news-events/news/"
           "usg-follow-joint-statement-post-quantum-cryptography",
    "read_on": "2027-01-01",
    "urgency": "the most vulnerable and should be mitigated immediately",
}
_AGENCIES_PAIRING = "Elliptic Curve Pairing-based cryptography"
_AGENCIES_GROUPS = "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)"

_BY_NAME = {n.lower(): value for value, c in TABLE["curves"].items() for n in (value, *c["names"])}
_EDWARDS = {"Ed25519": "edwards25519", "Ed448": "edwards448"}
# A curve written on a line, in the spellings the detectors read.
_CURVE_NAME = re.compile(
    r"brainpool[_-]?P?(?P<bp>\d{3})(?:[rt]1)?|(?<![a-z])ecp(?P<bp2>\d{3})bp|secp(?P<k>\d{3})k1|"
    r"sect(?P<bin>\d{3})(?P<kind>[kr])[12]|(?<![a-z0-9])(?P<kb>[KB]-\d{3})(?!\d)|"
    r"(?:secp|prime|nistp|nist[_ -]?p-?|(?<![a-z])ecp_?|curve_?p-?|(?<![a-z0-9])p[-_]?)"
    r"(?P<p>160|192|224|256|384|521)(?!\d|k1|bp)", re.IGNORECASE)
# RFC 7518, 3.4: ES256 is ECDSA using P-256 and SHA-256, ES384 P-384, ES512 P-521; RFC 8812, 3.2: ES256K is secp256k1.
_JWS = re.compile(r"(?:(?<![A-Za-z0-9])[Ee][Ss]|(?<=[a-z])ES)(?:(?P<k>256[Kk])|(?P<n>256|384|512))(?![0-9A-Za-z])")
_JWS_CURVE = {"256": "P-256", "384": "P-384", "512": "P-521"}
# In COSE the same names do not say the curve (RFC 9053, 2.1).
_COSE = re.compile(r"cose|webauthn|fido", re.IGNORECASE)
_EDWARDS_NAME = re.compile(r"ed[-_]?(25519|448)(?!\d)", re.IGNORECASE)

# RFC 5114's groups: (p, q) of 1024/160, 2048/224 and 2048/256 bits, IKE groups 22, 23 and 24.
# NIST's file quotes "FIPS 186-type domain parameters with (len(p), len(q)) = (2048, 224) or
# (2048, 256)"; it does not write the RFC or the numbers. OpenSSL: DH_get_2048_256(3),
# `dh_2048_256` (EVP_PKEY-DH(7)), `dh_rfc5114:3` (openssl-genpkey(1): 1, 2 and 3 in that order).
_FIPS186_GROUP = re.compile(
    r"(?:\bDH_get_|(?<![A-Za-z0-9])dh_|(?<![A-Za-z0-9])modp_?)"
    r"(?:(?P<small>1024)_?s?160|2048_?s?(?:224|256))(?![0-9])"
    r"|dhx?_rfc5114(?:\s*\(\s*[^,()]+,\s*|\s*[:=]\s*)(?P<n>[123])(?![0-9])", re.IGNORECASE)
# The groups of RFC 3526 and RFC 7919, which NIST's file calls safe-prime groups.
_SAFE_GROUP = re.compile(
    r"(?<![A-Za-z0-9])ffdhe_?(?P<f>\d{4})(?![0-9])"
    r"|(?<![A-Za-z0-9])modp_?(?P<m>\d{3,4})(?![0-9]|_?s?(?:160|224|256)(?![0-9]))"
    r"|diffie-hellman-group(?P<s>1|14|15|16|17|18)-|_MODP_(?P<t>\d{4})_", re.IGNORECASE)
_SSH_BITS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
_IKE_FIPS186 = {22: 1024, 23: 2048, 24: 2048}
_IKE_SAFE = (1, 2, 5, 14, 15, 16, 17, 18)

_OAEP = re.compile(r"oaep", re.IGNORECASE)
_PKCS1 = re.compile(r"pkcs_?\#?1[-_ ]?v?1?[._]?_?5|pkcs1_?padding|rsa1_5|rsaes[-_]pkcs1", re.IGNORECASE)
_X931 = re.compile(r"x9?[._]?31(?:_padding)?(?![0-9])", re.IGNORECASE)
_PSS = re.compile(r"(?<![a-z])pss(?![a-z])|(?<![a-z])ps(?:256|384|512)(?![0-9])", re.IGNORECASE)

_USES = {"sign": "signing", "verify": "verifying a signature",
         "ke-initiate": "establishing a new key", "ke-recompute": "recomputing an established key"}


# -- NIST's rows, as dates ----------------------------------------------------------------


def outcome(row: dict[str, Any]) -> dict[str, str]:
    """`deprecated_after`, and `disallowed_after` or `legacy_use_after`, of one row."""
    out: dict[str, str] = {}
    before = PAGE_DAY                                   # the first status is in force already
    for part in row["timeline"]:
        if part["status"] != "acceptable":
            out[part["status"].replace("-", "_") + "_after"] = before
        before = part.get("until", "")
    return out


def first(dates: dict[str, str]) -> str:
    """The day after which the use is no longer acceptable."""
    return min(dates.values())


def last(dates: dict[str, str]) -> str:
    return max(dates.values())


def _passed(day: date, written: str) -> bool:
    return day.isoformat() > written or day.isoformat() == written == PAGE_DAY


def status(dates: dict[str, str], day: date) -> str:
    said = "due"
    for name, written in sorted(dates.items(), key=lambda d: d[1]):
        if _passed(day, written):
            said = name.removesuffix("_after")
    return said


def words(dates: dict[str, str]) -> str:
    return ", ".join(f"{k.removesuffix('_after').replace('_', ' ')} "
                     + ("already" if v == PAGE_DAY else f"after {v}") for k, v in dates.items())


def _sources(row: dict[str, Any]) -> str:
    said = [", ".join([s["document"], *([f"section {s['section']}"] if "section" in s else []),
                       *([s["table"]] if "table" in s else []),
                       *([f"p. {s['printed_page']}"] if "printed_page" in s else [])])
            for s in row["sources"]]
    return "; ".join(dict.fromkeys(said))


def _parameters(row: dict[str, Any]) -> str:
    out = []
    for name, allowed in (row.get("parameters") or {}).items():
        if isinstance(allowed, list):
            out.append(", ".join(map(str, allowed)))
        else:
            out.append(" and ".join(f"{'from' if k == 'gte' else 'below'} {v} bits"
                                    for k, v in allowed.items()))
    return ", ".join(out)


def _fits(row: dict[str, Any], known: dict[str, Any]) -> bool:
    for name, allowed in (row.get("parameters") or {}).items():
        value = known.get(name)
        if value is None:
            continue
        if isinstance(allowed, list):
            if value not in allowed:
                return False
        elif not (allowed.get("gte", 0) <= value < allowed.get("lt", 1 << 30)):
            return False
    return True


# -- what the row of the scan shows ---------------------------------------------------------


def _canonical(name: str) -> str:
    return _BY_NAME.get(name.lower(), name)


def curves(item: dict[str, Any], family: str) -> list[str]:
    """The curves the row names, NIST's own name where it has one; by the size where only that is
    read. Empty: the curve is not read."""
    if family in _EDWARDS:
        return [_EDWARDS[family]]
    if family == "SM2":
        return ["SM2's 256-bit curve"]
    if family in ("X25519", "X448"):
        return [family]
    if item.get("curve"):
        return [_canonical(str(item["curve"]))]
    text = str(item.get("group") or item.get("excerpt") or "")
    if family == "EdDSA":
        return list(dict.fromkeys("edwards" + n for n in _EDWARDS_NAME.findall(text)))
    out = []
    for m in _CURVE_NAME.finditer(text):
        g = m.groupdict()
        if g["bp"] or g["bp2"]:
            out.append(f"brainpoolP{g['bp'] or g['bp2']}r1")
        elif g["k"]:
            out.append(f"secp{g['k']}k1")
        elif g["p"]:
            out.append(f"P-{g['p']}")
        else:
            out.append(_canonical(m.group(0)))
    if not out and family == "ECDSA" and not _COSE.search(f"{text} {item.get('description') or ''}"):
        out = ["secp256k1" if m["k"] else _JWS_CURVE[m["n"]] for m in _JWS.finditer(text)]
    size = item.get("key_size")
    if not out and family in ("EC", "ECDSA", "ECDH") and isinstance(size, int):
        out = [f"P-{size}" if f"P-{size}" in TABLE["curves"] else f"a {size}-bit curve"]
    return list(dict.fromkeys(out))


def curve_bits(name: str) -> int | None:
    """The size in a curve's name: 255 of X25519, 381 of BLS12-381, 254 of BN254."""
    if name in ("X25519", "XEdDSA"):
        return 255
    found = re.findall(r"(?<!\d)\d{3}(?!\d)", name)
    return int(found[-1]) if found else None


def dh_group(item: dict[str, Any]) -> tuple[str | None, int | None]:
    """(how the domain parameters were made, bits of p), each None where the row does not show it.
    A line that names groups of both kinds is as its FIPS 186-type one."""
    size = item["key_size"] if isinstance(item.get("key_size"), int) else None
    number = item.get("ike_group")
    if number in _IKE_FIPS186:
        return "FIPS 186-type", size or _IKE_FIPS186[number]
    text = str(item.get("group") or item.get("excerpt") or "")
    old = list(_FIPS186_GROUP.finditer(text))
    if old:
        small = any(m["small"] or m["n"] == "1" for m in old)
        return "FIPS 186-type", size or (1024 if small else 2048)
    safe = [_SSH_BITS[m["s"]] if m["s"] else int(m["f"] or m["m"] or m["t"])
            for m in _SAFE_GROUP.finditer(text)]
    if safe or number in _IKE_SAFE:
        return "safe-prime", size or (min(safe) if safe else None)
    return None, size


def security_strength(item: dict[str, Any], family: str) -> int | None:
    """Bits of security strength, by NIST's table of curves or the group a row names; None where
    the row names neither. (The sizes written on a row are read by the caller.)"""
    if family == "DH":
        bits = dh_group(item)[1]
        return None if bits is None else 80 if bits < 2048 else 112 if bits < 3072 else 128
    named = [TABLE["curves"][c]["security_strength"] for c in curves(item, family) if c in TABLE["curves"]]
    return min(named, default=None)


def _rsa_records(category: str, item: dict[str, Any], role: str) -> list[str]:
    """The records an RSA row can be. Two for one role: the padding is not read."""
    text = str(item.get("excerpt") or "")
    if role == "signature":
        return ["rsa-x9-31" if _X931.search(text) else
                "rsassa-pss" if _PSS.search(text) else "rsassa-pkcs1-v1_5"]
    # RFC 5246, 7.4.7.1: a static RSA suite sends the premaster secret under RSAES-PKCS1-v1_5.
    if category == "static_rsa_kex":
        return ["rsa-ke-nonconforming"]
    oaep, pkcs1 = bool(_OAEP.search(text)), bool(_PKCS1.search(text))
    if pkcs1 and not oaep:
        return ["rsa-ke-nonconforming"]
    return ["rsa-oaep"] if oaep and not pkcs1 else ["rsa-oaep", "rsa-ke-nonconforming"]


def _cases(category: str, item: dict[str, Any], family: str,
           role: str) -> list[tuple[str, list[str], dict[str, Any]]]:
    """(what it is, the records it can be, the parameters known) for each thing the row can be.
    Empty: NIST's file has no record of the family."""
    if family == "RSA":
        known = {"modulus_bits": item["key_size"]} if isinstance(item.get("key_size"), int) else {}
        if role == "undetermined":
            # Key generation and the like. Not every RSA key is a key for PKCS #1 v1.5 encryption,
            # so that record is said in a note and does not date the key.
            return [("RSA", ["rsassa-pkcs1-v1_5"], known), ("RSA", ["rsa-oaep"], known)]
        return [("RSA", _rsa_records(category, item, role), known)]
    if family == "DSA":
        return [("DSA", ["dsa"], {})]
    if family == "DH":
        kind, bits = dh_group(item)
        return [("finite-field DH", ["ffdh"], {"domain_parameters": kind, "p_bits": bits})]
    records = {"ECDSA": ["ecdsa"], "ECDH": ["ecdh"], "X25519": ["ecdh"], "X448": ["ecdh"],
               "EdDSA": ["eddsa"], "Ed25519": ["eddsa"], "Ed448": ["eddsa"],
               "EC": {"signature": ["ecdsa"], "key_establishment": ["ecdh"]}.get(
                   role, ["ecdsa", "ecdh"])}.get(family, [])
    return [(TABLE["records"][r]["name"], [r], {"curve": c})
            for r in records for c in (curves(item, family) or [None])]


# -- the answer -----------------------------------------------------------------------------


def _use_ids(record: str) -> tuple[str, str]:
    return (("sign", "verify") if TABLE["records"][record]["function"] == "digital-signature"
            else ("ke-initiate", "ke-recompute"))


def _rows(record: str, use: str, known: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in TABLE["records"][record]["status"] if use in r["uses"] and _fits(r, known)]


def _listed(record: str, known: dict[str, Any]) -> bool:
    return bool(_rows(record, _use_ids(record)[0], known))


def _no_record(name: str, curve: str | None, records: list[str], processing: bool) -> dict[str, Any]:
    """What reaches a curve or a family NIST has no record of: the page's sentence by the curve's
    size, the file's rule for a signature curve by its strength, and the file's record for key
    agreement that does not conform to SP 800-56A."""
    rules: list[dict[str, str]] = []
    dates: dict[str, str] = {}
    bits = curve_bits(curve) if curve else None
    end = "legacy_use_after" if processing else "disallowed_after"
    if bits and bits < 384:
        rules += [{"quote": RULES[k]["quote"], "source": PAGE}
                  for k in ("small_curves_deprecated", "small_curves_disallowed")]
        dates = {"deprecated_after": PAGE_DAY, end: RULES["small_curves_disallowed"]["after"]}
    elif bits and "ecdsa" in records:
        rules += [{"quote": RULES[k]["quote"], "source": PAGE}
                  for k in ("others_deprecated", "others_disallowed")]
        dates = {"deprecated_after": RULES["others_deprecated"]["after"],
                 end: RULES["others_disallowed"]["after"]}
    if bits and "ecdsa" in records:
        by_strength = next(c for r in TABLE["records"]["ecdsa"]["status"]
                           for c in r.get("conditions", []) if "takes the status" in c)
        rules.append({"quote": by_strength, "source": f"{PAGE}, record ecdsa"})
    if "ecdh" in records and curve:
        record = TABLE["records"]["ecc-ka-nonconforming"]
        row = _rows("ecc-ka-nonconforming", "ke-recompute" if processing else "ke-initiate", {})[0]
        rules.append({"quote": row["sources"][0].get("quote") or record["name"],
                      "source": f"{PAGE}, record ecc-ka-nonconforming ({record['name']}: "
                                f"{words(outcome(row))}), citing {_sources(row)}. NIST's file "
                                f"lists no {curve} among the curves of SP 800-56A"})
        dates = outcome(row)                            # the stricter of the two
    return {"name": name, "rules": rules, "dates": dates}


def _stricter(answers: list[dict[str, Any]]) -> dict[str, Any]:
    """The one whose date can come first; of two alike, the one that is established."""
    return min(answers, key=lambda a: (a["earliest"], "possible" in a, last(a["latest"])))


def _answer(name: str, records: list[str], known: dict[str, Any], processing: bool) -> dict[str, Any]:
    curve = known.get("curve")
    use = _USES[_use_ids(records[0])[processing]]
    if curve and not _listed(records[0], known):
        found = _no_record(f"{name} on {curve}", curve, records, processing)
        dates = found["dates"] or _general(processing)
        return {**found, "use": use, "curve": curve, "no_entry": True, "latest": dates,
                "earliest": first(dates) if found["dates"] else PAGE_DAY}
    rows = [(r, row) for r in records for row in _rows(r, _use_ids(r)[processing], known)]
    on = [str(v) + (" bits" if isinstance(v, int) else "") for v in known.values() if v]
    said = f"{name}{' on ' if curve else ', ' if on else ''}{', '.join(on)}"
    by: dict[str, dict[str, Any]] = {}
    for record, row in rows:
        dates = outcome(row)
        at = by.setdefault(json.dumps(dates), {"if": [], "dates": dates, "source": _sources(row)})
        label = TABLE["records"][record]["name"] if len(records) > 1 else ""
        at["if"].append(": ".join(x for x in (label, _parameters(row)) if x))
    options = sorted(by.values(), key=lambda o: (first(o["dates"]), last(o["dates"])))
    out = {"name": said, "use": use, "curve": curve, "record": records[0], "latest": options[-1]["dates"],
           "earliest": first(options[0]["dates"]), "source": options[0]["source"]}
    if len(options) > 1:
        out["possible"] = [{"if": "; ".join(o["if"]), **o["dates"]} for o in options]
        out["source"] = "; ".join(dict.fromkeys(o["source"] for o in options))
    else:
        out["dates"] = options[0]["dates"]
    return out


def _general(processing: bool) -> dict[str, str]:
    """What the page says of every quantum-vulnerable public-key algorithm."""
    return {"deprecated_after": RULES["others_deprecated"]["after"],
            "legacy_use_after" if processing else "disallowed_after": RULES["others_disallowed"]["after"]}


def _said(a: dict[str, Any]) -> dict[str, Any]:
    """One use's answer, for `by_use`."""
    out: dict[str, Any] = {"algorithm": a["name"], "use": a["use"],
                           **({"no_entry": True} if a.get("no_entry") else {})}
    if "possible" in a:
        return {**out, "not_established": True, "at_the_latest": a["latest"]}
    return {**out, **(a.get("dates") or {})}


def look_up(category: str, item: dict[str, Any], family: str, role: str) -> dict[str, Any]:
    """`name`, `use`, and either `dates`, `possible` with `latest`, or `no_entry` with `rules`;
    `by_use` where the row does not show the use."""
    cases = _cases(category, item, family, role)
    operation = item.get("operation")
    uses = ([True] if operation in ("verify", "decrypt") else
            [False] if operation in ("sign", "encrypt") or item.get("offered") == "alone"
            or category == "static_rsa_kex" else [False, True])
    if not cases:
        curve = str(item["curve"]) if item.get("curve") else (curves(item, family) or [None])[0]
        found = _no_record(family + (f" on {curve}" if curve else ""), curve, [], uses[0])
        dates = found["dates"] or _general(uses[0])
        chosen: dict[str, Any] = {**found, "use": "any use", "no_entry": True, "latest": dates,
                                  "earliest": first(dates) if found["dates"] else PAGE_DAY}
        chosen["rules"] += [] if found["dates"] else [
            {"quote": RULES[k]["quote"], "source": PAGE} for k in ("others_deprecated", "others_disallowed")]
    else:
        chosen = _stricter([_answer(n, r, k, uses[0]) for n, r, k in cases])
        every = [_answer(n, r, k, p) for p in uses for n, r, k in cases
                 if k.get("curve") == chosen["curve"]]
        if len(every) > 1:
            chosen["by_use"] = [_said(a) for a in every]
    if family in ("Pairing", "BLS"):
        chosen["agencies"] = {**AGENCIES, "quote": _AGENCIES_PAIRING}
    elif family == "DH" and dh_group(item)[0] == "FIPS 186-type":
        chosen["agencies"] = {**AGENCIES, "quote": _AGENCIES_GROUPS}
    if family == "RSA" and role == "undetermined":
        row = _rows("rsa-ke-nonconforming", "ke-initiate", {})[0]
        chosen["note"] = (
            "the line shows no role. If the key transports keys with RSAES-PKCS1-v1_5, that use is "
            f"{words(outcome(row))} for new keys whatever the size ({_sources(row)})")
    return chosen


# -- the sentence the replacements carry ------------------------------------------------------


def _dates_of(record: str, **known: Any) -> dict[str, str]:
    (row,) = _rows(record, _use_ids(record)[0], known)
    return outcome(row)


def status_of(record: str, use: str, **known: Any) -> str:
    """One use of one record in words: `deprecated already, disallowed after 2030-12-31`."""
    (row,) = _rows(record, use, known)
    return words(outcome(row))


def summary() -> str:
    """The page in a sentence, for a finding, which holds lines of several sizes and uses."""
    small = [_dates_of("ecdsa", curve=c) for c in ("P-224", "P-256")] + [
        _dates_of("eddsa", curve="edwards25519"), _dates_of("ecdh", curve="P-256")]
    large = [_dates_of("ecdsa", curve=c) for c in ("P-384", "P-521")] + [
        _dates_of("ecdh", curve="P-384"), _dates_of("eddsa", curve="edwards448"),
        *(_dates_of(r, modulus_bits=2048) for r in ("rsassa-pkcs1-v1_5", "rsassa-pss", "rsa-oaep")),
        _dates_of("ffdh", p_bits=2048, domain_parameters="safe-prime")]
    gone = [_dates_of("dsa"), _dates_of("rsa-ke-nonconforming"),
            _dates_of("ffdh", p_bits=2048, domain_parameters="FIPS 186-type")]
    for group in (small, large, gone):
        if any(d != group[0] for d in group):
            raise ValueError("NIST's file no longer gives these one date: write the sentence anew")
    return (f"Status of each algorithm by parameter and use, last updated {PAGE_DAY}; it supersedes "
            f"the dates of NIST IR 8547 and SP 800-131A. P-224, P-256 and Ed25519: {words(small[0])}. "
            f"RSA from 2048 bits, P-384, P-521, Ed448 and safe-prime DH from 2048 bits: "
            f"{words(large[0])} (planned). DSA signatures, RSAES-PKCS1-v1_5 key transport and DH with "
            f"FIPS 186-type parameters: {words(gone[0])}. Verifying and recomputing old keys is legacy "
            f"use where the algorithm is disallowed. No entry for X25519, X448, secp256k1, brainpool or "
            f"pairing")
