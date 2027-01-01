"""What a gate that passes did not judge: said on stderr in one line, and a failure with `--strict`.

A pass covers the rows of the files that were read. What it does not cover was in the result and
nowhere on the command line, so a pipeline that reads the exit code took `exit 0` for a clean tree
(B1 M5, M6, M12, S4). Read from the finished result; nothing here moves a gate without `--strict`.
"""

from __future__ import annotations

import re
from typing import Any

from . import unnamed
from .classifier import SIZED_FAMILIES
from .detectors import in_test_code
from .failon import is_built, is_use

# Text for people, pictures and the repository's own housekeeping run nothing. Every tree holds
# some, and a gate that failed on a README would be one nobody turns on. `.txt` is not here: keys
# are left in notes. They stay unread in `coverage`, and in its percentage.
_RUNS_NOTHING = re.compile(
    r"(?:^|/)(?:[^/]+\.(?:md|markdown|rst|adoc|png|jpe?g|gif|svg|ico|webp|bmp|mp4|webm|woff2?|ttf|otf|eot)"
    r"|(?:licen[cs]e|copying|notice|authors|contributors|codeowners|changelog|readme)(?:[-.](?:txt|mit|apache|apache-2\.0|bsd))?"
    r"|\.(?:gitignore|gitattributes|gitkeep|gitmodules|mailmap|editorconfig|dockerignore|npmignore))$", re.IGNORECASE)
SHOWN = 20
SAID = 3
MEANING = ("what the gates asked for did not judge; it does not move them, and with --strict it "
           "fails the run")


def _undetermined(result: dict[str, Any]) -> list[str]:
    """The places in product code whose key could be too short and whose line gave no size. A line
    that only signs, verifies or names a suite is given its key by another, and is not counted."""
    templates = {f["path"] for f in (result.get("templates") or {}).get("files") or []}
    return sorted({(i["path"], i.get("line") or 0)
                   for category in ("source_code", "iac") for i in result["evidence"].get(category) or []
                   if i.get("key_size") == "undetermined" and i.get("algorithm") in SIZED_FAMILIES
                   and i.get("role") not in ("signature", "key_establishment") and is_use(i)
                   and is_built(category, i)
                   and not i.get("in_test_code", in_test_code(i["path"]))
                   and i["path"] not in templates})


def block(result: dict[str, Any]) -> dict[str, Any]:
    scope = result["coverage"]["scope"]
    reports = sum(r["count"] for r in result["coverage"].get("not_examined") or []
                  if r.get("reason") == "report_document")
    folders = {d: n for d, n in ((scope.get("files_excluded_before_counting") or {})
                                 .get("by_directory") or {}).items() if d != ".git" and n}
    out: dict[str, Any] = {}
    if folders:
        out["folders_left_out_by_name"] = folders
    quiet = sum(1 for r in result["coverage"].get("not_examined") or []
                if r.get("reason") == "type_not_claimed"
                for p in r.get("paths") or [] if _RUNS_NOTHING.search(str(p).replace("\\", "/")))
    unread = (scope.get("files_not_examined") or 0) - reports - quiet
    if unread > 0:
        out["files_not_read"] = unread
    if scope.get("coverage_pct_not_established"):
        out["files_not_known"] = scope["coverage_pct_not_established"]
    if result.get("claimed_but_not_decoded"):
        out["files_not_decoded"] = result["claimed_but_not_decoded"]
    tests = max((b["not_counted"]["test_code"] for b in (result.get("fail_on") or {}).values()),
                default=0)
    if tests:
        out["test_code_that_would_have_failed"] = tests
    sizes = _undetermined(result)
    if sizes:
        out["key_sizes_not_determined"] = {
            "count": len(sizes), "places": [{"path": p, "line": n} for p, n in sizes[:SHOWN]]}
    dates = ((result.get("mandates") or {}).get("nist-ir-8547") or {}).get("dates_not_established")
    if dates:                                           # row 1171
        out["mandate_dates_not_established"] = {"count": len(dates), "places": dates[:SHOWN]}
    templates = {f["path"] for f in (result.get("templates") or {}).get("files") or []}
    unknown = [p for p in unnamed.places(result) if not p["test"] and p["path"] not in templates]
    if unknown:                                         # W25
        out["algorithms_not_named"] = {
            "count": len(unknown), "places": [{"path": p["path"], "line": p["line"]} for p in unknown[:SHOWN]]}
    return out


def _some(names: list[str]) -> str:
    return ", ".join(names[:SAID]) + (", ..." if len(names) > SAID else "")


def said(b: dict[str, Any]) -> str:
    """The block in one line."""
    out = []
    if "files_not_read" in b:
        out.append(f"{b['files_not_read']} file(s) were not read")
    if "files_not_known" in b:
        out.append(b["files_not_known"])
    if "files_not_decoded" in b:
        out.append(f"{len(b['files_not_decoded'])} file(s) not decoded ({_some(b['files_not_decoded'])})")
    if "folders_left_out_by_name" in b:
        by = sorted(b["folders_left_out_by_name"].items(), key=lambda d: (-d[1], d[0]))
        out.append(f"{sum(n for _, n in by)} file(s) in folders left out by name "
                   f"({_some([f'{d}/' for d, _ in by])})")
    if "test_code_that_would_have_failed" in b:
        out.append(f"{b['test_code_that_would_have_failed']} row(s) of test code that would have failed")
    if "key_sizes_not_determined" in b:
        sizes = b["key_sizes_not_determined"]
        places = [f"{p['path']}:{p['line']}" for p in sizes["places"]]
        out.append(f"{sizes['count']} key size(s) not determined ({_some(places)})")
    if "mandate_dates_not_established" in b:
        dates = b["mandate_dates_not_established"]
        out.append(f"{dates['count']} place(s) where which of NIST's dates applies is not established "
                   f"({_some(dates['places'])})")
    if "algorithms_not_named" in b:
        at = b["algorithms_not_named"]
        places = [f"{p['path']}:{p['line']}" for p in at["places"]]
        out.append(f"{at['count']} public-key operation(s) whose algorithm the file does not name ({_some(places)})")
    return "; ".join(out)
