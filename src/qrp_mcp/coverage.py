"""The coverage block: what was in scope, what was read, and what was not — with why.

A coverage number on its own is not comparable to another coverage number. Two runs
can disagree because the estate moved, because the instrument moved, or because the
corpus was collected differently — and the totals show none of the three. This block
carries the conditions alongside the count so a reader can tell which happened.

Four things go in it, and each answers a question the bare percentage cannot:

  instrument  what did the reading. A changed ruleset moves coverage with nothing
              else changing, so a comparison across instruments is not a comparison.
  corpus      what was read, pinned. A commit makes the run recomputable; without
              one the number is an anecdote, because the repository moves underneath.
  window      when it was read. A finding can be true at read time and false when
              the document is signed.
  scope       the denominator, the numerator, and every file that is in the first
              but not the second WITH A REASON. Never a bare count.

The reason codes are a closed set. `type_not_claimed` and `unreadable` are kept
apart deliberately: one is a boundary the tool declares, the other is a failure it
hit. Collapsing them is the same defect as letting `unknown` stand for both absent
and not-looked-at.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

from .certificates import UNPARSED_REASONS

# Closed set. A file that is in files_present but not in files_examined carries
# exactly one of these, and adding a sixth means adding it here first.
REASONS = {
    "type_not_claimed": "the tool does not claim this file type; a declared boundary, not a failure",
    "unreadable": "opened and could not be read; attempted and failed",
    "symlink_not_followed": ("a symbolic link, not followed: its target is chosen by "
                             "the scanned tree rather than by the caller"),
    "report_document": ("a report about cryptography -- a CycloneDX or SPDX document, a SARIF log, "
                        "a qrp-mcp result or baseline -- recognised by its content and not matched: what a tool "
                        "wrote about some code is not that code (ZA-OPRAVYANE row 144)"),
    "claimed_but_not_decoded": ("a claimed file type that was read and gave up no "
                                "algorithm: encrypted content, or a structure this "
                                "tool does not parse"),
    # Not a reason a file goes unexamined: the file was read, and part of it -- a block,
    # a bundle, a keystore -- did not parse (release C). Named per block, with its reason.
    "material_not_parsed": ("read, and a certificate, key or bundle in it did not parse; "
                            "each such block is named with its line and reason, and what the "
                            "rest of the file gave is reported"),
    # The owner's choice, not the tool's: a `.qrp.toml` exclude. Present and not read, so
    # the coverage figure falls with it, and the file that did it is named in `config`.
    "excluded_by_config": "excluded by the owner's configuration file; present and not read",
}

# Of the report documents, the CycloneDX ones another tool wrote: declared, not observed.
SUPPLIER_DECLARATION = (
    "a CycloneDX document another tool wrote: a supplier's declaration about its product, "
    "not a measurement of this code. It belongs in a report as a declaration (in a DORA "
    "report, an `--ingest` step), named as declared by the supplier")

# The same discipline one level up, applied to the pins rather than the files.
# A pin that is simply absent is the defect this block exists to prevent, arriving
# in the field added to prevent it: `null` was standing for four different states
# with four different repairs. Adding a fourth means adding it here first.
PIN_ABSENT = {
    "no_checkout": "installed rather than checked out; no commit exists to name, "
                   "and the version is the only identifier available",
    "not_a_repository": "a source tree not under version control; a commit could "
                        "exist and does not",
    "vcs_unavailable": "git could not be run here; a pin may exist and was not "
                       "reachable from this run",
    "not_tracked": "inside a repository that does not track this directory (ignored "
                   "or untracked); the repository's commit does not describe it",
}


def _absent(reason: str) -> dict[str, Any]:
    return {"pinned": False, "reason": reason, "meaning": PIN_ABSENT[reason]}


def _installed_vcs_commit() -> str | None:
    """The commit an installed qrp-mcp was built from, where pip recorded one: a
    `direct_url.json` (PEP 610) with `vcs_info`, as `pip install` from a VCS URL writes.
    A wheel from an index carries none, and _revision says so in words."""
    import json
    from importlib.metadata import PackageNotFoundError, distribution

    from . import __version__
    try:
        dist = distribution("qrp-mcp")
        recorded = dist.read_text("direct_url.json")
    except (PackageNotFoundError, OSError):
        return None
    if not recorded or dist.version != __version__:
        return None
    try:
        commit = (json.loads(recorded).get("vcs_info") or {}).get("commit_id")
    except (ValueError, AttributeError):
        return None
    return commit if isinstance(commit, str) and commit else None


BUILT_FROM = ("installed from a wheel built from this commit; the commit was recorded at build "
              "time, and the installed files were not compared with it")


def _built_from() -> dict[str, Any] | None:
    """The commit an installed wheel was built from, where its build recorded one
    (qrp_mcp/_build_info.py, written by hatch_build.py). None for a build without git."""
    try:
        from . import _build_info  # type: ignore[attr-defined]
    except ImportError:
        return None
    commit, dirty = getattr(_build_info, "COMMIT", None), getattr(_build_info, "DIRTY", None)
    if not (isinstance(commit, str) and commit):
        return None
    return {"pinned": True, "commit": commit,
            "dirty": dirty if isinstance(dirty, bool) else None,
            "basis": "built_from", "meaning": BUILT_FROM}


def _revision(pin: dict[str, Any]) -> str:
    """Which code ran, in one field (ZA-OPRAVYANE row 148): the commit, or the absence
    of one said in words. An MCP server three versions behind its plugin printed nothing
    a reader could check; `source_commit` explains the absence, this names what ran."""
    if pin.get("pinned") and pin.get("basis") == "built_from":
        return pin["commit"] + (" (built from, with uncommitted changes)" if pin.get("dirty")
                                else " (built from)")
    if pin.get("pinned"):
        return pin["commit"] + (" (with uncommitted changes)" if pin.get("dirty") else "")
    reason = pin.get("reason")
    if reason == "no_checkout":
        commit = _installed_vcs_commit()
        return f"{commit} (installed from VCS)" if commit else "installed wheel, no VCS"
    if reason == "not_a_repository":
        return "source tree, no VCS"
    if reason == "not_tracked":
        return "untracked directory in a repository, no commit"
    return "unknown: the VCS could not be run"


# Which of two different kinds of claim a figure is. Dong Nguyen's distinction,
# and it retires the search for a third state on the second axis: there is no
# third state, because the second axis is not the instrument's to report.
#
# The asymmetry is structural rather than a gap in this tool. `reached` is
# self-measurable -- the scanner knows whether it opened the file and can be held
# to it, which is what `accounts_for_every_file` confesses when it fails.
# `answered` never is: "no RSA found" and "no RSA present" are the same output,
# and separating them requires knowing what was there, which is the question.
# So a figure on the second axis is licensed by a control, not by the instrument.
AXES = {
    "reached": "whether the instrument opened the file; measurable by the instrument "
               "about itself, and confessed when it fails",
    "answered": "whether what was present was found; NOT measurable by the instrument "
                "about itself, because a silent rule and an absent algorithm produce "
                "the same output. Only a control licenses a figure on this axis",
}

# Why no control backs the figures. A closed set, and each member names a
# different repair: build one, run it, re-run it against this instrument.
CONTROL_ABSENT = {
    "none_held": "no corpus with independently established contents exists for this "
                 "instrument; nothing here claims the second axis",
    "not_run": "a control exists and was not run in this window",
    "stale": "the control was last run against a different instrument, so it does not "
             "license figures produced by this one",
}


def _concentration(composition: dict[str, int], present: int, partition: str,
                   top: int = 2) -> dict[str, Any]:
    """How much of a total its largest members are, over a named partition.

    An aggregate over a lopsided population describes its largest members and
    reads as describing all of them. Reported as a share rather than a breakdown
    because a share survives being quoted and a breakdown does not.

    Three values, not two, and the third is the one that was missing. A
    concentration is not a property of an aggregate: it is a property of the
    aggregate crossed with the partition it was measured over, and nothing in
    "two kinds are 50 per cent" says what a kind is. The same five repositories
    partitioned by directory, by language, or by vendored-or-not give different
    shares with nothing changing on disk -- and .txt dominating Vault's unread
    files is striking precisely because extension is a partition a reader does
    not expect. Govardhan Yadava found this by computing his own two ways: the
    same two sessions are 53.4 per cent of his test cases and 33.8 per cent of
    his vector sets, because cases and sets partition one run differently.

    Without the partition named beside the share, the field reproduces the defect
    it was added to prevent, one level up.
    """
    kinds = list(composition.items())
    if not kinds or not present:
        return {"distinct_kinds": len(kinds), "largest": None, "largest_two": None}
    kinds = sorted(kinds, key=lambda kv: (-kv[1], kv[0]))
    head = kinds[:top]
    return {
        # What a "kind" is. Not a qualifier: the share is only meaningful against it.
        "partition": partition,
        "distinct_kinds": len(kinds),
        "largest": {
            "kind": head[0][0],
            "files": head[0][1],
            "share_pct": round(100 * head[0][1] / present, 2),
        },
        "largest_group": {
            "kinds": [k for k, _ in head],
            "files": sum(n for _, n in head),
            "share_pct": round(100 * sum(n for _, n in head) / present, 2),
        },
    }


# Row 525: what the instrument does not read by design, said in the output and not only in
# docs/measurement.md. A file holding only these reads as read with nothing found.
OUT_OF_SCOPE_BY_DESIGN = {
    "what": ["symmetric ciphers (AES, ChaCha20) and their key sizes",
             "hashes and MACs for integrity (SHA-2, SHA-3, HMAC); MD5, SHA-1, DES, 3DES and RC4 "
             "are named where found, as broken or deprecated",
             "key derivation (PBKDF2, scrypt, Argon2, HKDF) and where a key was derived from",
             "random number generation as a finding (SecureRandom, DRBG, os.urandom, secrets, "
             "math/rand, a remote entropy service): the generators the code calls are listed in "
             "`randomness` as context, not findings (rows 531, 539), and the entropy behind them, "
             "the quality of a seed and the statistical quality of output are not read "
             "(randomness.not_read); os.urandom(n), secrets.token_bytes(n) and get_random_bytes(n) "
             "are read for one thing more, the size of a symmetric key an RSA key wraps",
             # Row 512 (16.11.2026): properties of the machine code, not of the source.
             "properties of the implementation: constant time, zeroization of secrets, side "
             "channels and the generated code a compiler makes from the source; a call to "
             "zeroize() or an inlining attribute is not read as one, and a build profile "
             "(opt-level, target) is not reported"],
    "meaning": "not read: this instrument reports the public-key cryptography a "
               "cryptographically relevant quantum computer would break. A file that holds only "
               "these is read and gives no row; that is the scope, not a finding of absence",
    "mandates": "four --mandate documents date symmetric or hash algorithms (cnsa-2.0, au-ism, "
                "ca-cccs, nist-ir-8547); their block says symmetric: not_established",
}


def _claims(control: dict[str, Any] | None) -> dict[str, Any]:
    """What kind of claim every figure in this block is, stated rather than implied.

    Every number this scanner produces is a reading claim. That was true before
    this field existed and the document did not say so, which left a reader to
    take the stronger reading from a correct number -- the failure this block was
    written against, occurring inside the block itself.
    """
    if control is None:
        control = {"held": False, "reason": "none_held",
                   "meaning": CONTROL_ABSENT["none_held"]}
    from .control import not_run
    return {
        "axis": "reached",
        "meaning": AXES["reached"],
        "second_axis_not_claimed": AXES["answered"],
        "out_of_scope_by_design": OUT_OF_SCOPE_BY_DESIGN,
        "control": control,
        # A different kind of claim under its own key (row 433): robustness on known
        # patterns, from lines the instrument's own harness planted. Not independent, so
        # it never becomes `control` above and never feeds the CBOM's aggregate.
        "self_seeded_control": not_run(),
    }


def _git_pin(repo_path: Path) -> dict[str, Any]:
    """The commit under the path, if it is a checkout. An absence is a valid answer.

    Reported rather than assumed: a run over an unpinned directory is not
    recomputable by anyone, including its author, and the block has to say so
    instead of leaving the reader to guess. An absence carries which absence,
    because "not a repository" is repaired by putting the tree under version
    control and "git is missing" is repaired by the environment.
    """
    return start_git_pin(repo_path)()


def start_git_pin(repo_path: Path) -> Callable[[], dict[str, Any]]:
    """_git_pin in two halves: the quick questions now, and `git status` -- the one slow
    call, 0.21 s of a 2.2 s curl scan, all of it serial -- started and left running, so
    it runs beside the reading. The returned function waits for it and gives the same
    answer _git_pin gives (release 3c)."""
    reachable = True

    def git(*args: str) -> str | None:
        nonlocal reachable
        try:
            out = _run_git(repo_path, *args)
        except (OSError, subprocess.SubprocessError):
            reachable = False
            return None
        return out.stdout.strip() if out.returncode == 0 else None

    commit = git("rev-parse", "HEAD")
    if not commit:
        absent = _absent("vcs_unavailable" if not reachable else "not_a_repository")
        return lambda: absent
    if not git("ls-files", "--", "."):
        # An ignored build directory inside a checkout: HEAD exists, but nothing
        # scanned here is in it.
        absent = _absent("not_tracked")
        return lambda: absent

    # `git status` can run programs the scanned repository configured for itself: a
    # clean filter consulted while comparing a changed file, under a driver name no `-c`
    # can switch off in advance. The scanned code is not the user's, so its configuration
    # is not trusted. The fixed keys are switched off on every call (_git_command); if
    # the repository's own configuration -- .git/config, config.worktree, or a file
    # either includes (row 697: `--local` alone does not read config.worktree) -- still
    # names an external program, status is not run at all and the flag says it was not
    # checked rather than guessing. A question git could not answer counts as yes.
    runs_programs = _repository_names_programs(repo_path)
    filtered = not runs_programs and _a_filter_applies(repo_path)
    status = None if runs_programs or filtered else _start_git(
        repo_path, "status", "--porcelain", "--ignore-submodules=dirty", "--", ".")

    def finish() -> dict[str, Any]:
        dirty_state: dict[str, Any]
        if runs_programs:
            dirty_state = {
                "dirty": None,
                "dirty_not_checked": "the repository configures external programs "
                                     "(filters or hooks); status was not run on it",
            }
        elif filtered:
            dirty_state = {"dirty": None, "dirty_not_checked": _FILTERED}
        else:
            dirty_state = {"dirty": bool(_finish_git(status))}

        shallow = git("rev-parse", "--is-shallow-repository") == "true"
        return {
            "pinned": True,
            "kind": "git",
            "commit": commit,
            # Never verified (row 697): a signed HEAD plus `log.showSignature` in the
            # scanned repository's config started its `gpg.program`.
            "committed_at": git("log", "-1", "--no-show-signature", "--format=%cI"),
            **dirty_state,
            # A shallow clone has no history and, more to the point here, none of the
            # build output or dependency trees a working checkout carries. The same
            # tool over the same commit counts a different denominator in the two,
            # which is a condition of collection rather than a property of the estate.
            "shallow": shallow,
        }
    return finish


# Repository keys under which `git status` may start a program. fsmonitor and hooks are
# also switched off on every call (_DISARMED); a driver named in .gitattributes
# (filter.<driver>.*, diff.<driver>.*) cannot be switched off in advance, so its presence
# keeps status from running at all.
_REPO_PROGRAM_KEYS = (r"^(filter\..*\.(clean|smudge|process)|diff\..*\.(textconv|command)"
                      r"|diff\.external|core\.fsmonitor|core\.hookspath)$")
_FILTER_KEYS = r"^filter\..*\.(clean|process)$"
# The scopes the scanned repository writes itself (git config --show-scope).
_REPO_SCOPES = ("local", "worktree")

# Switched off on every git call over a scanned tree (row 697), whatever the repository's
# own configuration says: a command-line `-c` outranks every configuration file. The
# calls made here (rev-parse, ls-files, config, status, log) reach these keys only in the
# cases named; each has a test with a trap that fires under plain git.
_DISARMED = (
    "core.fsmonitor=false",          # status: the fsmonitor hook
    "core.untrackedCache=false",
    "core.hooksPath=" + os.devnull,  # any hook (post-index-change on an index refresh)
    "log.showSignature=false",       # log: verifying a signed commit runs gpg.*program
    "protocol.allow=never",          # a partial clone's lazy fetch: core.sshCommand,
                                     # remote.*.uploadpack, a transport helper
    "safe.bareRepository=explicit",  # a scanned directory laid out as a bare repository
)


def _git_command(where: Path, *args: str) -> tuple[list[str], dict[str, str]]:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0",
               GIT_PAGER="cat", PAGER="cat", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    disarmed = [arg for key in _DISARMED for arg in ("-c", key)]
    return (["git", "--no-pager", *disarmed, "--no-optional-locks", "-C", str(where), *args],
            env)


def _repository_names_programs(where: Path) -> bool:
    """Whether the scanned repository's own configuration names a program (_REPO_PROGRAM_KEYS)
    in a scope it writes itself. True also when git could not say: the answer guards a call
    that would run the program, so not knowing is not "no"."""
    try:
        out = _run_git(where, "config", "--includes", "--show-scope", "--get-regexp",
                       _REPO_PROGRAM_KEYS)
    except (OSError, subprocess.SubprocessError):
        return True
    if out.returncode == 1 and not out.stdout.strip():
        return False                 # no key matched
    if out.returncode != 0:
        return True
    return any(line.split("\t", 1)[0] in _REPO_SCOPES for line in out.stdout.splitlines())


_FILTERED = ("tracked files pass through a filter of your git configuration (as Git LFS does); status would run it, "
             "and it may write into .git, so status was not run")


def _a_filter_applies(where: Path) -> bool:
    """Row 1084: whether a tracked file here passes through a clean filter of any configuration, the user's own
    included. `git status` runs it on a file whose times changed, and Git LFS then leaves files in .git/lfs: a scan
    writes nothing. True also when git could not say."""
    try:
        named = _run_git(where, "config", "--includes", "--name-only", "--get-regexp", _FILTER_KEYS)
        if named.returncode == 1 and not named.stdout.strip():
            return False
        drivers = sorted({key[len("filter."):].rpartition(".")[0] for key in named.stdout.splitlines()})
        out = _run_git(where, "ls-files", "--", *(f":(attr:filter={name})" for name in drivers))
    except (OSError, subprocess.SubprocessError):
        return True
    return named.returncode != 0 or out.returncode != 0 or bool(out.stdout.strip())


def _run_git(where: Path, *args: str) -> subprocess.CompletedProcess:
    """git with the scanned repository's program hooks disarmed.

    No pager, no prompt, no optional locks (a read must not write the index), and
    fsmonitor off regardless of what the repository's own config says.
    """
    command, env = _git_command(where, *args)
    # Row 753: git writes paths as UTF-8 bytes; read with the locale's code page (cp1251 on a
    # Bulgarian Windows) `връзка.pem` was another name, and its link was read as a certificate.
    return subprocess.run(command, capture_output=True, text=True, timeout=10, check=False,
                          env=env, encoding="utf-8", errors="surrogateescape")


def _start_git(where: Path, *args: str) -> subprocess.Popen | None:
    """_run_git started and not waited for; None where it could not be started."""
    command, env = _git_command(where, *args)
    try:
        return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, encoding="utf-8", errors="surrogateescape")
    except (OSError, subprocess.SubprocessError):
        return None


def _finish_git(started: subprocess.Popen | None) -> str | None:
    """What _run_git's caller in _git_pin made of its answer: the output, stripped, when
    it succeeded; None when it failed, could not start or took over 10 s (then killed)."""
    if started is None:
        return None
    try:
        out, _ = started.communicate(timeout=10)
    except subprocess.SubprocessError:
        started.kill()
        started.communicate()
        return None
    return out.strip() if started.returncode == 0 else None


def _tool_pin() -> dict[str, Any]:
    """The commit of the tool itself, when it is running from a checkout.

    A version string does not identify the instrument. This package reported
    0.6.0 across two runs whose emitter differed by a commit, because the code
    changed without the version changing -- so two documents can name the same
    version and not be comparable, which is the exact failure the block exists
    to make visible. Where the tool is running from a checkout, say which one.
    Where it is not, say which absence: an installed wheel has no commit and
    never will, a source tree outside version control could have one, and a
    missing git leaves the question unanswered rather than answered "no". The
    three want different repairs, so one `null` for all three is the collapse
    this block was written against.
    """
    root = Path(__file__).resolve().parent
    installed = any(part in ("site-packages", "dist-packages") for part in root.parts)
    if installed:
        # Asking git from inside site-packages answers for whatever repository the
        # environment happens to sit in -- a virtualenv inside the client's checkout
        # reported the client's commit as this tool's. An installed wheel has no
        # commit of its own, so git is not asked. A wheel built from a checkout carries the
        # commit it was built from (hatch_build.py): said as that, not as a checkout.
        built = _built_from()
        return built if built is not None else _absent("no_checkout")
    try:
        out = _run_git(root, "rev-parse", "HEAD")
        tracked = _run_git(root, "ls-files", "--error-unmatch", Path(__file__).name)
    except (OSError, subprocess.SubprocessError):
        return _absent("vcs_unavailable")
    if out.returncode != 0 or tracked.returncode != 0:
        # Not a repository, or a repository that does not track this file: in the
        # second case the commit would belong to someone else's tree.
        return _absent("not_a_repository")
    commit = out.stdout.strip()
    # The package directory only (ZA-OPRAVYANE row 148): untracked work elsewhere in
    # the checkout -- an agent's `.claude/` folder -- is not the code that ran, and
    # counting it made every run from a working checkout report `dirty: true`.
    dirty = _run_git(root, "status", "--porcelain", "--", ".")
    return {"pinned": True, "commit": commit, "dirty": bool(dirty.stdout.strip())}


def instrument(
    *,
    tool_version: str | None,
    ruleset: dict[str, int],
    claimed_types: dict[str, list[str]],
    excluded_dirs: list[str],
    tool_name: str = "qrp-mcp",
    installed_distribution: dict[str, Any] | None = None,
    engine: str = "python",
) -> dict[str, Any]:
    """What did the reading: the `instrument` part of the block.

    `engine` says which code ran the scan: "python", or "qrpscan <version>" where the Rust
    core did (engine.py). The rules, and so everything else in this block, are the same either
    way; closure and compare_coverage do not read it.
    """
    pin = _tool_pin()
    return {
        "tool": tool_name,
        "version": tool_version,
        "revision": _revision(pin),
        # The version alone does not pin the emitter; the code can change
        # without it. From an installed wheel, the commit it was built from
        # (basis: built_from) where its build recorded one, else no_checkout.
        "source_commit": pin,
        "ruleset": ruleset,
        "claimed_types": claimed_types,
        # Declared because it filters the denominator before anything is counted.
        # A filter that shapes the number and is not stated is the defect this
        # block exists to refuse.
        "excluded_dirs": sorted(excluded_dirs),
        # Only where the installed metadata disagrees with the running code
        # (ZA-OPRAVYANE row 148); `version` above is always the running code's.
        **({"installed_distribution": installed_distribution}
           if installed_distribution else {}),
        "engine": engine,
    }


def build(
    *,
    repo_path: Path,
    scan_result: dict[str, Any],
    started_at: str,
    finished_at: str,
    seconds: float,
    tool_version: str | None,
    tool_name: str = "qrp-mcp",
    ruleset: dict[str, int],
    claimed_types: dict[str, list[str]],
    excluded_dirs: list[str],
    installed_distribution: dict[str, Any] | None = None,
    corpus_pin: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the block. Every number here is derived, none is asserted."""
    present = scan_result["files_present"]
    composition = dict(
        sorted(scan_result["files_present_by_extension"].items(),
               key=lambda kv: (-kv[1], kv[0]))
    )
    examined = sum(scan_result["files_scanned"].values())
    skipped = scan_result["files_skipped_by_type"]
    unreadable = scan_result["unreadable_files"]
    undecoded = scan_result.get("claimed_but_not_decoded", [])

    not_examined = [
        {
            "reason": "type_not_claimed",
            "meaning": REASONS["type_not_claimed"],
            "count": sum(skipped.values()),
            "by_extension": skipped,
            # Where the gap sits. The reader's question is what was missed, so the
            # concentration that changes the reading is of the misses rather than
            # of the total -- Govardhan Yadava's correction to my first attempt,
            # which reported it of the denominator.
            "concentration": _concentration(skipped, sum(skipped.values()),
                                           partition="unread files by extension", top=3),
        },
        {
            "reason": "unreadable",
            "meaning": REASONS["unreadable"],
            "count": len(unreadable),
            "paths": unreadable,
        },
    ]
    # Named as well as counted (Hillier's CAP-1, R1). Only where the scan recorded
    # the names: a result assembled by hand without them keeps its count and is
    # not given an empty list that would contradict it.
    if scan_result.get("files_skipped") is not None:
        not_examined[0]["paths"] = scan_result["files_skipped"]
    # File links are present, deliberately not read, and were missing from the
    # breakdown: the block knew exactly why the file was skipped and still
    # reported that its own arithmetic did not close. An external retest of
    # 0.11.0 found a tree of one linked file reporting files_not_examined=1 with
    # every reason at zero. Directory links stay out of this count on purpose --
    # how many files they hold is unknown, which is a different claim.
    file_links = [e for e in (scan_result.get("symlinks_not_followed") or [])
                  if e.get("kind") != "directory"]
    if file_links:
        not_examined.append({
            "reason": "symlink_not_followed",
            "meaning": REASONS["symlink_not_followed"],
            "count": len(file_links),
            "paths": [e.get("path") for e in file_links],
        })
    reports = scan_result.get("report_documents") or []
    if reports:
        not_examined.append({
            "reason": "report_document",
            "meaning": REASONS["report_document"],
            "count": len(reports),
            "paths": reports,
            **({"declarations": {"meaning": SUPPLIER_DECLARATION,
                                 "count": len(scan_result["report_declarations"]),
                                 "paths": scan_result["report_declarations"]}}
               if scan_result.get("report_declarations") else {}),
        })
    by_config = scan_result.get("files_excluded_by_config") or []
    if by_config:
        not_examined.append({
            "reason": "excluded_by_config",
            "meaning": REASONS["excluded_by_config"],
            "count": len(by_config),
            "paths": by_config,
        })
    accounted = examined + sum(r["count"] for r in not_examined)
    # Counted as read -- it was read -- and named anyway: a claimed type that
    # yields nothing is exactly the silent skip this block exists to refuse, and
    # staying silent about our own would be the same defect under our own roof.
    read_but_empty = {
        "reason": "claimed_but_not_decoded",
        "meaning": REASONS["claimed_but_not_decoded"],
        "count": len(undecoded),
        "paths": undecoded,
    }
    problems = scan_result.get("material_not_parsed", [])
    read_in_part = {
        "reason": "material_not_parsed",
        "meaning": REASONS["material_not_parsed"],
        "count": len(problems),
        "items": problems,
        "reasons": {r: UNPARSED_REASONS[r] for r in sorted({p["reason"] for p in problems})},
    }
    partly = _read_in_part(problems, undecoded)
    dirs_not_entered = scan_result.get("unreadable_directories", [])
    links = scan_result.get("symlinks_not_followed", [])
    # A linked directory was not entered, so how many files it holds is
    # unknown -- the same state as one that could not be read.
    linked_dirs = [e for e in links if e.get("kind") == "directory"]
    # Row 389: one that points into the scanned tree hides no file.
    hiding_dirs = [e for e in linked_dirs if not e.get("points_into_tree")]

    excluded = scan_result.get("files_excluded_by_dir", {})

    # Row 1035: a folder that was not entered holds an unknown number of files, so the
    # denominator is unknown and there is no percentage to give: 100.0 stood beside "this scan
    # cannot account for every file", and `--min-coverage 100` passed on it.
    accounts = accounted == present and not dirs_not_entered and not hiding_dirs
    unknown = _unaccounted(len(dirs_not_entered), len(hiding_dirs)) if not accounts else None

    return {
        "instrument": instrument(tool_version=tool_version, tool_name=tool_name, ruleset=ruleset,
                                 claimed_types=claimed_types, excluded_dirs=excluded_dirs,
                                 installed_distribution=installed_distribution),
        "corpus": {
            "target": str(repo_path),
            # Started before the reading where the caller did (start_git_pin).
            "pinned_at": corpus_pin() if corpus_pin is not None else _git_pin(repo_path),
            # What identifies the corpus. The commit above is provenance a reader
            # can check; it is not identity -- two subdirectories share a commit,
            # and an ignored file the scan reads leaves the tree reporting clean.
            "content_digest": scan_result.get("corpus_digest"),
            # Row 749: the same over the files with CRLF folded to LF, the identity the CBOM
            # carries, so one tree checked out on Windows and on Linux gives one CBOM.
            **({"content_digest_crlf_as_lf": scan_result["corpus_digest_crlf_as_lf"]}
               if scan_result.get("corpus_digest_crlf_as_lf") else {}),
        },
        "window": {
            "started_at": started_at,
            "finished_at": finished_at,
            "seconds": round(seconds, 2),
        },
        "scope": {
            # Removed by the directory exclusions before files_present counted
            # anything. Declared with its size because git will not report it:
            # build output is usually ignored, and an ignored file leaves the
            # tree reporting clean, so the same tool at the same commit counts
            # a different denominator in a working checkout than in a fresh
            # clone with nothing said about it. Kept beside files_present rather
            # than folded into it -- .git is in here too, and git metadata is
            # not part of the estate, so neither total is the denominator on
            # its own and the reader is given both.
            "files_excluded_before_counting": {
                "total": sum(excluded.values()),
                "by_directory": excluded,
                # Row 471 (QCI CBOM-Benchmark 2.6.6): counted, not named -- `dist 3` with no
                # path, while those files held findings another scanner read. Each
                # directory that removed files, from the root, with its files up to
                # EXCLUDED_PATHS_LISTED; past that, the count of those not listed. `.git` is
                # not listed: git metadata is not part of the estate (verdict_line).
                "directories": _excluded_directories(
                    scan_result.get("files_excluded_by_dir_path") or {}),
            },
            "files_present": present,
            # Beside the size, so a reader can tell whether a figure describes the
            # instrument or describes what the corpus is made of. The commit makes
            # the number reproducible; this makes it interpretable. Named by
            # Nguyen Xuan Dong, 10.09.2026.
            "files_present_by_extension": composition,
            # One figure a reader carries because it is a clause rather than a
            # table. Nguyen Xuan Dong's point, 10.09.2026: a breakdown gets left
            # behind, a concentration figure gets quoted with the number, and the
            # failure we kept observing was a person lifting a headline out of a
            # document whose composition was one scroll away. The test he set is
            # whether it can be lifted along with the number by someone who is not
            # being careful.
            "concentration": _concentration(composition, present,
                                            partition="files by extension", top=2),
            "files_examined": examined,
            "files_not_examined": present - examined,
            "coverage_pct": (round(100 * examined / present, 2)
                             if present and accounts else None),
            # Stanimir's decision, 04.11.2026: a file read only in part (examined_partly) or
            # read and decoded to nothing (examined_without_result) is counted separately.
            # coverage_pct stays files opened / files given, so --min-coverage is unchanged;
            # read_in_full_pct is the files read in full / files given.
            "read_in_part": len(partly),
            "read_in_full_pct": (round(100 * (examined - len(partly)) / present, 2)
                                 if present and accounts else None),
            **({"coverage_pct_not_established": unknown} if unknown else {}),
        },
        # Every figure above is a reading claim. Said here rather than left to be
        # inferred: a correct number invites the stronger reading, and nothing in
        # a coverage figure distinguishes "I read this file" from "I found what
        # was in it".
        "claims": _claims(None),
        "not_examined": not_examined,
        # Read, counted as read, and empty anyway.
        "examined_without_result": read_but_empty,
        "examined_partly": read_in_part,
        # Seen and deliberately not followed. A link is a path the scanned tree
        # chose, not one the caller gave, so following it would let the corpus
        # decide what this tool reads.
        "symlinks_not_followed": {
            "reason": REASONS["symlink_not_followed"],
            "count": len(links),
            "files": len(links) - len(linked_dirs),
            "directories": len(linked_dirs),
            "directories_into_tree": len(linked_dirs) - len(hiding_dirs),
            "paths": links,
        },
        # Directories the walk could not enter. Their files are not in any count
        # above, because nobody knows how many there are.
        "directories_not_entered": {
            "count": len(dirs_not_entered),
            "paths": dirs_not_entered,
            "meaning": "could not be entered or listed; the files inside are unknown "
                       "and are not in files_present",
        },
        # present == examined + every not-examined reason, and nothing was hidden
        # from the walk. Asserted in the output rather than in a test, so a reader
        # can check it without trusting us.
        "accounts_for_every_file": accounts,
    }


def _unaccounted(not_entered: int, linked: int) -> str:
    """Why no share of the files can be given (`scope.coverage_pct_not_established`)."""
    why = []
    if not_entered:
        why.append(f"{not_entered} director{'y' if not_entered == 1 else 'ies'} could not be "
                   f"entered (coverage.directories_not_entered)")
    if linked:
        why.append(f"{linked} linked director{'y was' if linked == 1 else 'ies were'} not "
                   f"followed (coverage.symlinks_not_followed)")
    if not why:
        return "the reasons given for files not read do not add up to the files present"
    return "how many files there are is not known: " + " and ".join(why)


# Why two runs are not comparable. A closed set, for the reason the other two in
# this module are closed: "not comparable" on its own is `unknown` rebuilt at the
# comparison layer, and a reader who cannot see which condition moved cannot tell
# whether to re-run, re-clone or ignore the difference.
# `different_target` was here and was removed. A filesystem path is checkable --
# it ships in the block -- and it licenses nothing: /srv/build/certbot on two
# machines is the same string and not the same estate, and two clones of one
# commit at different paths are comparable while it called them incomparable.
# A pin that is true and does not support the conclusion, arriving in the table
# built to enumerate that failure. Corpus identity is the commit; the path is an
# operator convenience and is reported below rather than compared.
INCOMPARABLE = {
    "instrument_version_differs": "a different version of the tool did the reading",
    "instrument_commit_differs": "the same version, built from different code; the "
                                 "version does not pin the emitter",
    "ruleset_differs": "the pattern counts differ, so a change in the number can come "
                       "from the instrument rather than from the estate",
    "claimed_types_differ": "the tool claimed different file types, which moves the "
                            "denominator without the estate moving",
    "excluded_dirs_differ": "different directories were filtered out before counting",
    "corpus_commit_differs": "the corpus moved between the runs",
    "corpus_dirty": "at least one run read a working tree with uncommitted changes, "
                    "so what was read is not recoverable from the commit",
    "corpus_depth_differs": "one run read a shallow clone and the other a full "
                            "checkout; the same commit carries a different file count",
    "corpus_content_differs": "the two runs did not read the same content: the digest "
                              "over the files read, their contents, and the entries "
                              "deliberately not read is not the same",
    "instrument_dirty": "at least one run used an emitter with uncommitted changes, so "
                        "the commit it names does not describe the code that ran",
}

# Why comparability itself could not be established. Separate from INCOMPARABLE
# because the repairs differ: an incomparable pair is a fact about two runs, an
# unestablished one is a gap in what the documents carry.
UNESTABLISHED = {
    "block_incomplete": "at least one block lacks fields the comparison needs, so "
                        "whether the runs can be compared is not known from them",
    "instrument_unpinned": "at least one run does not name the commit of its own "
                           "emitter, so two identical version strings cannot be "
                           "shown to be the same code",
    "corpus_unpinned": "at least one run read an unpinned directory, so no commit "
                       "identifies what was read",
    "corpus_content_unknown": "at least one block carries no content digest, so what "
                              "was read cannot be compared",
    "instrument_cleanliness_unknown": "at least one run could not check whether its "
                                      "own emitter had uncommitted changes",
    "corpus_cleanliness_unknown": "at least one run could not check whether the "
                                  "scanned directory had uncommitted changes",
}


def _pin_of(block: dict[str, Any], *keys: str) -> dict[str, Any]:
    """The nested pin, or {} for anything that is not a mapping all the way down.

    A coverage block arrives from a file or another tool. One whose `instrument` is
    a string used to raise AttributeError out of the public comparison; a missing
    `commit` raised KeyError. Neither is an answer, and this comparison has a word
    for "the documents do not say" already.
    """
    node: Any = block
    for key in keys:
        if not isinstance(node, dict):
            return {}
        node = node.get(key)
    return node if isinstance(node, dict) else {}


# The shape a content digest has to have to identify anything: the algorithm it
# was made with, and a full-length hex digest. An empty string passed an
# isinstance check and licensed a comparison that rested on nothing.
_DIGEST_SHAPE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST_SHAPE.match(value))


def compare(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    """Whether two coverage blocks describe runs whose numbers can be compared.

    Three verdicts rather than a boolean, and the third is the point. `comparable`
    and `not_comparable` are both answers; `unestablished` says the documents do
    not carry enough to decide, which is a different situation with a different
    repair and is the state a bare true/false silently absorbs.
    """
    unestablished: list[str] = []
    reasons: list[str] = []

    tool_a, tool_b = (_pin_of(first, "instrument", "source_commit"),
                      _pin_of(second, "instrument", "source_commit"))
    corpus_a, corpus_b = (_pin_of(first, "corpus", "pinned_at"),
                          _pin_of(second, "corpus", "pinned_at"))

    def cleanliness(a: dict[str, Any], b: dict[str, Any],
                    dirty_reason: str, unknown_reason: str) -> None:
        """True, False and None are three answers, and None is not False.

        `dirty: None` means the check could not be run -- a repository configuring
        filters or hooks, which this tool declines to trigger. Reading it as clean
        is the defect an audit of 0.9.0 found on both pins at once.
        """
        states = [a.get("dirty"), b.get("dirty")]
        if any(state is True for state in states):
            reasons.append(dirty_reason)
        elif any(state is None for state in states):
            unestablished.append(unknown_reason)
        elif any(not isinstance(state, bool) for state in states):
            # A value that is neither True, False nor None is not an answer. The
            # string "true" fell through every check above and was read as clean,
            # which an external retest of 0.11.0 found: a block can say anything,
            # and what it says has to be a value this field is allowed to take.
            unestablished.append(unknown_reason)

    if not (tool_a.get("pinned") and tool_b.get("pinned")):
        unestablished.append("instrument_unpinned")
    elif not (tool_a.get("commit") and tool_b.get("commit")):
        unestablished.append("block_incomplete")
    else:
        if tool_a["commit"] != tool_b["commit"]:
            reasons.append("instrument_commit_differs")
        cleanliness(tool_a, tool_b, "instrument_dirty",
                    "instrument_cleanliness_unknown")

    # What was read, before where it came from. A commit is provenance; the digest
    # is identity, and it is the digest that licenses comparing two numbers.
    digest_a = _pin_of(first, "corpus").get("content_digest")
    digest_b = _pin_of(second, "corpus").get("content_digest")
    if not (_is_digest(digest_a) and _is_digest(digest_b)):
        # An empty string is a string. It identifies nothing, and accepting it let
        # a block claim identity it had not established.
        unestablished.append("corpus_content_unknown")
    elif digest_a != digest_b:
        reasons.append("corpus_content_differs")

    if not (corpus_a.get("pinned") and corpus_b.get("pinned")):
        unestablished.append("corpus_unpinned")
    elif not (corpus_a.get("commit") and corpus_b.get("commit")):
        unestablished.append("block_incomplete")
    else:
        if corpus_a["commit"] != corpus_b["commit"]:
            reasons.append("corpus_commit_differs")
        cleanliness(corpus_a, corpus_b, "corpus_dirty", "corpus_cleanliness_unknown")
        if corpus_a.get("shallow") != corpus_b.get("shallow"):
            reasons.append("corpus_depth_differs")

    inst_a, inst_b = _pin_of(first, "instrument"), _pin_of(second, "instrument")
    for field, reason in (("version", "instrument_version_differs"),
                          ("ruleset", "ruleset_differs"),
                          ("claimed_types", "claimed_types_differ"),
                          ("excluded_dirs", "excluded_dirs_differ")):
        if field not in inst_a or field not in inst_b:
            if "block_incomplete" not in unestablished:
                unestablished.append("block_incomplete")
        elif inst_a[field] != inst_b[field]:
            reasons.append(reason)

    if reasons:
        verdict = "not_comparable"
    elif unestablished:
        verdict = "unestablished"
    else:
        verdict = "comparable"

    return {
        "verdict": verdict,
        "differences": [{"reason": r, "meaning": INCOMPARABLE[r]} for r in reasons],
        "unestablished": [{"reason": r, "meaning": UNESTABLISHED[r]} for r in unestablished],
        "coverage_pct": [_pin_of(first, "scope").get("coverage_pct"),
                         _pin_of(second, "scope").get("coverage_pct")],
        # Shown, not compared. Two paths differing says nothing about whether the
        # runs read the same estate, and a reader who wants that reads the commits.
        "targets": [_pin_of(first, "corpus").get("target"),
                    _pin_of(second, "corpus").get("target")],
    }


EXCLUDED_PATHS_LISTED = 50


def _excluded_directories(by_path: dict[str, list[str]]) -> list[dict[str, Any]]:
    out = []
    for root in sorted(by_path):
        if root.rsplit("/", 1)[-1] == ".git":
            continue
        files = sorted(by_path[root])
        entry: dict[str, Any] = {"directory": root, "files": len(files),
                                 "paths": files[:EXCLUDED_PATHS_LISTED]}
        if len(files) > EXCLUDED_PATHS_LISTED:
            entry["paths_not_listed"] = len(files) - EXCLUDED_PATHS_LISTED
            rest = json.dumps(files[EXCLUDED_PATHS_LISTED:], separators=(",", ":"), ensure_ascii=False)
            entry["paths_not_listed_sha256"] = hashlib.sha256(rest.encode("utf-8", "surrogatepass")).hexdigest()
        out.append(entry)
    return out


def _read_in_part(problems: list[dict[str, Any]], undecoded: list[str]) -> list[str]:
    """The files read only in part or decoded to nothing, each once (rows 229, 333, 362)."""
    return sorted({p.get("path") for p in problems} | set(undecoded))


def verdict_line(block: dict[str, Any]) -> str:
    """The verdict, and what the directory exclusions removed before counting.

    A file in vendor/ left the denominator with nothing said in the sentence: "read every
    one of the 3 files" of a 4-file tree (ZA-OPRAVYANE row 49). `.git` is not named; git
    metadata is not part of the estate and is in every checkout."""
    excluded = ((block["scope"].get("files_excluded_before_counting") or {})
                .get("by_directory") or {})
    named = sorted(((n, d) for d, n in excluded.items() if d != ".git" and n),
                   key=lambda nd: (-nd[0], nd[1]))
    into = [e for e in (block.get("symlinks_not_followed") or {}).get("paths") or []
            if e.get("points_into_tree")]
    said = _verdict(block) + "".join(
        f" {e['path']} points into the scanned tree ({e['target'].rstrip('/')}/), which was "
        f"walked." for e in into)
    if not named:
        return said
    return (said + " Left out before counting, by directory name: "
            + ", ".join(f"{n} file{'' if n == 1 else 's'} in {d}/" for n, d in named) + ".")


def _verdict(block: dict[str, Any]) -> str:
    """One sentence for the person who signs the report rather than runs the tool.

    Derived from the block's own identity flag rather than recomputed from the
    counts. Recomputing would let this sentence and the block disagree, which is
    the version-versus-commit failure in miniature.
    """
    scope = block["scope"]
    hidden = (block.get("directories_not_entered") or {}).get("count", 0)
    if hidden:
        return (f"This scan cannot account for every file: {hidden} "
                f"director{'y' if hidden == 1 else 'ies'} could not be entered, so the "
                f"{scope['files_present']} files counted are not all there were.")
    links = block.get("symlinks_not_followed") or {}
    linked_dirs = links.get("directories", 0) - links.get("directories_into_tree", 0)
    if linked_dirs:
        subject = ("1 linked directory was" if linked_dirs == 1
                   else f"{linked_dirs} linked directories were")
        return (f"This scan cannot account for every file: {subject} not followed, so how "
                f"many files they hold is unknown; {scope['files_present']} were counted "
                f"outside them.")
    if not block["accounts_for_every_file"]:
        return (f"This scan cannot account for every file: {scope['files_present']} were "
                f"present and the reasons given do not add up to them.")
    # Rows 229, 333, 362: a file opened and read only in part -- a block that did not parse,
    # a device grammar matched by its words, a claimed file that gave nothing decodable --
    # is not a file "read" without qualification.
    partly = _read_in_part((block.get("examined_partly") or {}).get("items", []),
                           (block.get("examined_without_result") or {}).get("paths", []))
    if partly:
        # Both figures named, so the opened share cannot be read as the share read in full.
        full = scope.get("read_in_full_pct")
        some = (f"{'was' if len(partly) == 1 else 'were'} read only in part or gave nothing "
                f"it could decode, {'named' if len(partly) == 1 else 'each named'} with a reason"
                + (f" ({full}% of the files given were read in full)" if full is not None else ""))
        if scope["files_not_examined"] == 0:
            return (f"This scan opened every one of the {scope['files_present']} files it was "
                    f"given; {len(partly)} of them {some}.")
    if scope["files_not_examined"] == 0:
        return (f"This scan read every one of the {scope['files_present']} files it was "
                f"given.")
    # One clause, naming where the mass of the gap sits. Not the breakdown: a
    # breakdown is a table and gets left behind, a clause travels with the number
    # and a reader who strips it has removed something visible from a sentence.
    gap = next((r for r in block["not_examined"]
                if r["count"] and (r.get("concentration") or {}).get("largest_group")), None)
    clause = ""
    if gap:
        c = gap["concentration"]
        g = c["largest_group"]
        kinds = [("files with no extension" if k == "(no extension)" else k)
                 for k in g["kinds"]]
        named = kinds[0] if len(kinds) == 1 else f"{', '.join(kinds[:-1])} and {kinds[-1]}"
        # Three values, and each earns its room. The cardinality is the null the
        # share is read against: three of 24 kinds at 69% is five times a flat
        # split, three of five at 69% is barely more than one (Nguyen Xuan Dong).
        # The partition says what a kind is, because the same repository split by
        # directory or by language gives a different share with nothing changing
        # on disk (Govardhan Yadava). Bracketed mid-sentence, because a trailing
        # clause can be dropped by stopping early and a bracket has to be cut into.
        unit = c["partition"].split()[-1] if c.get("partition") else "kinds"
        clause = (f" ({len(kinds)} of {c['distinct_kinds']}, by {unit} — {named} — "
                  f"being {g['share_pct']}% of them)")
    remaining = scope["files_not_examined"]
    tail = "is listed with a reason" if remaining == 1 else "are listed with a reason each"
    return (f"This scan read {scope['files_examined']} of {scope['files_present']} files "
            f"({scope['coverage_pct']}%); the remaining {remaining}{clause} {tail}"
            + (f"; of those read, {len(partly)} {some}." if partly else "."))
