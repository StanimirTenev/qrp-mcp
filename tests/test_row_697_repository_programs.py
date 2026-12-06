"""Row 697: scanning a foreign repository must never run a program its configuration names.

Reproduced on 0.55.0 (04.12 and again 06.12): a commit with a `gpgsig` header, the
repository's own `log.showSignature=true` and `gpg.program=<marker>` -- `qrp-mcp scan`
exited 0 and the marker had been started with `--verify`, from `git log -1 --format=%cI`
in the corpus pin. The same held for gpg.openpgp/ssh/x509.program, for a clean filter
named in `.git/config.worktree` (the guard read `config --local`, which does not read
that file), for a clean filter in a submodule's configuration (status recursed into it),
for a partial clone's lazy fetch (core.sshCommand, remote.*.uploadpack), and for a
directory laid out as a bare repository or a `.git` file pointing inside the tree.

Every trap here is first shown to fire under plain git (`_armed`), so a test that passes
proves the scanner did not start it, not that the trap was inert. The vectors 0.55.0 did
not reach (pager, diff.external, textconv, hooks, filters in .git/config and its includes,
core.sshCommand without a transport) are kept as guards: each would run under a git call
the scanner might add later.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parents[1]

pytestmark = [
    pytest.mark.skipif(not shutil.which("git"), reason="needs git"),
    pytest.mark.skipif(os.name != "posix", reason="POSIX marker scripts"),
]

_SIGNATURES = {
    "openpgp": "-----BEGIN PGP SIGNATURE-----\n \n iQEz\n -----END PGP SIGNATURE-----",
    "ssh": "-----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n -----END SSH SIGNATURE-----",
    "x509": "-----BEGIN SIGNED MESSAGE-----\n MIAG\n -----END SIGNED MESSAGE-----",
}


def _git(repo: Path, *args: str, stdin: str | None = None) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True, input=stdin).stdout


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@e.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "a.py").write_text("import rsa\nkey = rsa.newkeys(2048)\n")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-qm", "c")
    return repo


def _marker(tmp_path: Path) -> tuple[Path, Path]:
    """A program that records it ran and reads nothing, so nothing waits on it."""
    ran = tmp_path / "RAN"
    program = tmp_path / "marker.sh"
    program.write_text(f'#!/bin/sh\necho "$0 $*" >> {ran}\nexit 0\n')
    program.chmod(0o755)
    return program, ran


def _sign_head(repo: Path, kind: str = "openpgp") -> None:
    tree = _git(repo, "write-tree").strip()
    parent = _git(repo, "rev-parse", "HEAD").strip()
    body = (f"tree {tree}\nparent {parent}\nauthor t <t@e.invalid> 1700000000 +0000\n"
            f"committer t <t@e.invalid> 1700000000 +0000\ngpgsig {_SIGNATURES[kind]}\n\nsigned\n")
    commit = _git(repo, "hash-object", "-t", "commit", "-w", "--stdin", stdin=body).strip()
    _git(repo, "update-ref", "HEAD", commit)


def _changed(repo: Path) -> None:
    (repo / "a.py").write_text("import rsa\nkey = rsa.newkeys(4096)\n")


def _armed(where: Path, ran: Path, *command: str) -> None:
    """The trap fires under plain git; then the record is cleared for the scan."""
    if command[0] == "-p":                 # a pager starts only on a terminal
        import pty
        leader, follower = pty.openpty()
        try:
            subprocess.run(["git", "-C", str(where), *command], stdout=follower,
                           stderr=follower, stdin=subprocess.DEVNULL, timeout=60)
        finally:
            os.close(follower)
            os.close(leader)
    else:
        subprocess.run(["git", "-C", str(where), *command], capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert ran.exists(), f"the trap does not fire under `git {' '.join(command)}`: proves nothing"
    ran.unlink()


def _pin(result: dict) -> dict:
    return result["coverage"]["corpus"]["pinned_at"]


# --- reproduced on 0.55.0: each of these ran its program ------------------------------

@pytest.mark.parametrize("kind, key, extra", [
    ("openpgp", "gpg.program", {}),
    ("openpgp", "gpg.openpgp.program", {}),
    ("ssh", "gpg.ssh.program", {"gpg.format": "ssh"}),
    ("x509", "gpg.x509.program", {}),
])
def test_a_signed_head_does_not_start_the_repositorys_verifier(tmp_path, kind, key, extra):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _sign_head(repo, kind)
    _git(repo, "config", "log.showSignature", "true")
    _git(repo, "config", key, str(program))
    for k, v in extra.items():
        _git(repo, "config", k, v)
    if kind == "ssh":
        allowed = tmp_path / "allowed"
        allowed.write_text("t@e.invalid ssh-ed25519 AAAA\n")
        _git(repo, "config", "gpg.ssh.allowedSignersFile", str(allowed))
    _armed(repo, ran, "log", "-1", "--format=%cI")
    pin = _pin(scan_directory(str(repo)))
    assert not ran.exists(), ran.read_text()
    # Answered, not dropped: the date is still read, without verifying anything.
    assert pin["committed_at"] == "2023-11-14T22:13:20+00:00"


def test_a_filter_in_config_worktree_keeps_status_from_running(tmp_path):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _git(repo, "config", "extensions.worktreeConfig", "true")
    (repo / ".gitattributes").write_text("*.py filter=x\n")
    _git(repo, "config", "--worktree", "filter.x.clean", str(program))
    _changed(repo)
    _armed(repo, ran, "status", "--porcelain")
    pin = _pin(scan_directory(str(repo)))
    assert not ran.exists(), ran.read_text()
    assert pin["dirty"] is None and pin["dirty_not_checked"]


def test_a_filter_in_a_submodules_config_is_not_run(tmp_path):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    sub = tmp_path / "subsrc"
    sub.mkdir()
    _git(sub, "init", "-q")
    (sub / "b.py").write_text("x = 1\n")
    (sub / ".gitattributes").write_text("*.py filter=x\n")
    _git(sub, "add", ".")
    _git(sub, "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "s")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "sub")
    _git(repo, "commit", "-qm", "sub")
    _git(repo / "sub", "config", "filter.x.clean", str(program))
    (repo / "sub" / "b.py").write_text("x = 2\n")
    _armed(repo, ran, "status", "--porcelain")
    scan_directory(str(repo))
    assert not ran.exists(), ran.read_text()


def _partial_clone_missing_head(repo: Path) -> None:
    _git(repo, "config", "core.repositoryformatversion", "1")
    _git(repo, "config", "extensions.partialClone", "origin")
    _git(repo, "config", "remote.origin.promisor", "true")
    objects = [_git(repo, "rev-parse", rev).strip() for rev in ("HEAD", "HEAD^{tree}", "HEAD:a.py")]
    for obj in objects:
        (repo / ".git" / "objects" / obj[:2] / obj[2:]).unlink()


def test_a_lazy_fetch_does_not_start_the_repositorys_ssh_command(tmp_path):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _git(repo, "config", "remote.origin.url", "ssh://h.invalid/x")
    _git(repo, "config", "core.sshCommand", str(program))
    _partial_clone_missing_head(repo)
    _armed(repo, ran, "log", "-1", "--format=%cI")
    scan_directory(str(repo))
    assert not ran.exists(), ran.read_text()


def test_a_lazy_fetch_does_not_start_the_repositorys_upload_pack(tmp_path):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _git(repo, "config", "remote.origin.url", str(tmp_path / "nowhere"))
    _git(repo, "config", "remote.origin.uploadpack", str(program))
    # The repository may allow the file transport for itself; that must not count either.
    _git(repo, "config", "protocol.file.allow", "always")
    _partial_clone_missing_head(repo)
    _armed(repo, ran, "log", "-1", "--format=%cI")
    scan_directory(str(repo))
    assert not ran.exists(), ran.read_text()


def test_a_directory_laid_out_as_a_bare_repository_is_not_adopted(tmp_path):
    """HEAD, objects/, refs/ and a `config` as ordinary files of the scanned tree: they
    survive a tarball or a clone, unlike .git/config."""
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _sign_head(repo)
    tree = tmp_path / "tree"
    tree.mkdir()
    for name in ("HEAD", "objects", "refs", "index"):
        source = repo / ".git" / name
        (shutil.copytree if source.is_dir() else shutil.copy)(source, tree / name)
    (tree / "a.py").write_text((repo / "a.py").read_text())
    (tree / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                                 f"\tworktree = .\n[log]\n\tshowSignature = true\n"
                                 f"[gpg]\n\tprogram = {program}\n")
    _armed(tree, ran, "log", "-1", "--format=%cI")
    result = scan_directory(str(tree))
    assert not ran.exists(), ran.read_text()
    assert _pin(result)["pinned"] is False


def test_a_dot_git_file_pointing_inside_the_tree_does_not_start_its_verifier(tmp_path):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _sign_head(repo)
    _git(repo, "config", "log.showSignature", "true")
    _git(repo, "config", "gpg.program", str(program))
    (repo / ".git").rename(repo / "hidden")
    (repo / ".git").write_text("gitdir: hidden\n")
    _armed(repo, ran, "log", "-1", "--format=%cI")
    scan_directory(str(repo))
    assert not ran.exists(), ran.read_text()


# --- not reached on 0.55.0: guards, each armed under plain git ------------------------

def _guard_case(tmp_path, setup, *command):
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    setup(repo, program)
    _armed(repo, ran, *command)
    result = scan_directory(str(repo))
    assert not ran.exists(), ran.read_text()
    return result


def test_guard_fsmonitor(tmp_path):
    _guard_case(tmp_path, lambda r, p: _git(r, "config", "core.fsmonitor", str(p)), "status")


def test_guard_fsmonitor_in_config_worktree(tmp_path):
    def setup(r, p):
        _git(r, "config", "extensions.worktreeConfig", "true")
        _git(r, "config", "--worktree", "core.fsmonitor", str(p))
    _guard_case(tmp_path, setup, "status")


def test_guard_pager(tmp_path):
    def setup(r, p):
        _git(r, "config", "core.pager", str(p))
        for c in ("log", "status", "ls-files", "rev-parse", "config"):
            _git(r, "config", f"pager.{c}", str(p))
    # The plain-git control runs `git -p log` on a terminal (_armed).
    _guard_case(tmp_path, setup, "-p", "log", "-1")


def test_guard_diff_external(tmp_path):
    def setup(r, p):
        _git(r, "config", "diff.external", str(p))
        _changed(r)
    _guard_case(tmp_path, setup, "diff")


def test_guard_textconv(tmp_path):
    def setup(r, p):
        (r / ".gitattributes").write_text("*.py diff=x\n")
        _git(r, "config", "diff.x.textconv", str(p))
        _changed(r)
    _guard_case(tmp_path, setup, "diff")


def test_guard_ssh_command(tmp_path):
    def setup(r, p):
        _git(r, "config", "core.sshCommand", str(p))
    _guard_case(tmp_path, setup, "ls-remote", "ssh://h.invalid/x")


def test_guard_hook_on_an_index_refresh(tmp_path):
    def setup(r, p):
        hook = r / ".git" / "hooks" / "post-index-change"
        shutil.copy(p, hook)
        hook.chmod(0o755)
        os.utime(r / "a.py", (1, 1))
    _guard_case(tmp_path, setup, "status")


def test_guard_hooks_path_inside_the_tree(tmp_path):
    def setup(r, p):
        (r / "hk").mkdir()
        shutil.copy(p, r / "hk" / "post-index-change")
        (r / "hk" / "post-index-change").chmod(0o755)
        _git(r, "config", "core.hooksPath", "hk")
        os.utime(r / "a.py", (1, 1))
    _guard_case(tmp_path, setup, "status")


@pytest.mark.parametrize("how", ["local", "process", "include", "includeIf"])
def test_guard_filters(tmp_path, how):
    def setup(r, p):
        (r / ".gitattributes").write_text("*.py filter=x\n")
        if how == "local":
            _git(r, "config", "filter.x.clean", str(p))
        elif how == "process":
            _git(r, "config", "filter.x.process", str(p))
        else:
            inc = r / "inc.cfg"
            inc.write_text(f'[filter "x"]\n\tclean = {p}\n')
            key = "include.path" if how == "include" else f"includeIf.gitdir:{r}/.git.path"
            _git(r, "config", key, str(inc))
        _changed(r)
    pin = _pin(_guard_case(tmp_path, setup, "status"))
    assert pin["dirty"] is None and pin["dirty_not_checked"]


# --- the pin still answers on an ordinary repository ---------------------------------

def test_a_signed_repository_without_traps_is_still_pinned_and_dated(tmp_path):
    repo = _repo(tmp_path)
    _sign_head(repo)
    pin = _pin(scan_directory(str(repo)))
    assert pin["pinned"] is True and pin["commit"] == _git(repo, "rev-parse", "HEAD").strip()
    assert pin["committed_at"] == "2023-11-14T22:13:20+00:00"
    assert pin["dirty"] is False
    _changed(repo)
    assert _pin(scan_directory(str(repo)))["dirty"] is True


def test_a_submodule_moved_to_another_commit_is_still_dirty(tmp_path):
    """--ignore-submodules=dirty: content changed inside a submodule is no longer looked
    at (that is where its own configuration runs), the commit it is checked out at is."""
    repo = _repo(tmp_path)
    sub = tmp_path / "subsrc"
    sub.mkdir()
    _git(sub, "init", "-q")
    (sub / "b.py").write_text("x = 1\n")
    _git(sub, "add", ".")
    _git(sub, "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "s")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "sub")
    _git(repo, "commit", "-qm", "sub")
    assert _pin(scan_directory(str(repo)))["dirty"] is False
    (repo / "sub" / "b.py").write_text("x = 2\n")
    _git(repo / "sub", "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qam", "s2")
    assert _pin(scan_directory(str(repo)))["dirty"] is True


# --- the three ways out: CLI subprocess, MCP over stdio, the self-seeded control ------

def _gpg_trap(tmp_path: Path) -> tuple[Path, Path]:
    repo = _repo(tmp_path)
    program, ran = _marker(tmp_path)
    _sign_head(repo)
    _git(repo, "config", "log.showSignature", "true")
    _git(repo, "config", "gpg.program", str(program))
    _armed(repo, ran, "log", "-1", "--format=%cI")
    return repo, ran


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONSAFEPATH", "PYTHONPATH")}
    env.update(PYTHONPATH=str(ROOT / "src"), QRP_MCP_CACHE="0")
    return env


@pytest.mark.parametrize("command", ["scan", "cbom"])
def test_the_cli_does_not_start_the_verifier(tmp_path, command):
    repo, ran = _gpg_trap(tmp_path)
    out = tmp_path / "out.json"
    done = subprocess.run([sys.executable, "-m", "qrp_mcp.server", command, str(repo),
                           "--no-config", "--out", str(out)], cwd=tmp_path, env=_env(),
                          capture_output=True, text=True, timeout=300)
    assert done.returncode in (0, 1), done.stderr
    assert out.exists()
    assert not ran.exists(), ran.read_text()


def _rpc(proc, i, method, params):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method,
                                 "params": params}) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        assert line, "the server closed its output"
        message = json.loads(line)
        if message.get("id") == i:
            return message


@pytest.mark.parametrize("tool", ["scan_repo", "export_cbom", "run_self_seeded_control"])
def test_the_mcp_tools_do_not_start_the_verifier(tmp_path, tool):
    repo, ran = _gpg_trap(tmp_path)
    launcher = tmp_path / "launch.py"
    launcher.write_text("from qrp_mcp.server import main\nmain()\n")
    proc = subprocess.Popen([sys.executable, str(launcher)], cwd=repo, env=_env(), text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL)
    try:
        _rpc(proc, 1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "test", "version": "0"}})
        proc.stdin.write(json.dumps({"jsonrpc": "2.0",
                                     "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()
        answer = _rpc(proc, 2, "tools/call", {"name": tool, "arguments": {"path": "."}})
    finally:
        proc.stdin.close()
        proc.wait(timeout=120)
    assert "error" not in answer and not answer["result"].get("isError"), answer
    assert not ran.exists(), ran.read_text()


# --- the one other toolchain started on a scanned tree: go, in build-gap --------------

def test_build_gap_keeps_go_from_switching_to_a_toolchain_the_tree_names(tmp_path, monkeypatch):
    """A go.mod or go.work naming `toolchain go1.N` in the working directory makes go
    download that toolchain and run it in its place (seen with go 1.22: "go: downloading
    go1.99.1"). The toolchain is told to stay local and to ignore a workspace."""
    from qrp_mcp import buildgap
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.99\n\ntoolchain go1.99.1\n")
    seen = tmp_path / "env"
    fake_go = tmp_path / "go"
    fake_go.write_text(f'#!/bin/sh\necho "$GOTOOLCHAIN $GOWORK" >> {seen}\nexit 1\n')
    fake_go.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GOTOOLCHAIN", raising=False)
    assert buildgap.go_binary(tmp_path / "go.mod", str(fake_go)) is None
    assert seen.read_text().split() == ["local", "off"]
