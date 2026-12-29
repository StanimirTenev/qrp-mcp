"""Inputs of rows 1056 (a hash of Ruby's Digest) and 1057 (a commented-out command in YAML), shared with the Rust
twin (crates/qrpscan/tests/fixtures/row1056.json).

name -> (file name, text, the rows it must give: [category, line, algorithm or command, evidence_kind or ""]).
Run as a script this writes the fixture; the Rust test compares the whole rows with Python's."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1056.json"
CI = ".github/workflows/release.yml"
S, C = "source_code", "ci_pipeline"


def _job(*lines: str) -> str:
    return "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n" + "".join(f"          {x}\n" for x in lines)


CASES = {
    # -- 1056 -----------------------------------------------------------------------------------
    "md5_hexdigest": ("a.rb", "def f(b)\n  Digest::MD5.hexdigest(b)\nend\n", [[S, 2, "MD5", "call"]]),
    "sha1_row_of_the_core_is_not_doubled": ("a.rb", "def f(b)\n  Digest::SHA1.new << b\nend\n", [[S, 2, "SHA1", "declaration"]]),
    "openssl_digest": ("a.rb", "def f(b)\n  OpenSSL::Digest::MD5.hexdigest(b)\nend\n", [[S, 2, "MD5", "call"]]),
    "top_level": ("a.rake", "x = ::Digest::MD5.base64digest(b)\n", [[S, 1, "MD5", "call"]]),
    "by_symbol": ("a.rb", "x = Digest(:MD5).hexdigest(b)\n", [[S, 1, "MD5", "call"]]),
    "one_row_a_line": ("a.rb", "x = [Digest::MD5.hexdigest(a), Digest::MD5.hexdigest(b)]\n", [[S, 1, "MD5", "call"]]),
    "sha256_is_no_row": ("a.rb", "x = Digest::SHA256.hexdigest(b)\n", []),
    "another_s_module": ("a.rb", "x = My::Digest::MD5.hexdigest(b)\ny = MyDigest::MD5.hexdigest(b)\n", []),
    "in_a_comment": ("a.rb", "# Digest::MD5.hexdigest(b)\nx = 1\n", []),
    "in_a_string": ("a.rb", "x = 'Digest::MD5.hexdigest(b)'\n", []),
    # -- 1057 -----------------------------------------------------------------------------------
    "commented_command": (CI, _job("# gpg --detach-sign dist/app.tgz", "gpg --detach-sign dist/app.tgz"), [[C, 7, "gpg_sign", ""]]),
    "commented_step": (CI, "jobs:\n  a:\n    steps:\n      # - run: gpg --detach-sign a.tgz\n      - run: gpg --detach-sign b.tgz\n", [[C, 5, "gpg_sign", ""]]),
    "comment_after": (CI, _job("make dist  # later: gpg --detach-sign dist/app.tgz"), []),
    "comment_after_twin": (CI, _job("gpg --detach-sign dist/app.tgz  # signs the archive"), [[C, 6, "gpg_sign", ""]]),
    "hash_in_quotes": (CI, _job('git log --format="# %s" && gpg --detach-sign a.tgz'), [[C, 6, "gpg_sign", ""]]),
    "hash_in_a_string_of_two_lines": (CI, _job('echo "a', 'b # c" && gpg --detach-sign a.tgz'), [[C, 7, "gpg_sign", ""]]),
    "hash_in_a_word": (CI, _job("gpg --output a#1.sig --detach-sign a.tgz"), [[C, 6, "gpg_sign", ""]]),
}


def write(root: Path) -> None:
    for name, (file, text, _) in CASES.items():
        path = root / name / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def evidence(root: Path) -> dict[str, dict[str, list[dict]]]:
    from qrp_mcp.scan import scan_directory
    out = {}
    for name in CASES:
        found = scan_directory(root / name)["evidence"]
        out[name] = {c: found[c] for c in (S, C)}
    return out


def said(rows: dict[str, list[dict]]) -> list[list]:
    return [[c, r["line"], r.get("algorithm") or r.get("command_type"), r.get("evidence_kind") or ""] for c, rs in rows.items() for r in rs]


def answers(root: Path) -> dict[str, dict]:
    write(root)
    got = evidence(root)
    return {name: {"file": file, "text": text, "want": want, "rows": got[name]} for name, (file, text, want) in CASES.items()}


if __name__ == "__main__":
    import sys
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        FIXTURE.write_text(json.dumps(answers(Path(folder)), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
