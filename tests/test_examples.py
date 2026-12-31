"""The examples of examples/ run as they are written, each where its language and `qrpscan` are installed."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
PROJECT = str(EXAMPLES / "project")
SAID = ["keys.py:4 RSA", "keys.py:5 SHA-256", "read 1 of 2 files"]


def needs(*programs: str) -> None:
    for name in programs:
        if not shutil.which(name):
            pytest.skip(f"{name} is not installed")


def run(*command: str, cwd: Path = EXAMPLES, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(command, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=900)
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout


def test_python():
    if importlib.util.find_spec("qrpscan") is None:
        pytest.skip("the module qrpscan is not installed")
    assert run(sys.executable, "python/main.py", PROJECT).splitlines() == SAID


def test_go():
    needs("go", "qrpscan")
    assert sorted(run("go", "run", ".", PROJECT, cwd=EXAMPLES / "go").splitlines()) == sorted(SAID)


def test_node():
    needs("node", "qrpscan")
    assert run("node", "node/main.mjs", PROJECT).splitlines() == SAID


def test_c(tmp_path):
    needs("cc", "qrpscan")
    run("cc", "-Wall", "-Wextra", "-Werror", "c/main.c", "-o", str(tmp_path / "example"))
    run(str(tmp_path / "example"), PROJECT, str(tmp_path / "cbom.json"))
    assert json.loads((tmp_path / "cbom.json").read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
    refused = subprocess.run([str(tmp_path / "example"), "/no/such/folder", str(tmp_path / "no.json")], capture_output=True)
    assert refused.returncode == 2 and not (tmp_path / "no.json").exists()


def test_java(tmp_path):
    needs("java", "qrpscan")
    run("java", "java/Main.java", PROJECT, str(tmp_path / "cbom.json"))
    assert json.loads((tmp_path / "cbom.json").read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


@pytest.mark.skipif(not os.environ.get("QRP_EXAMPLES_RUST"), reason="builds the crate from crates.io; set QRP_EXAMPLES_RUST=1")
def test_rust(tmp_path):
    needs("cargo")
    assert run("cargo", "run", "-q", "--", PROJECT, cwd=EXAMPLES / "rust", env={"CARGO_TARGET_DIR": str(tmp_path)}).splitlines() == SAID
