"""Row 1029: `uses: StanimirTenev/qrp-mcp@v0.62.0` ran 0.61.1. The pins in action.yml and
plugin/.mcp.json moved in a commit after the tag, so the tagged commit held the release before
(v0.61.0, v0.61.1 and v0.62.0). The `versions` job, which every publishing job waits for, now reads
them too. The check is taken from the workflow and run here as the runner runs it."""
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
READS = ["pyproject.toml", "src/qrp_mcp/__init__.py", "server.json", "crates/qrpscan/Cargo.toml",
         "crates/qrpscan-py/Cargo.toml", "crates/qrpscan-py/pyproject.toml", "action.yml",
         "plugin/.mcp.json", "plugin/pyproject.toml"]

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="the job runs tomllib")


def _job(name):
    text = (ROOT / ".github" / "workflows" / "qrpscan.yml").read_text(encoding="utf-8")
    return re.search(rf"^  {name}:\n((?:    .*\n|\n)*)", text, re.M).group(1)


@pytest.fixture
def released(tmp_path):
    """The tree as it is at a release: every version and every pin 9.8.7."""
    from qrp_mcp import __version__
    for name in READS:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, tmp_path / name)
        text = (tmp_path / name).read_text(encoding="utf-8")
        text = text.replace(__version__, "9.8.7")
        text = re.sub(r"qrp-mcp==\d[\w.]*", "qrp-mcp==9.8.7", text)
        if name == "plugin/pyproject.toml":
            text = re.sub(r'(?m)^version = ".*"', 'version = "9.8.7"', text)
        (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


def _check(tree, tag="v9.8.7"):
    code = textwrap.dedent(re.search(r"python3 - <<'EOF'\n(.*?)\n\s*EOF\n", _job("versions"), re.S)[1])
    return subprocess.run([sys.executable, "-"], input=code, cwd=tree, text=True,
                          capture_output=True, env={**os.environ, "TAG": tag})


def test_a_tag_whose_pins_are_its_own_version_goes_out(released):
    got = _check(released)
    assert got.returncode == 0, got.stdout + got.stderr


@pytest.mark.parametrize("name, was", [("action.yml", "qrp-mcp==9.8.7"),
                                       ("plugin/.mcp.json", "qrp-mcp==9.8.7"),
                                       ("plugin/pyproject.toml", "qrp-mcp==9.8.7"),
                                       ("plugin/pyproject.toml", 'version = "9.8.7"')])
@pytest.mark.parametrize("instead", ["9.8.6", None])
def test_a_pin_of_another_version_stops_the_release(released, name, was, instead):
    file = released / name
    text = file.read_text(encoding="utf-8")
    assert was in text
    if instead is None and was.startswith("version"):
        instead = "9.8.70"
    now = was.replace("9.8.7", instead) if instead else "qrp-mcp"       # None: no pin at all
    file.write_text(text.replace(was, now), encoding="utf-8")
    got = _check(released)
    assert got.returncode == 1 and f"BAD {name}" in got.stdout, got.stdout + got.stderr


def test_control_a_version_of_the_packages_still_stops_it(released):
    got = _check(released, tag="v9.8.8")
    assert got.returncode == 1 and "BAD pyproject.toml" in got.stdout


def test_nothing_is_published_without_the_check():
    """Every job that uploads waits for `versions`, directly or through one that does."""
    text = (ROOT / ".github" / "workflows" / "qrpscan.yml").read_text(encoding="utf-8")
    jobs = re.findall(r"^  ([\w-]+):\n(?=    )", text[text.index("\njobs:"):], re.M)
    needs = {}
    for job in jobs:
        found = re.search(r"^    needs: *(.+)$", _job(job), re.M)
        needs[job] = re.findall(r"[\w-]+", found[1]) if found else []

    def waits(job):
        return "versions" in needs[job] or any(waits(n) for n in needs[job])
    for job in ("pypi-qrpscan", "pypi-qrp-mcp", "crates-io", "release"):
        assert waits(job), (job, needs)
