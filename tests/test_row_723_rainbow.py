"""Row 723 (07.12.2026; probe `linkedin-postove/2026-12-07/kahrobaei/proba/pq.c`, 0.56.0):
`OQS_SIG_new("Rainbow-I-Classic")` gave nothing -- `grep -ri rainbow src/` was empty, while SIKE
was known as broken. Rainbow, the round-3 multivariate finalist, is broken in public (Beullens,
ePrint 2022/214, read 08.12.2026). The spellings: liboqs's algorithm names and ids, PQClean's
namespace. GeMSS is not added: its attack paper was not read for this row."""

from __future__ import annotations

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory

LINES = ['OQS_SIG *s = OQS_SIG_new("Rainbow-I-Classic");',
         "x = OQS_SIG_alg_rainbow_V_compressed;",
         "PQCLEAN_RAINBOWICLASSIC_CLEAN_crypto_sign_keypair(pk, sk);",
         'const char *n = "Rainbow-III-Circumzenithal";']


@pytest.mark.parametrize("line", LINES)
def test_rainbow_is_found_and_broken(tmp_path, line):
    (tmp_path / "pq.c").write_text(line + "\n")
    result = scan_directory(tmp_path)
    found = [f for f in result["findings"] if f["algorithm_family"] == "Rainbow"]
    assert found, result["findings"]
    f = found[0]
    assert (f["pqc_family"], f["pqc_status"], f["classification"]) == (
        "multivariate", "broken", "deprecated_weak"), f
    assert "2022/214" in f["reason"]
    assert "Rainbow" in {c.get("name") for c in cyclonedx.build(result)["components"]}


@pytest.mark.parametrize("line", ["rainbow_table = load()", "colors = RAINBOW", "rainbow-1-colour"])
def test_the_word_alone_is_not_rainbow(tmp_path, line):
    (tmp_path / "a.py").write_text(line + "\n")
    assert not [f for f in scan_directory(tmp_path)["findings"] if f["algorithm_family"] == "Rainbow"]
