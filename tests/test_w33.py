"""W33, the third round of fixes of 0.64.0: letters that are not ASCII, strings in a row, a padding with a name."""

from __future__ import annotations

import json

import pytest
from _cases_w33 import BLANK, CONSTANTS, CONTINUED, FIXTURE, NAMED, PADDINGS, SQL, UNSETTLED, documents, raw


@pytest.fixture(scope="module")
def docs(tmp_path_factory):
    return documents(tmp_path_factory.mktemp("docs"))


@pytest.mark.parametrize("name", raw())
def test_a_string_hides_nothing_of_what_stands_beside_it(name, docs):
    runs = {n for n, line in enumerate(raw()[name][1].split("\n"), 1) if "RUNS" in line}
    assert {r[1] for r in docs[f"raw/{name}"]["said"] if r[0] == "symmetric" and r[2] == "SHA-256" and r[4] == "use"} == runs


@pytest.mark.parametrize("ext", CONSTANTS)
def test_the_letters_of_a_name_change_nothing(ext, docs):
    first, *others = [docs[f"names/{ext}/{n}"]["said"] for n in range(len(NAMED))]
    assert all(said == first for said in others) and any(r[0] == "source_code" and r[4] != "mention" for r in first)


@pytest.mark.parametrize("ext", sorted({n.split("/")[0] for n in BLANK}))
def test_a_letter_is_not_the_blank_name(ext, docs):
    assert docs[f"blank/{ext}/ρ"]["said"] == docs[f"blank/{ext}/r"]["said"] != docs[f"blank/{ext}/_"]["said"]


@pytest.mark.parametrize("name", PADDINGS)
def test_a_padding_with_a_name(name, docs):
    """RSA is used at these lines; at no other line is it said to be."""
    rows = [r for r in docs[f"padding/{name}"]["said"] if r[0] == "source_code" and r[2] == "RSA"]
    assert {r[1] for r in rows if r[4] == "use"} == PADDINGS[name][1], rows


@pytest.mark.parametrize("name", SQL)
def test_what_a_database_computes(name, docs):
    """At these lines the hash is used; at no other line is it said to be."""
    rows = [r for r in docs[f"sql/{name}"]["said"] if r[0] == "source_code"]
    assert {r[1] for r in rows if r[4] == "use"} == SQL[name][2], rows


@pytest.mark.parametrize("name", UNSETTLED)
def test_a_name_in_quotes_that_is_not_settled(name, docs):
    rows = [r for r in docs[f"unsettled/{name}"]["said"] if r[0] == "source_code" and r[1] == UNSETTLED[name][2]]
    assert rows and {r[4] for r in rows} == {"not_established"}, rows


@pytest.mark.parametrize("name", CONTINUED)
def test_a_string_that_goes_on_behind_a_backslash(name, docs):
    assert [r[1] for r in docs[f"continued/{name}"]["said"] if r[0] == "symmetric" and r[2] == "MD5" and r[4] == "use"] == [2]


def test_the_stored_answers_are_these(docs):
    """The Rust twin (tests_w33.rs) is held to the same file."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(docs))
