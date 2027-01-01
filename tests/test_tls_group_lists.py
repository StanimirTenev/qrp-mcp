"""Rows 1172, 1173: a list of TLS groups under the names PostgreSQL 18 (`ssl_groups`) and NTPsec (`nts tlsecdhcurves`) give it reads
as nginx's `ssl_ecdh_curve` does."""

import json

import pytest

from _cases_tls_lists import CASES, FIXTURE, NO_SETTING, read


@pytest.fixture(scope="module", params=CASES)
def said(request):
    return request.param, read(*CASES[request.param][:2])


def test_the_groups_offered_alone(said):
    name, got = said
    alone = {r[4]: r[1] for r in got["rows"] if r[0] == "tls_groups"}
    assert alone == CASES[name][2]
    assert got["termination"] == (name not in NO_SETTING)


def test_the_setting_is_a_use(said):
    name, got = said
    for line, uses in CASES[name][3].items():
        assert {r[6] for r in got["rows"] if r[1] == line} == uses


def test_the_fixture_of_the_rust_test_is_what_python_reads(said):
    name, got = said
    assert json.loads(json.dumps(got)) == json.loads(FIXTURE.read_text(encoding="utf-8"))[name]["said"]
