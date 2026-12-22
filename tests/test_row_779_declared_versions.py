"""Row 779 (0.60.0; John Bommeraveni Joseph, probe linkedin-postove/2026-12-11/joseph/proba): a pom.xml
with org.jpos:jpos 3.0.0 and bcprov-jdk18on 1.78.1. (1) jPOS was not reported anywhere --
`dependencies_not_in_table` read only requirements/pyproject/Pipfile/package.json, not Maven or
Gradle; (2) bcprov's row had no version although 1.78.1 is on the dependency (the same for npm:
jose and jsonwebtoken, probe of 18.12).

Now a Maven `<dependency>`'s literal `<version>`, a Gradle `group:name:version` and a package.json
exact version are `version`; a property (`${bc.version}`) or a range (`^9.0.2`) is `requested`, as
written, never a version. pom.xml and build.gradle(.kts) packages the table does not hold are in
`dependencies_not_in_table`. (3), PKCS#11 settings in hsm.properties as `key_location: hsm`, is not
in this release (row 756).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.jpos</groupId>
      <artifactId>jpos</artifactId>
      <version>3.0.0</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>{bc}</version>
    </dependency>
  </dependencies>
</project>
"""


def _deps(tmp_path: Path, name: str, text: str) -> tuple[dict, dict]:
    (tmp_path / name).write_text(text)
    result = scan_directory(tmp_path)
    return {d["package"]: d for d in result["evidence"]["dependencies"]}, result["dependencies_not_in_table"]


def test_row_779_maven_version_and_jpos(tmp_path):
    deps, unknown = _deps(tmp_path, "pom.xml", POM.format(bc="1.78.1"))
    assert deps["bcprov-jdk18on"]["version"] == "1.78.1"
    assert "jpos" in {p["package"] for p in unknown["packages"]}


def test_row_779_maven_property_is_requested_not_a_version(tmp_path):
    deps, _ = _deps(tmp_path, "pom.xml", POM.format(bc="${bc.version}"))
    assert "version" not in deps["bcprov-jdk18on"]
    assert deps["bcprov-jdk18on"]["requested"] == "${bc.version}"


@pytest.mark.parametrize("name", ["build.gradle", "build.gradle.kts"])
def test_row_779_gradle(tmp_path, name):
    text = ("dependencies {\n    implementation(\"org.bouncycastle:bcprov-jdk18on:1.78.1\")\n"
            "    implementation(\"org.jpos:jpos:3.0.0\")\n}\n")
    deps, unknown = _deps(tmp_path, name, text)
    assert deps["bcprov-jdk18on"]["version"] == "1.78.1"
    assert "jpos" in {p["package"] for p in unknown["packages"]}


def test_row_779_npm(tmp_path):
    pkg = {"name": "app", "dependencies": {"node-forge": "1.3.1", "jsonwebtoken": "^9.0.2"}}
    deps, _ = _deps(tmp_path, "package.json", json.dumps(pkg, indent=2))
    assert deps["node-forge"]["version"] == "1.3.1"
    assert "version" not in deps["jsonwebtoken"] and deps["jsonwebtoken"]["requested"] == "^9.0.2"


def test_row_779_the_project_and_its_plugins_are_not_dependencies(tmp_path):
    text = ("<project>\n  <artifactId>switch</artifactId>\n  <build><plugins><plugin>\n"
            "    <artifactId>maven-compiler-plugin</artifactId>\n  </plugin></plugins></build>\n"
            + POM.format(bc="1.78.1").split("\n", 1)[1])
    _, unknown = _deps(tmp_path, "pom.xml", text)
    assert {p["package"] for p in unknown["packages"]} == {"jpos"}
