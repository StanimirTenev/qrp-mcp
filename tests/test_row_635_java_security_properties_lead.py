"""Row 635 (27.11.2026, to row 222): `java -Djava.security.properties=/opt/app/custom.security` was
not followed as a lead -- `leads.count` 0, the property named nowhere in the output.

The JDK's master java.security (openjdk/jdk, src/java.base/share/conf/security/java.security, saved
30.11.2026): "An alternate java.security properties file may be specified from the command line via
the system property -Djava.security.properties=<URL> ... This properties file appends to the
master security properties file"; "-Djava.security.properties==<URL> (2 equals), then that
properties file completely overrides the master security properties file". The flag is written on
a command line, a Dockerfile, a unit or a manifest, directly or inside JAVA_TOOL_OPTIONS,
JDK_JAVA_OPTIONS, _JAVA_OPTIONS or JAVA_OPTS. Each is now a lead, rule
`java_security_properties`, with `overrides_master: true` for `==`; a `file:` URL is read as its path.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _leads(root: Path, rel: str, text: str, extra=()) -> list[dict]:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text)
    for path in extra:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text("jdk.tls.disabledAlgorithms=SSLv3, RC4\n")
    items = scan_directory(root)["chosen_outside_files"]["leads"]["items"]
    return [i for i in items if i["rule"] == "java_security_properties"]


@pytest.mark.parametrize("rel, text, target, override", [
    ("run.sh", "java -Djava.security.properties=/opt/app/custom.security -jar app.jar\n",
     "/opt/app/custom.security", False),
    ("run2.sh", "exec java -Djava.security.properties==/etc/java/fips.security -jar a.jar\n",
     "/etc/java/fips.security", True),
    ("Dockerfile", 'FROM eclipse-temurin:21\nENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/conf/app.security"\n',
     "/conf/app.security", False),
    ("deploy.yaml", "env:\n  - name: JDK_JAVA_OPTIONS\n    value: -Xmx1g -Djava.security.properties=file:/conf/x.security\n",
     "/conf/x.security", False),
    ("docker-compose.yml", "services:\n  app:\n    environment:\n      - JAVA_OPTS=-Djava.security.properties=/srv/j.security\n",
     "/srv/j.security", False),
], ids=["sh", "sh-override", "dockerfile", "yaml-file-url", "compose"])
def test_each_spelling_is_a_lead(tmp_path, rel, text, target, override):
    leads = _leads(tmp_path, rel, text)
    assert [(l["target"], l["status"]) for l in leads] == [(target, "outside_the_tree")], leads
    assert leads[0].get("overrides_master", False) is override


def test_a_relative_file_in_the_tree_is_found_and_said_unread(tmp_path):
    # A `*.security` file other than `java.security` is not a type this version reads: the lead
    # says the file is in the tree and was not read, rather than nothing.
    leads = _leads(tmp_path, "bin/run.sh", "java -Djava.security.properties=conf/app.security -jar a.jar\n",
                   ["conf/app.security"])
    assert [l["status"] for l in leads] == ["in_the_tree_not_read"], leads
    leads = _leads(tmp_path, "bin/run2.sh", "java -Djava.security.properties=conf/java.security -jar a.jar\n",
                   ["conf/java.security"])
    assert [l["status"] for l in leads if l["path"] == "bin/run2.sh"] == ["followed"], leads


def test_a_variable_is_templated(tmp_path):
    leads = _leads(tmp_path, "run.sh", 'java -Djava.security.properties="$SEC_FILE" -jar a.jar\n')
    assert [l["status"] for l in leads] == ["templated"]
