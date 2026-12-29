"""Batch 0.63.0, task R, point 2: the version a lockfile or a pinning line states, and the package URL.
The inputs, shared by test_batch063r2.py and the Rust twin (crates/qrpscan/src/tests063r2.rs).

`python tests/_cases_063r2.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/versions063r.json:
the files with Python's rows and library components.

A case is (files, the rows as (package, version, requested, purl))."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "versions063r.json"


def _npm(packages: dict, dependencies: dict | None = None) -> str:
    return json.dumps({"name": "a", "lockfileVersion": 2 if dependencies else 3, "packages": packages,
                       **({"dependencies": dependencies} if dependencies else {})}, indent=2) + "\n"


_N1 = {"version": "1.18.0", "resolved": "https://registry.npmjs.org/sshpk/-/sshpk-1.18.0.tgz"}
_N2 = {"version": "1.16.1", "resolved": "https://registry.npmjs.org/sshpk/-/sshpk-1.16.1.tgz"}
_POM = ("<project>\n<groupId>com.example</groupId><artifactId>app</artifactId>\n<dependencies>\n<dependency>\n"
        "  <groupId>org.bouncycastle</groupId>\n  <artifactId>bcprov-jdk18on</artifactId>\n  <version>{}</version>\n"
        "</dependency>\n</dependencies>\n</project>\n")
_BC = "pkg:maven/org.bouncycastle/bcprov-jdk18on"

CASES: dict[str, tuple[dict[str, str], list[tuple]]] = {
    # -- lockfiles
    "npm_v3": ({"package-lock.json": _npm({"": {"name": "a", "dependencies": {"sshpk": "^1.7.0"}},
                                           "node_modules/@peculiar/x509": {"version": "1.9.2"},
                                           "node_modules/sshpk": _N1, "node_modules/tweetnacl": {"version": "0.14.5"}})},
               [("@peculiar/x509", "1.9.2", None, "pkg:npm/%40peculiar/x509@1.9.2"),
                ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0"),
                ("tweetnacl", "0.14.5", None, "pkg:npm/tweetnacl@0.14.5")]),
    "npm_two_versions": ({"package-lock.json": _npm({"node_modules/request/node_modules/sshpk": _N2, "node_modules/sshpk": _N1})},
                         [("sshpk", "1.16.1", None, "pkg:npm/sshpk@1.16.1"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0")]),
    "npm_v1_nested": ({"package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {
        "request": {"version": "2.88.2", "requires": {"sshpk": "^1.7.0"}, "dependencies": {"sshpk": _N2}}, "sshpk": _N1}}, indent=2)},
        [("sshpk", "1.16.1", None, "pkg:npm/sshpk@1.16.1"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0")]),
    "npm_v2_says_it_twice": ({"package-lock.json": _npm(
        {"node_modules/a/node_modules/sshpk": _N2, "node_modules/sshpk": _N1},
        {"a": {"version": "1.0.0", "dependencies": {"sshpk": _N2}}, "sshpk": _N1})},
        [("sshpk", "1.16.1", None, "pkg:npm/sshpk@1.16.1"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0"),
         ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0")]),
    "npm_one_line": ({"package-lock.json": json.dumps({"packages": {"node_modules/sshpk": _N1}})},
                     [("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0")]),
    # A URL is no version, and an alias is the package it holds.
    "npm_not_a_version": ({"package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {
        "sshpk": {"version": "git+ssh://git@example.org/x/sshpk.git#0a1b", "from": "x"}}}, indent=2)},
        [("sshpk", None, None, None)]),
    "npm_alias": ({"package-lock.json": _npm({"node_modules/jose-4": {"name": "jose", "version": "4.15.5"}})},
                  [("jose", "4.15.5", None, "pkg:npm/jose@4.15.5")]),
    "npm_cut": ({"package-lock.json": '{\n  "packages": {\n    "node_modules/sshpk": {\n      "version": "1.18.0",\n'},
                [("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0")]),
    "yarn_v1": ({"yarn.lock": '# yarn lockfile v1\n\n\n"@peculiar/x509@^1.9.0":\n  version "1.9.2"\n  resolved "https://x"\n\n'
                              'sshpk@^1.14.1, sshpk@^1.7.0:\n  version "1.18.0"\n  dependencies:\n    tweetnacl "~0.14.0"\n\n'
                              'tweetnacl@~0.14.0:\n  version "0.14.5"\n'},
                [("@peculiar/x509", "1.9.2", None, "pkg:npm/%40peculiar/x509@1.9.2"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0"),
                 ("tweetnacl", "0.14.5", None, "pkg:npm/tweetnacl@0.14.5")]),
    "yarn_berry": ({"yarn.lock": '__metadata:\n  version: 6\n\n"jose@npm:^4.0.0, jose@npm:^4.1.0":\n  version: 4.15.5\n'
                                 '  resolution: "jose@npm:4.15.5"\n\n"jws@workspace:packages/jws":\n  version: 0.0.0-use.local\n'},
                   [("jose", "4.15.5", None, "pkg:npm/jose@4.15.5"), ("jws", None, None, None)]),
    "pnpm": ({"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  '@peculiar/x509@1.9.2':\n    resolution: {integrity: a}\n"
                                "  sshpk@1.18.0(react@17.0.2):\n    resolution: {integrity: a}\n  /@noble/curves/1.4.0:\n    dev: false\n"
                                "  /jose/4.15.5_react@17.0.2:\n    dev: false\n"},
             [("@peculiar/x509", "1.9.2", None, "pkg:npm/%40peculiar/x509@1.9.2"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0"),
              ("@noble/curves", "1.4.0", None, "pkg:npm/%40noble/curves@1.4.0"), ("jose", "4.15.5", None, "pkg:npm/jose@4.15.5")]),
    "cargo_lock": ({"Cargo.lock": 'version = 3\n\n[[package]]\nname = "p256"\nversion = "0.11.1"\ndependencies = [\n "ecdsa",\n]\n\n'
                                  '[[package]]\nname = "p256"\nversion = "0.13.2"\n\n[[package]]\nname = "ring"\n\n[metadata]\nversion = "9.9.9"\n'},
                   [("p256", "0.11.1", None, "pkg:cargo/p256@0.11.1"), ("p256", "0.13.2", None, "pkg:cargo/p256@0.13.2"),
                    ("ring", None, None, None)]),
    "poetry_lock": ({"poetry.lock": '[[package]]\nname = "PyOpenSSL"\nversion = "24.0.0"\ndescription = ""\n\n[package.dependencies]\n'
                                    'cryptography = ">=41"\n\n[[package]]\nname = "requests"\nversion = "3.3.0"\n\n'
                                    '[[package]]\nname = "ecdsa"\nversion = "1!0.18.0+local.1"\n'},
                    [("PyOpenSSL", "24.0.0", None, "pkg:pypi/pyopenssl@24.0.0"),
                     ("ecdsa", "1!0.18.0+local.1", None, "pkg:pypi/ecdsa@1%210.18.0%2Blocal.1")]),
    "pipfile_lock": ({"Pipfile.lock": json.dumps({"_meta": {}, "default": {"cryptography": {"hashes": [], "version": "==42.0.5"}},
                                                  "develop": {"rsa": {"git": "https://example.org/rsa.git", "ref": "0a1b"}}}, indent=4)},
                     [("cryptography", "42.0.5", None, "pkg:pypi/cryptography@42.0.5"), ("rsa", None, None, None)]),
    "gemfile_lock": ({"Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    ed25519 (1.2.4)\n    ed25519 (1.2.4-java)\n"
                                      "    jwt (2.7.1)\n      ed25519 (>= 1.0)\n    net-ssh (7.2.0.rc1)\n\nDEPENDENCIES\n  jwt\n"},
                     [("ed25519", "1.2.4", None, "pkg:gem/ed25519@1.2.4"), ("ed25519", "1.2.4", None, "pkg:gem/ed25519@1.2.4"),
                      ("jwt", "2.7.1", None, "pkg:gem/jwt@2.7.1"), ("net-ssh", "7.2.0.rc1", None, "pkg:gem/net-ssh@7.2.0.rc1")]),
    "composer_lock": ({"composer.lock": json.dumps({"packages": [{"name": "firebase/php-jwt", "version": "v6.10.0"}],
                                                    "packages-dev": [{"name": "phpseclib/phpseclib", "version": "dev-master"}]}, indent=4)},
                      [("firebase/php-jwt", "v6.10.0", None, "pkg:composer/firebase/php-jwt@v6.10.0"),
                       ("phpseclib/phpseclib", None, None, None)]),
    "go": ({"go.mod": "module example.org/a\n\nrequire (\n\tgolang.org/x/crypto v0.17.0\n\tgithub.com/cloudflare/circl v1.3.7 // indirect\n)\n",
            "go.sum": "golang.org/x/crypto v0.14.0 h1:a=\ngolang.org/x/crypto v0.17.0 h1:b=\ngolang.org/x/crypto v0.17.0/go.mod h1:c=\n"},
           [("golang.org/x/crypto", "v0.17.0", None, "pkg:golang/golang.org/x/crypto@v0.17.0"),
            ("github.com/cloudflare/circl", "v1.3.7", None, "pkg:golang/github.com/cloudflare/circl@v1.3.7"),
            ("golang.org/x/crypto", "v0.14.0", None, "pkg:golang/golang.org/x/crypto@v0.14.0"),
            ("golang.org/x/crypto", "v0.17.0", None, "pkg:golang/golang.org/x/crypto@v0.17.0")]),
    "go_replaced": ({"go.mod": "module example.org/a\nrequire golang.org/x/crypto v0.17.0\nreplace golang.org/x/crypto => example.org/fork v1.0.0\n"},
                    [("golang.org/x/crypto", "v0.17.0", None, None)]),
    "gradle_lock": ({"gradle.lockfile": "# This is a Gradle generated file\norg.bouncycastle:bcprov-jdk18on:1.78.1=runtimeClasspath\n"
                                        "com.google.crypto.tink:tink:r09=runtimeClasspath\nempty=\n"},
                    [("bcprov-jdk18on", "1.78.1", "==1.78.1", _BC + "@1.78.1"),
                     ("tink", "r09", "==r09", "pkg:maven/com.google.crypto.tink/tink@r09")]),
    "nuget_lock": ({"packages.lock.json": json.dumps({"version": 1, "dependencies": {
        "net472": {"BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.2.1, )", "resolved": "2.2.1"}},
        "net8.0": {"BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.4.0, )", "resolved": "2.4.0"}}}}, indent=2)},
        [("BouncyCastle.Cryptography", "2.2.1", None, "pkg:nuget/BouncyCastle.Cryptography@2.2.1"),
         ("BouncyCastle.Cryptography", "2.4.0", None, "pkg:nuget/BouncyCastle.Cryptography@2.4.0")]),
    "swift": ({"Package.resolved": json.dumps({"pins": [
        {"identity": "joseswift", "kind": "remoteSourceControl", "location": "https://github.com/airsidemobile/JOSESwift.git",
         "state": {"revision": "0a1b", "version": "2.4.0"}}], "version": 2}, indent=2)},
        [("joseswift", "2.4.0", None, "pkg:swift/github.com/airsidemobile/JOSESwift@2.4.0")]),
    # A branch has no version, and a location that holds a token is not repeated.
    "swift_branch": ({"Package.resolved": json.dumps({"object": {"pins": [
        {"package": "JOSESwift", "repositoryURL": "https://me:sesame@example.org/a/JOSESwift.git",
         "state": {"branch": "main", "revision": "0a1b", "version": None}}]}, "version": 1}, indent=2)},
        [("joseswift", None, None, None)]),
    # -- manifests: one exact version, and its twin that is a range
    "requirements": ({"requirements.txt": "cryptography==44.0.0 \\\n    --hash=sha256:00\nrsa==4.9 --hash=sha256:00\nPyJWT[crypto]===2.8.0\n"
                                          "paramiko>=3.0 \\\n    --hash=sha256:00\necdsa==0.*\n"},
                     [("cryptography", "44.0.0", "==44.0.0", "pkg:pypi/cryptography@44.0.0"), ("rsa", "4.9", "==4.9", "pkg:pypi/rsa@4.9"),
                      ("PyJWT", "2.8.0", "===2.8.0", "pkg:pypi/pyjwt@2.8.0"), ("paramiko", None, ">=3.0", None),
                      ("ecdsa", None, "==0.*", None)]),
    "pyproject": ({"pyproject.toml": '[project]\nname = "x"\ndependencies = [\n  "cryptography==42.0.5",\n  "rsa~=4.9",\n]\n\n'
                                     '[tool.poetry.dependencies]\npyjwt = "2.8.0"\nparamiko = "^3.4"\necdsa = { version = "0.18.0", optional = true }\n'},
                  [("cryptography", "42.0.5", "==42.0.5", "pkg:pypi/cryptography@42.0.5"), ("rsa", None, "~=4.9", None),
                   ("pyjwt", "2.8.0", "2.8.0", "pkg:pypi/pyjwt@2.8.0"), ("paramiko", None, "^3.4", None),
                   ("ecdsa", "0.18.0", "0.18.0", "pkg:pypi/ecdsa@0.18.0")]),
    "package_json": ({"package.json": json.dumps({"dependencies": {"node-forge": "1.3.1", "jose": "4.x", "jws": "4", "elliptic": "=6.5.4",
                                                                   "sshpk": "npm:other@1.0.0", "openpgp": "5.0.0-beta.1"},
                                                  "peerDependencies": {"node-forge": "^1.0.0"}}, indent=2)},
                     [("node-forge", "1.3.1", "==1.3.1", "pkg:npm/node-forge@1.3.1"), ("jose", None, "4.x", None),
                      ("jws", None, "4", None), ("elliptic", "6.5.4", "==6.5.4", "pkg:npm/elliptic@6.5.4"),
                      ("sshpk", None, "npm:other@1.0.0", None), ("openpgp", "5.0.0-beta.1", "==5.0.0-beta.1", "pkg:npm/openpgp@5.0.0-beta.1"),
                      ("node-forge", None, "^1.0.0", None)]),
    "package_json_one_line": ({"package.json": '{"dependencies":{"node-forge":"1.3.1"}}'},
                              [("node-forge", "1.3.1", "==1.3.1", "pkg:npm/node-forge@1.3.1")]),
    "composer_json": ({"composer.json": json.dumps({"require": {"firebase/php-jwt": "6.10.0", "phpseclib/phpseclib": "~3.0", "mdanter/ecc": "1.0.*"},
                                                    "require-dev": {"lcobucci/jwt": "dev-main"}}, indent=2)},
                      [("firebase/php-jwt", "6.10.0", "==6.10.0", "pkg:composer/firebase/php-jwt@6.10.0"),
                       ("phpseclib/phpseclib", None, "~3.0", None), ("mdanter/ecc", None, "1.0.*", None),
                       ("lcobucci/jwt", None, "dev-main", None)]),
    "cargo_toml": ({"Cargo.toml": '[dependencies]\nring = "=0.17.8"\nrsa = "0.9.6"\np256 = { version = "=0.13.2", features = ["ecdh"] }\n'
                                  'k256 = { version = "0.13" }\np384 = "=0.13"\nopenssl = { path = "../openssl" }\n'},
                   [("ring", "0.17.8", "==0.17.8", "pkg:cargo/ring@0.17.8"), ("rsa", None, "0.9.6", None),
                    ("p256", "0.13.2", "==0.13.2", "pkg:cargo/p256@0.13.2"), ("k256", None, "0.13", None),
                    ("p384", None, "=0.13", None), ("openssl", None, None, None)]),
    "ruby": ({"Gemfile": "gem 'jwt', '2.7.1', require: false\ngem \"net-ssh\", \">= 6\", \"< 8\"\ngem 'rbnacl'\ngem 'ed25519', '~> 1.2'\n",
              "a.gemspec": "Gem::Specification.new do |s|\n  s.add_dependency 'jwt'.freeze, '= 2.7.1'.freeze\n  s.add_dependency(\"ed25519\", [\">= 1.0\"])\nend\n",
              "A.podspec": "Pod::Spec.new do |s|\n  s.dependency 'JOSESwift', '2.4.0'\nend\n",
              "B.podspec": "Pod::Spec.new do |s|\n  s.dependency 'JOSESwift/Core', '~> 2.4'\nend\n"},
             [("JOSESwift", "2.4.0", "==2.4.0", "pkg:cocoapods/JOSESwift@2.4.0"), ("JOSESwift", None, "~> 2.4", None),
              ("jwt", "2.7.1", "==2.7.1", "pkg:gem/jwt@2.7.1"), ("net-ssh", None, ">= 6, < 8", None), ("rbnacl", None, None, None),
              ("ed25519", None, "~> 1.2", None), ("jwt", "2.7.1", "==2.7.1", "pkg:gem/jwt@2.7.1"),
              ("ed25519", None, ">= 1.0", None)]),
    "pom": ({"pom.xml": _POM.format("1.78.1")}, [("bcprov-jdk18on", "1.78.1", "==1.78.1", _BC + "@1.78.1")]),
    "pom_property": ({"pom.xml": _POM.format("${bc.version}")}, [("bcprov-jdk18on", None, "${bc.version}", None)]),
    "pom_range": ({"pom.xml": _POM.format("[1.70,1.80)")}, [("bcprov-jdk18on", None, "[1.70,1.80)", None)]),
    "pom_hard": ({"pom.xml": _POM.format("[1.78.1]")}, [("bcprov-jdk18on", "1.78.1", "==1.78.1", _BC + "@1.78.1")]),
    # Without the group there is no package URL.
    "pom_no_group": ({"pom.xml": _POM.format("1.78.1").replace("  <groupId>org.bouncycastle</groupId>\n", "")},
                     [("bcprov-jdk18on", "1.78.1", "==1.78.1", None)]),
    "gradle": ({"build.gradle": "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk18on:1.78.1'\n  implementation 'org.bouncycastle:bcpkix-jdk18on:1.+'\n"
                                "  implementation group: 'com.auth0', name: 'java-jwt', version: '4.4.0'\n  implementation 'com.nimbusds:nimbus-jose-jwt:9.37!!'\n}\n"},
               [("bcprov-jdk18on", "1.78.1", "==1.78.1", _BC + "@1.78.1"), ("bcpkix-jdk18on", None, "1.+", None),
                ("java-jwt", "4.4.0", "==4.4.0", "pkg:maven/com.auth0/java-jwt@4.4.0"),
                ("nimbus-jose-jwt", "9.37", "==9.37", "pkg:maven/com.nimbusds/nimbus-jose-jwt@9.37")]),
    "nuget": ({"a.csproj": '<Project>\n<PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />\n'
                           '<PackageReference Version="[7.0.3]" Include="System.IdentityModel.Tokens.Jwt" />\n'
                           '<PackageReference Include="Microsoft.IdentityModel.Tokens">\n  <Version>7.*</Version>\n</PackageReference>\n</Project>\n',
               "packages.config": '<packages>\n  <package id="Portable.BouncyCastle" version="1.9.0" targetFramework="net472" />\n</packages>\n'},
              [("BouncyCastle.Cryptography", None, "2.4.0", None),
               ("System.IdentityModel.Tokens.Jwt", "7.0.3", "==7.0.3", "pkg:nuget/System.IdentityModel.Tokens.Jwt@7.0.3"),
               ("Microsoft.IdentityModel.Tokens", None, "7.*", None),
               ("Portable.BouncyCastle", "1.9.0", "==1.9.0", "pkg:nuget/Portable.BouncyCastle@1.9.0")]),
    # The distribution is not known, so no package URL.
    "dockerfile": ({"Dockerfile": "FROM x\nRUN apt-get install -y openssl=3.0.15-1~deb12u1\n"},
                   [("openssl", "3.0.15-1~deb12u1", None, None)]),
    # A request beside two installed versions, and manifests that disagree.
    "npm_request_and_two": ({"package.json": '{\n  "dependencies": {\n    "sshpk": "^1.7.0"\n  }\n}\n',
                             "package-lock.json": _npm({"node_modules/a/node_modules/sshpk": _N2, "node_modules/sshpk": _N1})},
                            [("sshpk", "1.16.1", None, "pkg:npm/sshpk@1.16.1"), ("sshpk", "1.18.0", None, "pkg:npm/sshpk@1.18.0"),
                             ("sshpk", None, "^1.7.0", None)]),
    "pins_disagree": ({"a/requirements.txt": "cryptography==42.0.5\n", "b/requirements.txt": "cryptography==45.0.4\n"},
                      [("cryptography", "42.0.5", "==42.0.5", "pkg:pypi/cryptography@42.0.5"),
                       ("cryptography", "45.0.4", "==45.0.4", "pkg:pypi/cryptography@45.0.4")]),
}


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def scan(root: Path, name: str) -> tuple[list[dict], list[dict]]:
    """The dependency rows and the library components."""
    from qrp_mcp import cyclonedx
    from qrp_mcp.scan import scan_directory
    result = scan_directory(write(root / name, CASES[name][0]))
    return result["evidence"]["dependencies"], [
        c for c in cyclonedx.build(result)["components"] if c["type"] == "library"]


def answers() -> dict:
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, (files, _) in CASES.items():
            rows, libraries = scan(Path(tmp), name)
            out.append({"name": name, "files": files, "rows": rows, "libraries": libraries})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
