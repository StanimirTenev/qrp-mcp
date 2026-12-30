"""Row 1074: a protocol version that is compared, listed by name or logged sets nothing; the same
word in a setting beside it does.

`python tests/_cases_1074.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1074.json:
these files with Python's answers."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "row1074.json"
FIELDS = ("path", "line", "version", "banned", "deprecated", "description", "excerpt")

# name: (file, lines that set nothing, lines each of which sets the version named beside it)
CASES: dict[str, tuple[str, list[str], list[tuple[str, str]]]] = {
    "c_compared": ("a.c", [
        "if (v == TLS1_VERSION) return 0;", "if (TLS1_VERSION != v) return 0;", "if (SSL_version(s) >= TLS1_2_VERSION) f();",
        "if (v < TLS1_1_VERSION) f();", "if (TLS1_VERSION > v) f();", "ok = v == (TLS1_VERSION);", "if (v ==\n  TLS1_VERSION) f();",
        "if (a && s->version == SSL3_VERSION && b) f();", "if (meth == TLSv1_method()) f();", "if (config->ssl_version == CURL_SSLVERSION_TLSv1_0) f();",
        "if (strcmp(SSL_get_version(s), \"TLSv1\") == 0 && min_version) f();", "x = v == TLS1_VERSION ? a : b;",
        "if (SSL_get_min_proto_version(s) == TLS1_VERSION) f();"], [
        ("SSL_CTX_set_min_proto_version(c, TLS1_VERSION);", "TLSv1.0"), ("s->min_proto_version = TLS1_VERSION;", "TLSv1.0"),
        ("if (SSL_CTX_set_min_proto_version(c, TLS1_VERSION) == 0) f();", "TLSv1.0"),
        ("if (v == 1) SSL_CTX_set_min_proto_version(c, TLS1_VERSION);", "TLSv1.0"),
        ("if (v == TLS1_1_VERSION) SSL_CTX_set_min_proto_version(c, TLS1_VERSION);", "TLSv1.0"),
        ("min = static_cast<int>(TLS1_VERSION);", "TLSv1.0"), ("min = v == 1 ? TLS1_VERSION : 0;", "TLSv1.0"),
        ("int lowest = TLS1_VERSION;", "TLSv1.0"), ("return TLS1_VERSION;", "TLSv1.0"),
        ("ctx = SSL_CTX_new(TLSv1_method());", "TLSv1.0"), ("my_configure(c, TLS1_VERSION);", "TLSv1.0")]),
    "c_bits": ("a.c", ["off = (ctx->min_version_options & SSL_OP_NO_TLSv1) != 0;"], []),
    "c_labels": ("a.c", [
        "case TLS1_VERSION:", "  case TLS1_VERSION: return 1;", "case SSL3_VERSION: case TLS1_VERSION:", "case TLS1_VERSION:\n case TLS1_1_VERSION:"], [
        ("case 1: SSL_CTX_set_min_proto_version(c, TLS1_VERSION); break;", "TLSv1.0"), ("case 2: min = TLS1_VERSION; break;", "TLSv1.0"),
        ("case TLS1_1_VERSION: min = TLS1_VERSION; break;", "TLSv1.0")]),
    "c_tables": ("a.c", [
        "{ TLS1_VERSION, \"TLSv1\" },", "static const struct v t[] = { {\"TLSv1.1\", TLS1_1_VERSION}, {\"tls1\", TLS1_VERSION} };",
        "[TLS1_VERSION] = \"TLSv1\",", "names[TLS1_VERSION] = \"TLS 1.0\";"], [
        ("struct conf c = { TLS1_VERSION, 0 };", "TLSv1.0"), ("struct conf c = { .min = TLS1_VERSION, .name = \"TLSv1\" };", "TLSv1.0"),
        ("struct m t[] = { {\"TLSv1\", TLSv1_method, 1} };", "TLSv1.0"), ("set_named(\"TLSv1\", TLS1_VERSION);", "TLSv1.0"), ("limits[0] = TLS1_VERSION;", "TLSv1.0")]),
    "c_logs": ("a.c", [
        "printf(\"%x\", TLS1_VERSION);", "BIO_printf(err, \"min_version %x\", TLS1_VERSION);", "log_debug(x); syslog(3, \"max_version TLSv1\");",
        "EXPECT_EQ(TLS1_VERSION, SSL_version(s));", "TEST_int_eq(SSL_version(s), TLS1_VERSION);", "assert_int_equal(TLS1_VERSION, v);"], [
        ("printf(\"%d\", SSL_CTX_set_min_proto_version(c, TLS1_VERSION));", "TLSv1.0"),
        ("EXPECT_TRUE(SSL_CTX_set_min_proto_version(c, TLS1_VERSION));", "TLSv1.0"),
        ("assert(SSL_CTX_set_min_proto_version(c, TLS1_VERSION) == 1);", "TLSv1.0")]),
    "c_names": ("a.h", [
        "const SSL_METHOD *TLSv1_method(void);", "int f(void); /* TLS1_VERSION */"], [
        ("#define SETUP(c) SSL_CTX_set_min_proto_version(c, TLS1_VERSION)", "TLSv1.0")]),
    "cpp": ("a.cpp", ["if (ctx.version() == TLS1_VERSION) f();"], [("ctx.set<TLS1_VERSION>(1);", "TLSv1.0")]),
    "go": ("a.go", [
        "if cfg.MinVersion == tls.VersionTLS10 {}", "if cfg.MinVersion < tls.VersionTLS12 {}", "case tls.VersionTLS10, tls.VersionTLS11: // MinVersion",
        "var minVersionNames = map[uint16]string{tls.VersionTLS10: \"TLS 1.0\"}", "var minVersions = map[string]uint16{\"1.0\": tls.VersionTLS10}",
        "log.Printf(\"MinVersion %d\", tls.VersionTLS10)", "require.Equal(t, uint16(1), cfg.MinVersion, tls.VersionTLS10)"], [
        ("cfg := &tls.Config{MinVersion: tls.VersionTLS10}", "TLSv1.0"), ("cfg.MinVersion = tls.VersionTLS10", "TLSv1.0"),
        ("if cfg.MinVersion == 0 { cfg.MinVersion = tls.VersionTLS10 }", "TLSv1.0"), ("setMinVersion(tls.VersionTLS10)", "TLSv1.0"),
        ("x := map[string]*tls.Config{\"a\": {MinVersion: tls.VersionTLS10}}", "TLSv1.0")]),
    "java": ("A.java", [
        "if (\"TLSv1\".equals(sslVersion)) f();", "if (sslVersion.equalsIgnoreCase(\"TLSv1\")) f();",
        "assertEquals(\"TLSv1\", sslVersion);", "if (Arrays.asList(\"TLSv1\", \"TLSv1.1\").contains(sslVersion)) f();",
        "throw new IOException(\"sslVersion TLSv1 is refused\");", "case \"TLSv1\": sslVersion();", "log.warn(\"SSLContext TLSv1\");"], [
        ("socket.setEnabledProtocols(new String[] {\"TLSv1\"});", "TLSv1.0"), ("SSLContext c = SSLContext.getInstance(\"TLSv1\");", "TLSv1.0"),
        ("System.setProperty(\"jdk.tls.client.protocols\", \"TLSv1\");", "TLSv1.0"),
        ("params.setProtocols(Arrays.asList(\"TLSv1\").toArray(n));", "TLSv1.0")]),
    "python": ("a.py", [
        "if ctx.minimum_version == ssl.TLSVersion.TLSv1: pass", "if ssl_version in (ssl.PROTOCOL_TLSv1, ssl.PROTOCOL_TLSv1_1): pass",
        "ok = ssl_version is ssl.PROTOCOL_TLSv1", "names = {ssl.TLSVersion.TLSv1: 'TLS 1.0'}", "versions = {'tls1': ssl.PROTOCOL_TLSv1}",
        "raise ValueError('ssl_version = TLSv1')", "self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1)",
        "print('minimum_version =', ssl.TLSVersion.TLSv1)", "f()  # ctx.minimum_version = ssl.TLSVersion.TLSv1"], [
        ("ctx.minimum_version = ssl.TLSVersion.TLSv1", "TLSv1.0"), ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "TLSv1.0"),
        ("for ssl_version in (ssl.PROTOCOL_TLSv1, x): pass", "TLSv1.0"), ("s = dict(ssl_version=ssl.PROTOCOL_TLSv1)", "TLSv1.0"),
        ("conf = {'ssl_version': 'TLSv1'}  # ssl_version = the lowest", "TLSv1.0")]),
    "js": ("a.js", [
        "if (opts.minVersion === 'TLSv1') f();", "if (['TLSv1', 'TLSv1.1'].includes(opts.minVersion)) f();", "expect(s.minVersion).toBe('TLSv1');",
        "console.log('minVersion', 'TLSv1');", "case 'TLSv1': minVersion();", "it('refuses minVersion TLSv1', f);"], [
        ("tls.createServer({ minVersion: 'TLSv1' });", "TLSv1.0"), ("opts.minVersion = opts.minVersion || 'TLSv1';", "TLSv1.0"),
        ("const o = { secureProtocol: 'TLSv1_method' };", "TLSv1.0"), ("const o = old ? { minVersion: 'TLSv1' } : {};", "TLSv1.0")]),
    "rust": ("a.rs", [
        "if min_version == SslVersion::TLS1 {}", "assert_eq!(b.min_version(), SslVersion::TLS1);", "match min_version { SslVersion::TLS1 => 1, _ => 2 };",
        "match min_version { Some(SslVersion::TLS1) | Some(SslVersion::SSL3) => 1, _ => 2 };"], [
        ("b.set_min_proto_version(Some(SslVersion::TLS1));", "TLSv1.0"),
        ("let c = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);", "TLSv1.2"),
        ("match n { 1 => b.set_min_proto_version(Some(SslVersion::TLS1)), _ => x };", "TLSv1.0")]),
    "csharp": ("a.cs", [
        "if ((ServicePointManager.SecurityProtocol & SecurityProtocolType.Tls) != 0) f();", "if (p == SslProtocols.Tls) f();", "case SslProtocols.Tls:"], [
        ("ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;", "TLSv1.0"),
        ("ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls;", "TLSv1.0"),
        ("s.AuthenticateAsClient(h, c, SslProtocols.Tls, true);", "TLSv1.0")]),
    "ruby": ("a.rb", [
        "f if ctx.ssl_version == :TLSv1", "when :TLSv1 then ssl_version = 1", "NAMES = { OpenSSL::SSL::TLS1_VERSION => 'TLS 1.0' }",
        "puts \"ssl_version = TLSv1\""], [
        ("ctx.ssl_version = :TLSv1", "TLSv1.0"), ("ctx.min_version = OpenSSL::SSL::TLS1_VERSION", "TLSv1.0"),
        ("http.start(:ssl_version => :TLSv1)", "TLSv1.0")]),
    "php": ("a.php", ["if ($ssl_version == 'TLSv1') f();", "if (in_array('TLSv1', $supported_protocols)) f();"],
            [("$o = ['ssl_version' => 'TLSv1', 'supported_protocols' => 1];", "TLSv1.0")]),
    "kotlin": ("a.kt", ["when (sslVersion) { \"TLSv1\" -> f() }"], [("s.setEnabledProtocols(arrayOf(\"TLSv1\"))", "TLSv1.0")]),
}


def files(name: str) -> tuple[dict[str, str], set]:
    """The case's file, a line apart from the next, and the versions it sets: (line, version)."""
    file, nothing, sets = CASES[name]
    lines: list[str] = ["<?php"] if file.endswith(".php") else []
    expected = set()
    for text in nothing:
        lines += [*text.split("\n"), ";"]
    for text, version in sets:
        lines += [text, ";"]
        expected.add((len(lines) - 1, version))
    return {file: "\n".join(lines) + "\n"}, expected


def write(directory: Path, texts: dict[str, str]) -> None:
    for name, text in texts.items():
        (directory / name).write_text(text, encoding="utf-8")


def said(result: dict) -> list[dict]:
    return [{k: p.get(k) for k in FIELDS} for p in result["evidence"]["protocols"]]


def answers() -> dict:
    from qrp_mcp.scan import scan_directory
    os.environ["QRP_ENGINE"] = "python"
    out = []
    for name in CASES:
        texts, _ = files(name)
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), texts)
            out.append({"name": name, "files": texts, "protocols": said(scan_directory(d))})
    return {"cases": out}


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), separators=(",", ":")) + "\n", encoding="utf-8")
