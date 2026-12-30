"""Inputs of task W8, shared with the Rust twin (crates/qrpscan/tests/fixtures/row063y.json): a definition is not a call, a use is
not a mention. name -> (file, [(a line of it, what the hash and cipher section says of that line)]): `None` no row, `use`, `mention` or
`not_established` the label of every row there, `ANY` not looked at. The words stand in the same file as their twins.
Written from the grammars: C++ [class.mem], [dcl.fct.def]; C 6.9.1; ECMAScript 15.4; TypeScript's method signatures; JLS 6.4.1.
Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row063y.json"
M, U, N, ANY = "mention", "use", "not_established", "any"

DEFINITIONS = {
    # --- C and C++
    "cpp_members": ("a.cpp", [
        ("class SHA256 : public Hash {", None),
        (" public:", ANY),
        ("  SHA256() { reset(); }", None),
        ("  virtual ~SHA256() { reset(); }", None),
        ("  explicit SHA256(int x) : a(x), b{1} { }", None),
        ("  SHA256(const SHA256&) = delete;", None),
        ("  SHA256(SHA256&& o) noexcept = default;", None),
        ("  SHA256 (const std::string& d);", None),
        ("  [[nodiscard]] SHA256(char c);", None),
        ("  template <class T> SHA256(T t) { }", None),
        ("  SHA256(long n)", None),
        ("  {", ANY),
        ("  }", ANY),
        ("  SHA256(short n)", None),
        ("    : a(n)", ANY),
        ("  { }", ANY),
        ("  friend void SHA256(int);", None),
        ("  friend class SHA256;", None),
        ("  operator SHA256() const;", None),
        ("  static std::string SHA256(const std::string& s) const noexcept override;", None),
        ("  void SHA256(const std::string& s) { }", None),
        ("  virtual void SHA256(int n) = 0;", None),
        ("};", ANY)]),
    "cpp_one_line": ("a.h", [
        ("class HMAC { public: HMAC(const std::string& algorithm, const char* key); };", None),
        ("struct MD5 { MD5(); MD5(const char *s, int n); ~MD5(); void MD5_Init(); };", None)]),
    "cpp_types_that_hold": ("a.hpp", [
        ("template <typename T, int N>", ANY),
        ("struct EXPORT_API __attribute__((packed)) Hashes final : Base<T> {", ANY),
        ("  SHA512(const uint8_t* d, size_t n);", None),
        ("  int size = f(SHA512(d, n, o));", U),
        ("};", ANY)]),
    "cpp_calls_stay": ("a.cpp", [
        ("#include <openssl/sha.h>", ANY),
        ("struct A { void g() { SHA256(d, n, out); } };", U),
        ("int f() {", ANY),
        ("  SHA256(d, n, out);", U),
        ("  if (SHA256(d, n, out)) { x(); }", U),
        ("  for (;;) SHA256(d, n, out);", U),
        ("  while (!SHA256(d, n, out)) { }", U),
        ("  do SHA256(d, n, out); while (0);", U),
        ("  ok = a ? SHA256(d, n, out) : 0;", U),
        ("  (void) SHA256(d, n, out);", U),
        ("  x = ~SHA1(d, n, out)[0];", U),
        ("  switch (n) { case 1: SHA256(d, n, out); break; default: SHA512(d, n, out); }", U),
        ("  TRACE", ANY),
        ("  SHA256(d, n, out);", U),
        ("  else", ANY),
        ("    SHA256(d, n, out);", U),
        ("  m = HMAC(EVP_sha1(), k, 3, d, n, o, &l);", U),
        ("  return SHA256(d, n, out);", U),
        ("}", ANY)]),
    "cpp_object_stays": ("a.cpp", [
        ("#include \"sha256.h\"", ANY),
        ("std::string f() {", ANY),
        ("  SHA256 h(data);", None),
        ("  return SHA256(data);", U),
        ("}", ANY)]),
    "c_heads": ("a.c", [
        ("extern unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);", None),
        ("#define SHA384(d, n, o) lib_sha384(d, n, o)", None),
        ("struct ctx { int a; };", ANY),
        ("static void t(void) {", ANY),
        ("  extern int SHA1_Init(SHA_CTX *);", None),
        ("  void SHA512(const unsigned char *d, size_t n);", None),
        ("  struct ctx *SHA224(int);", None),
        ("  SHA256(d, n, out);", U),
        ("}", ANY)]),
    "c_an_open_brace_above": ("a.c", [
        ("#ifdef A", ANY),
        ("int f(int a) {", ANY),
        ("#else", ANY),
        ("int f(void) {", ANY),
        ("#endif", ANY),
        ("  return 0;", ANY),
        ("}", ANY),
        ("int", ANY),
        ("SHA256_Init(SHA256_CTX *c)", None),
        ("{", ANY),
        ("  return 1;", ANY),
        ("}", ANY),
        ("int", ANY),
        ("SHA1_Init(SHA_CTX *c);", None),
        ("int MD5_Init(c)", None),
        ("  MD5_CTX *c;", ANY),
        ("{", ANY),
        ("  return SHA512_Init(c);", U),
        ("}", ANY),
        ("RIPEMD160_Init(c)", None),
        ("  RIPEMD160_CTX *c;", ANY),
        ("{ return 1; }", ANY)]),
    # --- a function of the file's own, and one of a library beside it
    "own_c_computes": ("a.c", [
        ("static void SHA3(const uint8_t *d, size_t n, uint8_t *o) { }", None),
        ("static void SHA256(const uint8_t *d, size_t n, uint8_t *o) {", None),
        ("  for (;;) { a ^= b; c ^= d << 3; }", ANY),
        ("}", ANY),
        ("int main(void) {", ANY),
        ("  SHA256(d, n, out);", U),
        ("}", ANY)]),
    "own_js_method_of_an_import": ("a.js", [
        ("import md5 from 'md5'", None),
        ("class A {", ANY),
        ("  md5(x) { return 1 }", None),
        ("  static async md5 (x)", None),
        ("  {", ANY),
        ("    return md5(x)", U),
        ("  }", ANY),
        ("  *md5(x) {}", None),
        ("  f() { this.md5(1) }", None),
        ("}", ANY),
        ("const o = { md5(x) { return 1 }, async md5(x) {} }", None),
        ("const p = { a: md5(x), b: ok ? md5(x) : { c: 1 } }", U),
        ("if (md5(x)) { f() }", U),
        ("md5(x)", U)]),
    "ts_signatures": ("a.ts", [
        ("import { sha256 } from '@noble/hashes/sha256'", None),
        ("interface A { sha256(x: string): string; n: number }", None),
        ("abstract class B {", ANY),
        ("  abstract sha256(x: string): string;", None),
        ("  sha256(x: string): Promise<string>", None),
        ("  public async sha256(x: number): Promise<string> { return sha256(x) }", U),
        ("  private h = (x) => sha256(x)", U),
        ("  sha256(x);", None),
        ("}", ANY),
        ("type T = { sha256(x: string): string }", None),
        ("export function f(x) {", ANY),
        ("  sha256(x);", U),
        ("  return { d: sha256(x) }", U),
        ("}", ANY)]),
    "own_java_shadows_a_star": ("A.java", [
        ("import static org.apache.commons.codec.digest.DigestUtils.*;", None),
        ("class A {", ANY),
        ("  static byte[] sha256(byte[] b) { return b == null ? null : b; }", None),
        ("  void sha1(byte[] b) throws IOException, B { }", None),
        ("  static <T> List<List<T>> sha512(List<T> b);", None),
        ("  byte[] f() { return sha256(b); }", M),
        ("  String g() { return md5Hex(s); }", U),
        ("}", ANY)]),
    "java_named_import_explains": ("A.java", [
        ("import static org.apache.commons.codec.digest.DigestUtils.sha256;", None),
        ("class A {", ANY),
        ("  void sha256(int n) { }", None),
        ("  byte[] f() { return sha256(b); }", U),
        ("}", ANY)]),
    "own_kotlin": ("a.kt", [
        ("import org.apache.commons.codec.digest.DigestUtils.*", None),
        ("fun <T> sha256(b: T): Boolean = b == null", None),
        ("fun f() {", ANY),
        ("    val a = sha256(b)", M),
        ("    val c = sha512(b)", U),
        ("}", ANY)]),
    "own_scala": ("a.scala", [
        ("import org.bouncycastle.crypto.digests.SHA256Digest", None),
        ("object A {", ANY),
        ("  def f = new SHA256Digest()", U),
        ("  class SHA512Digest(x: Int) extends Digest { }", None),
        ("}", ANY)]),
    "own_csharp": ("a.cs", [
        ("using System.Security.Cryptography;", None),
        ("class SHA256 {", None),
        ("  public SHA256() { }", None),
        ("  ~SHA256() { }", None),
        ("  public static SHA256 Create() { return null; }", None),
        ("}", ANY),
        ("class B {", ANY),
        ("  void F() {", ANY),
        ("    var a = SHA256.Create();", N),
        ("    var c = SHA512.Create();", U),
        ("  }", ANY),
        ("}", ANY)]),
    "csharp_library": ("a.cs", [
        ("using System.Security.Cryptography;", None),
        ("class B {", ANY),
        ("  void F() {", ANY),
        ("    var a = SHA256.Create();", U),
        ("    var c = new SHA256Managed();", U),
        ("  }", ANY),
        ("}", ANY)]),
    "own_rust_module": ("a.rs", [
        ("mod md5;", None),
        ("fn f(b: &[u8]) {", ANY),
        ("    let a = md5::compute(b);", N),
        ("}", ANY)]),
    "rust_crate": ("a.rs", [
        ("fn f(b: &[u8]) {", ANY),
        ("    let a = md5::compute(b);", U),
        ("}", ANY)]),
    "own_php": ("a.php", [
        ("<?php", ANY),
        ("namespace App;", ANY),
        ("function md5($x) { return $x; }", None),
        ("function &sha1($x) { return $x; }", None),
        ("class A {", ANY),
        ("  public function hash($a, $b) { return $a; }", None),
        ("  abstract protected function crypt($d);", None),
        ("  function f() { return hash('sha256', $a); }", U),
        ("}", ANY)]),
    "own_ruby": ("a.rb", [
        ("module Digest", None),
        ("  class MD5", None),
        ("    def self.hexdigest(x)", None),
        ("      x", ANY),
        ("    end", ANY),
        ("  end", ANY),
        ("end", ANY),
        ("a = Digest::MD5.hexdigest(x)", N)]),
    "ruby_reopened_library": ("a.rb", [
        ("require 'digest'", None),
        ("module Digest", None),
        ("  class MD5", None),
        ("  end", ANY),
        ("end", ANY),
        ("a = Digest::MD5.hexdigest(x)", U)]),
    "own_python_after_a_star": ("a.py", [
        ("from hashlib import *", None),
        ("def md5(x):", None),
        ("    return x == b''", ANY),
        ("a = md5(b)", M),
        ("c = sha1(b)", U)]),
    "python_fallback_is_explained": ("a.py", [
        ("try:", ANY),
        ("    from hashlib import sha256", None),
        ("except ImportError:", ANY),
        ("    def sha256(x):", None),
        ("        return x", ANY),
        ("a = sha256(b)", U)]),
    "go_packages": ("a.go", [
        ("package a", ANY),
        ("", ANY),
        ("import \"crypto/sha256\"", None),
        ("", ANY),
        ("type T struct{}", ANY),
        ("", ANY),
        ("func (t T) New() int { return 1 }", None),
        ("func Sum256(b []byte) int { return 1 }", None),
        ("func f() { Sum256(b) }", None),
        ("func g() { for range sha256.Sum256(b) { h() } }", U)]),
}

JAVA = [("import java.security.*;", ANY), ("import java.security.spec.*;", ANY), ("class A {", ANY)]
# name -> (file, lines, the family looked at in the evidence of the core)
MENTIONS = {
    "java_value_below": ("A.java", [*JAVA,
        ("  void f() throws Exception {", ANY),
        ("    PSSParameterSpec p =", U),
        ("        new PSSParameterSpec(\"SHA-256\", \"MGF1\", MGF1ParameterSpec.SHA256, 32, 1);", U),
        ("    RSAKeyGenParameterSpec g", U),
        ("        = new RSAKeyGenParameterSpec(2048, F4);", U),
        ("    RSAPublicKeySpec z =", M),
        ("        cache.at(a);", ANY),
        ("    RSAPublicKey k =", M),
        ("        (RSAPublicKey) x;", M),
        ("    RSAPublicKey n;", M),
        ("    n = null;", ANY),
        ("    boolean b = RSA_SIZE ==", M),
        ("        other;", ANY),
        ("  }", ANY), ("}", ANY)], "RSA"),
    "java_encoded_key": ("A.java", [*JAVA,
        ("  PrivateKey f(byte[] der) throws Exception {", ANY),
        ("    PKCS8EncodedKeySpec rsaSpec = new PKCS8EncodedKeySpec(der);", U),
        ("    return KeyFactory.getInstance(\"RSA\").generatePrivate(rsaSpec);", U),
        ("  }", ANY),
        ("  void g(byte[] der) throws Exception {", ANY),
        ("    PKCS8EncodedKeySpec rsaSpec = new PKCS8EncodedKeySpec(der);", M),
        ("    this.kept = der.length;", ANY),
        ("  }", ANY),
        ("  PublicKey h(byte[] rsaDer) throws Exception {", M),
        ("    X509EncodedKeySpec s = new X509EncodedKeySpec(rsaDer);", U),
        ("    return KeyFactory.getInstance(\"RSA\").generatePublic(s);", U),
        ("  }", ANY), ("}", ANY)], "RSA"),
    "python_running_hash": ("a.py", [
        ("import hashlib", ANY),
        ("def f(data):", ANY),
        ("    sha1io = Writer(hashlib.sha1())", U),
        ("    save(sha1io)", U),
        ("def g(data):", ANY),
        ("    sha1sum = hashlib.sha1(data).hexdigest()", U),
        ("    save(sha1sum)", M),
        ("def h(data):", ANY),
        ("    sha1io = Writer(data)", ANY),
        ("    save(sha1io)", M),
        ("def i(data, sha1io):", ANY),
        ("    save(sha1io)", M),
        ("def j(data):", ANY),
        ("    sha1io = hashlib.sha1()", U),
        ("    print(sha1io)", M)], "SHA1"),
    "c_value_below": ("a.c", [
        ("void f(void) {", ANY),
        ("  RSA *r =", U),
        ("    RSA_new();", U),
        ("  RSA *t =", M),
        ("    cache->t;", ANY),
        ("  RSA *q;", M),
        ("  q = 0;", ANY),
        ("}", ANY)], "RSA"),
    "cpp_hash_object": ("a.cpp", [
        ("#include \"md5.h\"", ANY),
        ("RSA *m(void) { return RSA_generate_key(2048, 3, 0, 0); }", ANY), ("const EVP_MD *m(void) { return EVP_sha256(); }", ANY),
        ("int f(const char* b, size_t n) {", ANY),
        ("  MD5    digestMd5;", M),
        ("  std::vector<int> md5List;", M),
        ("  if (n)", ANY),
        ("    digestMd5   .add(b, n);", U),
        ("  md5List.push_back(n);", M),
        ("  md5List.add(b, n);", M),
        ("  return 0;", ANY),
        ("}", ANY)], "MD5"),
    "kotlin_function_below": ("a.kt", [
        ("import java.security.MessageDigest", ANY),
        ("class Mac {", ANY),
        ("  fun sha1(key: ByteArray) =", M),
        ("    MessageDigest.getInstance(\"SHA-1\")", U),
        ("  fun f(key: ByteArray) {", ANY),
        ("    val hmacSha1 =", U),
        ("      MessageDigest.getInstance(\"SHA-1\")", U),
        ("  }", ANY),
        ("}", ANY)], "SHA1"),
    "js_value_below": ("a.js", [
        ("const crypto = require('crypto')", ANY),
        ("const rsaKey =", U),
        ("  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", U),
        ("const rsaTable =", M),
        ("  [1, 2, 3]", ANY),
        ("const rsaMaker =", N),
        ("  { run() { return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }) } }", U)], "RSA"),
}
SCRIPTS = {
    "sh_md5": ("a.sh", [
        ("if ! echo \"$x  $f\" | md5sum -c >/dev/null 2>&1; then exit 1; fi", U),
        ("echo \"$x  $f\" | md5sum -c -", U),
        ("sum=$(md5sum \"$f\")", U),
        ("[ \"$(openssl dgst -md5 \"$f\")\" == \"$want\" ] && ok", U),
        ("if [ $(md5sum a | awk '{print $1}') -eq 3 ]; then", U),
        ("find . -type f | xargs -n 1 md5sum > list", U),
        ("if [ \"$alg\" = \"md5\" ]; then", M),
        ("command -v md5sum >/dev/null", N),
        ("if ! command -v md5sum; then", N),
        ("which md5sum", N),
        ("MD5SUM=md5sum", N),
        ("md5sum() { cat; }", N)], "MD5"),
    "sh_sha1": ("a.sh", [
        ("if echo \"$x  $f\" | sha1sum -c; then", U),
        ("sha1sum=$(cat f.sha1)", N),
        ("which sha1sum", N)], "SHA1"),
    "cmd_md5": ("a.cmd", [
        ("certutil -hashfile \"%f%\" MD5 | find \"%want%\"", U),
        ("if \"%alg%\" == \"MD5\" goto x", M),
        ("for /f %%i in ('certutil -hashfile a.jar MD5 ^| findstr /v hash') do if \"%%i\" == \"%want%\" goto ok", U)], "MD5"),
    "powershell_md5": ("a.ps1", [
        ("$a = [System.Security.Cryptography.MD5]::Create()", U),
        ("if ($alg -eq \"MD5\") { x }", M),
        ("if ((certutil -hashfile $f MD5) -eq $x) { }", U)], "MD5"),
    "makefile_md5": ("Makefile", [
        ("check:", ANY),
        ("\tmd5sum -c list.md5", U),
        ("\tif [ \"$$(openssl dgst -md5 a)\" = \"$(W)\" ]; then echo ok; fi", U),
        ("\tif command -v md5sum; then x; fi", M),
        ("MD5SUM = md5sum", M),
        ("MD5 := $(shell md5sum a)", U)], "MD5"),
    "ci_md5": (".github/workflows/a.yml", [
        ("jobs:", ANY), ("  a:", ANY), ("    steps:", ANY),
        ("    - run: |", ANY),
        ("        md5sum -c a", U),
        ("    - run: certutil -hashfile a MD5", U)], "MD5"),
}
CASES = {**DEFINITIONS, **MENTIONS, **SCRIPTS}


def write(root: Path, cases: dict = CASES) -> None:
    for name, (file, lines, *_) in cases.items():
        path = root / name / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(x for x, _ in lines) + "\n", encoding="utf-8", newline="\n")


def rows(root: Path, cases: dict = CASES) -> dict[str, list[list]]:
    """[line, algorithm, use, reason, defined_here] of every row of the hash section, or of the core's rows of one family."""
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (_, _, *family) in cases.items():
        result = scan_directory(root / name, symmetric=True)
        found = [r for v in result["evidence"].values() for r in v if isinstance(r, dict) and r.get("algorithm") == family[0]] \
            if family else result["symmetric"]["places"]
        out[name] = [[r["line"], r["algorithm"], r["use"], r["use_reason"], r.get("defined_here", False)] for r in found]
    return out


def wrong(name: str, got: list[list]) -> list[str]:
    out = []
    for n, (line, want) in enumerate(CASES[name][1], 1):
        here = {r[2] for r in got if r[0] == n}
        if want != ANY and here != ({want} if want else set()):
            out.append(f"{name}:{n}: {line.strip()} wants {want}, got {sorted(here) or None}")
    return out


if __name__ == "__main__":
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    with tempfile.TemporaryDirectory() as d:
        write(Path(d))
        got = rows(Path(d))
    FIXTURE.write_text(json.dumps({n: {"file": c[0], "family": "".join(c[2:]), "text": "\n".join(x for x, _ in c[1]) + "\n", "rows": got[n]} for n, c in CASES.items()},
                                  ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(x for n in CASES for x in wrong(n, got[n])) or "all as wanted")
