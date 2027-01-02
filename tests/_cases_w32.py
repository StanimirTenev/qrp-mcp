"""W32, the second review of 0.64.0. `python tests/_cases_w32.py fixture` writes what Python says, which the Rust twin is held to.

In each text an MD5 on a line with RUNS is reached, one on a line with DEAD is not, and of one on a line with OPEN the file does not
say which; of the others nothing is asked."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
from _cases_w28 import scan, write  # noqa: E402
from _cases_w31 import _C_OPEN, _PEM, _CS_OPEN, _JS_OPEN, _PHP_OPEN, _PY_OPEN, _RS_OPEN, answers, read  # noqa: E402

FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w32.json"
Texts = dict[str, tuple[str, str]]


def _in(path: str, opening: str, closing: str, bodies: dict[str, str]) -> Texts:
    kind = path.rsplit(".", 1)[1]
    return {f"{kind}_{name}": (path, opening + body + closing) for name, body in bodies.items()}


_TSX = 'import md5 from "md5";\nimport { createHash } from "crypto";\n'
# Findings 1 and 2: a line of JavaScript ends a statement, or does not; JSX is text with code in it.
SCRIPTS: Texts = {
    "jsx_attribute": ("a.jsx", _TSX + 'export function A({ url, t }) {\n  return <Avatar\n    size="2"\n    src={"https://g/" + md5(t)} // RUNS\n  />;\n}\n'),
    "jsx_text": ("a.jsx", _TSX + "export function A({ t }) {\n  return <p>\n    Your hash\n    {md5(t)} {/* RUNS */}\n  </p>;\n}\n"),
    "tsx_hash": ("a.tsx", _TSX + 'export function A({ t }: P) {\n  return <B\n    id={t}\n    v={createHash("md5").update(t).digest("hex")} // RUNS\n  />;\n}\n'),
    "jsx_never_in_text": ("a.jsx", _TSX + "export const A = ({ a, t }) => <p>{a}\n  if (false) {md5(t)} {/* RUNS */}\n</p>;\n"),
    **{f"js_{w.split()[0]}_{w.split()[-1]}": ("a.js", _JS_OPEN + f'function f(x) {{\n  {w}\n    crypto.createHash("md5").update(x).digest("hex"); // RUNS\n}}\n')
       for w in ("return await", "throw new", "return new", "return typeof", "return void", "return delete", "return !", "return x +", "return yield")},
    "js_comment": ("a.js", _JS_OPEN + 'function f(x) {\n  return /* a\n  */ crypto.createHash("md5"); // RUNS\n}\n'),
    "js_returned": ("a.js", _JS_OPEN + 'function f(x) {\n  return x;\n  crypto.createHash("md5"); // RUNS\n}\n'),
    "js_never": ("a.js", _JS_OPEN + 'if (false) {\n  crypto.createHash("md5"); // DEAD\n}\n'),
    "ts_never": ("a.ts", "import crypto from 'crypto';\nwhile (false) { crypto.createHash('md5'); } // DEAD\n"),
    "js_never_function": ("a.js", _JS_OPEN + 'if (false) {\n  function g(x) { return crypto.createHash("md5"); } // RUNS\n}\n'),
    "js_never_regex": ("a.js", _JS_OPEN + 'if (false) {\n  x = 1 }\n/{/.test(a) && b()\n/}/.test(a)\ncrypto.createHash("md5"); // RUNS\n'),
    "js_never_method": ("a.js", _JS_OPEN + 'x.if (false) {\n  crypto.createHash("md5"); } // RUNS\n'),
    "js_do_while": ("a.js", _JS_OPEN + 'do { x++ } while (false)\n{ crypto.createHash("md5"); } // RUNS\n'),
}
# Finding 11: a macro of C may hide a label or a brace, and any name may be a macro.
C: Texts = _in("a.c", _C_OPEN, "  return 0;\n}\n", {
    "case_all": "  switch (n) {\n  case 1: n++; break;\n  CASE_ALL;\n    MD5(d, n, o); // RUNS\n  }\n",
    "end_if": "  IF(n);\n    n++; return 1;\n  END_IF;\n  MD5(d, n, o); // RUNS\n",
    "end_if_call": "  IF(n);\n    n++; return 1;\n  END_IF(n);\n  MD5(d, n, o); // RUNS\n",
    "function_throw": "  n++;\n  throw(1);\n  MD5(d, n, o); // RUNS\n",
    "small_macro": "  if_(n);\n    n++; return 1;\n  end_if;\n  MD5(d, n, o); // RUNS\n",
    "never": "  if (0) {\n    EVP_DigestInit(c, EVP_md5()); // DEAD\n  }\n",
    "never_capitals": "  if (0) {\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_macro": "  if (0) {\n    ON_ERROR;\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_macro_bare": "  if (0) {\n  ON_ERROR\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_macro_label": "  if (0) {\n  LABEL(bad):\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_macro_call": "  if (0) {\n  LABEL(bad)\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_label": "  if (0) { bad: MD5(d, n, o); } // RUNS\n",
    "never_case": "  switch (n) { case 1: if (0) { case 2: MD5(d, n, o); } } // RUNS\n",
    "never_else": "  if (0) { n++; } else { MD5(d, n, o); } // RUNS\n",
    "never_half": "#ifdef A\n  if (0) {\n#else\n  if (n) {\n#endif\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_directive": "  if (0) {\n#ifdef A\n  }\n  if (n) {\n#endif\n    MD5(d, n, o); // RUNS\n  }\n",
    "never_open": "  if (0) { BEGIN n++;\n  }\n  MD5(d, n, o); // RUNS\n",
})
CS: Texts = _in("a.cs", _CS_OPEN, "    return d;\n  }\n}\n", {
    "nested_quotes": "    if (n > 1) { n++; var s = $\"{(n > 2 ? \"{\" : \"x\")}\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "nested_quotes_both": "    if (n > 1) { n++; var s = $\"{(n > 2 ? \"}\" : \"{\")}\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "nested_quotes_two": "    var t = $\"{(n > 2 ? \"{\" : \"x\")}\"; n++;\n    if (n > 1) { n++; return d; } var s = $\"{(n > 2 ? \"}\" : \"x\")}\";\n    MD5.HashData(d); // RUNS\n",
    "character": "    if (n == '{') { n++; return d; }\n    MD5.HashData(d); // RUNS\n",
    "character_escaped": "    if (n == '\\'') { n++; return d; }\n    MD5.HashData(d); // RUNS\n",
    "verbatim": "    if (n > 1) { var s = @\"C:\\\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "verbatim_quotes": "    if (n > 1) { var s = @\"\"\"}\"\"\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "raw": "    if (n > 1) { var s = \"\"\"{ \" \"\"\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "raw_dollars": "    if (n > 1) { var s = $$\"\"\"{ {{n}} \"\"\"; return d; }\n    MD5.HashData(d); // RUNS\n",
    "local_lambda": "    n++; return H(d);\n    byte[] H(byte[] x)\n      => MD5.HashData(x); // RUNS\n",
    "local_unsafe": "    n++; return H(d);\n    static unsafe byte[] H(byte[] x) { return MD5.HashData(x); } // RUNS\n",
    "local_array": "    n++; return H(d);\n    byte[][] H(byte[] x) { return new[] { MD5.HashData(x) }; } // RUNS\n",
    "local_nullable": "    n++; return H(d);\n    byte[]? H(byte[]? x) { return MD5.HashData(x); } // RUNS\n",
    "local_default": "    n++; return H(d);\n    byte[] H(byte[] x, int m = 1) { return MD5.HashData(x); } // RUNS\n",
    "label_at": "    if (n > 0) goto @end;\n    n++; return d;\n    @end: MD5.HashData(d); // RUNS\n",
    "label_two": "    if (n > 0) goto b;\n    n++; return d;\n    a: b: MD5.HashData(d); // RUNS\n",
    "label_far": "    if (n > 0) goto b;\n    n++; return d; /* x */ b: MD5.HashData(d); // RUNS\n",
    "label_letter": "    if (n > 0) goto é;\n    n++; return d;\n    é: MD5.HashData(d); // RUNS\n",
    "case_when": "    switch (n) { case 1: n++; break; case int x when x > 2: MD5.HashData(d); break; } // RUNS\n",
    "switch_expression": "    var r = n switch { 1 => throw new E(), _ => MD5.HashData(d) }; // RUNS\n",
    "lambda": "    Run(() => { n++; return; }); MD5.HashData(d); // RUNS\n",
    "if_directive": "#if A\n    n++; return d;\n#endif\n    MD5.HashData(d); // RUNS\n",
    "if_directive_brace": "#if A\n    if (n > 1) { n++; return d;\n#else\n    if (n > 2) { n++;\n#endif\n    MD5.HashData(d); } // RUNS\n",
    "conflict": "    n++;\n<<<<<<< HEAD\n    return d;\n=======\n    return MD5.HashData(d); // RUNS\n>>>>>>> b\n",
    "template": "    n++;\n<% if a %>\n    return d;\n<% else %>\n    return MD5.HashData(d); // RUNS\n<% end %>\n",
    "two_lines": "    n++; return\n      MD5.HashData(d); // RUNS\n",
    "dead": "    n++; throw new E($\"{n}\");\n    MD5.HashData(d); // RUNS\n",
})
RS: Texts = _in("a.rs", _RS_OPEN, "}\n", {
    "macro_makes_a_function": "    n += 1; return g(d);\n    make_fn!(g, md5::compute); // RUNS\n",
    "macro_block": "    n += 1; return g(d);\n    items! { fn g(x: &[u8]) { md5::compute(x); } } // RUNS\n",
    "macro_path": "    n += 1; return g(d);\n    a::items ![ g, md5::compute ]; // OPEN\n",
    "lifetime": "    'a: { if n > 1 { n += 1; break 'a; } md5::compute(d); } // RUNS\n",
    "character": "    if n == b'{' { n += 1; return; }\n    md5::compute(d); // RUNS\n",
    "raw": "    if n > 1 { let s = r#\"{ \" \"#; return; }\n    md5::compute(d); // RUNS\n",
    "raw_plain": "    if n > 1 { let s = r\"\\\"; return; }\n    md5::compute(d); // RUNS\n",
    "string_lines": "    if n > 1 { let s = \"{\n  }\"; return; }\n    md5::compute(d); // RUNS\n",
    "nested_comment": "    if n > 1 { /* { /* */ } */ n += 1; return; }\n    md5::compute(d); // RUNS\n",
    "closure": "    let c = |x| { n += 1; return x; }; md5::compute(d); // RUNS\n",
    "closure_bare": "    let c = |x| return x; md5::compute(d); // RUNS\n",
    "match_arm": "    match n { 1 => return, 2 => { n += 1; return } _ => md5::compute(d) }; // RUNS\n",
    "let_else": "    let Some(x) = y else { n += 1; return; }; md5::compute(d); // RUNS\n",
    "cfg": "    n += 1;\n    #[cfg(a)]\n    return;\n    md5::compute(d); // RUNS\n",
    "cfg_block": "    #[cfg(a)] { n += 1; return; }\n    #[cfg(not(a))] {\n    md5::compute(d); } // RUNS\n",
    "impl": "    n += 1; return X.g(d);\n    impl X { fn g(&self, x: &[u8]) { md5::compute(x); } } // RUNS\n",
    "async": "    n += 1; return g(d);\n    async fn g(x: &[u8]) { md5::compute(x); } // RUNS\n",
    "raw_name": "    n += 1; return r#g(d);\n    unsafe extern \"C\" fn r#g(x: &[u8]) { md5::compute(x); } // RUNS\n",
    "two_lines": "    n += 1; return\n      md5::compute(d); // RUNS\n",
    "template": "    n += 1;\n{% if a %}\n    return;\n{% else %}\n    md5::compute(d); // RUNS\n{% endif %}\n",
    "never": "    if false { md5::compute(d); } // DEAD\n",
    "never_macro": "    if false { items!(g, md5::compute); } // RUNS\n",
    "dead": "    loop { n += 1; break;\n      md5::compute(d); // RUNS\n    }\n",
})
PHP: Texts = _in("a.php", _PHP_OPEN, "}\n", {
    "script_in_a_string": "  $a = <<<E\n<script>\n  x(); return false;\n</script>\nE;\n  $h = md5($x); // RUNS\n",
    "script_in_quotes": "  $a = '<script>\n  x(); return false;\n</script>';\n  $h = md5($x); // RUNS\n",
    "label_letter": "  if ($n) goto été;\n  $n++; return 1;\n  été: return md5($x); // RUNS\n",
    "label_space": "  if ($n) goto a;\n  $n++; return 1;\n  a : return md5($x); // RUNS\n",
    "label_beside": "  if ($n) goto a;\n  $n++; return 1; /* x */ a: return md5($x); // RUNS\n",
    "for": "  for (;;):\n    $n++; break;\n  endfor;\n  return md5($x); // RUNS\n",
    "declare": "  declare(ticks=1):\n    $n++; return 1;\n  enddeclare;\n  return md5($x); // RUNS\n",
    "else_space": "  if ($n):\n    $n++; return 1;\n  ELSE  :\n    return md5($x); // RUNS\n  endif;\n",
    "closing_tag": "  if ($n) { $n++; return 1; } ?>\n{\n<?php\n  return md5($x); // RUNS\n",
    "class": "  $n++; return new A;\n  class A { function g($y) { return md5($y); } } // RUNS\n",
    "nested_function": "  $n++; return g($x);\n  if (1) { function g($y) { return md5($y); } } // RUNS\n",
    "quotes_in_code": "  if ($n) { $a = \"{$x[\"}\"]}\"; return 1; }\n  return md5($x); // RUNS\n",
    "quote_in_code": "  if ($n) { $a = \"{$f(\"'{\")}\"; return 1; }\n  return md5($x); // RUNS\n",
    "name_in_a_string": "  if ($n) { $a = \"${x} {\"; return 1; }\n  return md5($x); // RUNS\n",
    "backticks": "  if ($n) { $a = `awk '{'`; return 1; }\n  return md5($x); // RUNS\n",
    "hash_comment": "  if ($n) { # it's {\n    $n++; return 1; }\n  return md5($x); // RUNS\n",
    "attribute": "  if ($n) { $f = #[A] static fn() => 1; return 1; }\n  return md5($x); // RUNS\n",
    "match": "  return match ($n) { 1 => throw new E, 2 => md5($x) }; // RUNS\n",
    "closure": "  $f = function () { $n++; return 1; }; return md5($x); // RUNS\n",
    "nowdoc": "  if ($n) { $a = <<<'E'\n { ' \"\n E . 'x'; return 1; }\n  return md5($x); // RUNS\n",
    "two_lines": "  $n++; return\n    md5($x); // RUNS\n",
    "template": "  $n++;\n{% if a %}\n  return 1;\n{% else %}\n  return md5($x); // RUNS\n{% endif %}\n",
    "never": "  if (false) { $h = md5($x); } // DEAD\n",
    "never_function": "  if (false) { function g($y) { return md5($y); } } // RUNS\n",
    "dead": "  while ($n) { $n--; continue;\n    $h = md5($x); // RUNS\n  }\n",
})
PY: Texts = _in("a.py", _PY_OPEN, "", {
    "template": "    x = 1\n    {% if a %}\n    return x\n    {% else %}\n    return hashlib.md5(d)  # RUNS\n    {% endif %}\n",
    "conflict": "    x = 1\n<<<<<<< HEAD\n    return x\n=======\n    return hashlib.md5(d)  # RUNS\n>>>>>>> b\n",
    "text_in_text": "    if d: x = f\"{d[\"it's (\"]}\"\n    if x:\n        return x\n    hashlib.md5(d)  # RUNS\n",
    "never_text_in_text": "    if False: x = f\"{d[\"(\"]}\"\n    hashlib.md5(d)  # RUNS\n",
    "never_lines": "    if False: x = (1,\n      2)\n    hashlib.md5(d)  # RUNS\n",
    "never_else": "    if False: x = 1\n    else: hashlib.md5(d)  # RUNS\n",
    "never_elif": "    if 0:\n        x = 1\n    elif d:\n        hashlib.md5(d)  # RUNS\n",
    "never_or": "    if False or d:\n        hashlib.md5(d)  # RUNS\n",
    "never_or_lines": "    if (False\n        or d):\n        hashlib.md5(d)  # RUNS\n",
    "never_is": "    if False is d:\n        hashlib.md5(d)  # RUNS\n",
    "not_false": "    if not False:\n        hashlib.md5(d)  # RUNS\n",
    "string_lines": "    if d:\n        return '''\n  x\n    '''\n    hashlib.md5(d)  # RUNS\n",
    "backslash": "    if d:\n        return d \\\n    + 1\n    hashlib.md5(d)  # RUNS\n",
    "brackets": "    if d:\n        return (d,\n    1)\n    hashlib.md5(d)  # RUNS\n",
    "tabs": "\tif d:\n\t\treturn d\n        hashlib.md5(d)  # RUNS\n",
    "comment_first": "    if d:\n        return d\n  # so\n    hashlib.md5(d)  # RUNS\n",
    "named_like_a_jump": "    returned = 1\n    return_ = 2\n    hashlib.md5(d)  # RUNS\n",
    "one_line_if": "    if d: return 1\n    hashlib.md5(d)  # RUNS\n",
    "semicolon": "    x = 1; y = 2; hashlib.md5(d)  # RUNS\n",
    "with": "    with a:\n        raise E\n    hashlib.md5(d)  # RUNS\n",
    "lambda": "    f = lambda: (\n        d)\n    for x in d:\n        continue\n    hashlib.md5(d)  # RUNS\n",
    "crlf": "    if d:\r\n        return d\r\n\r\n    hashlib.md5(d)  # RUNS\r\n",
    "deeper_function": "    def g():\n        return d\n    hashlib.md5(d)  # RUNS\n",
    "dead": "    for x in d:\n        break\n        hashlib.md5(d)  # RUNS\n",
})
# Third review, 1: a cell of a notebook is run by itself, and the words in a macro's braces are the macro's.
ALONE: Texts = {
    "py_cells": ("a.py", 'import hashlib\n# %%\nraise SystemExit("run the cells below by hand")\n# %%\nhashlib.md5(d)  # RUNS\n'),
    "py_cells_databricks": ("a.py", 'import hashlib\n# COMMAND ----------\nraise SystemExit("stop")\n# COMMAND ----------\nhashlib.md5(d)  # RUNS\n'),
    "rs_macro_around": ("a.rs", "fn f(d: &[u8]) { sm! { init; continue; md5::compute(d); } } // RUNS\n"),
    "rs_macro_around_break": ("a.rs", "fn f(d: &[u8]) { loop { my! { n; break; md5::compute(d); } } } // RUNS\n"),
}
# Findings 3, 4, 5, 6, 8: a literal ends where its language ends it, and where that is in doubt nothing is hidden.
_SCALA = "import java.security.MessageDigest\nobject A { def f(t: String, x: Array[Byte]) = {\n"
_KT = "import java.security.*\nfun f(t: String, x: ByteArray) {\n"
_GROOVY = "import java.security.MessageDigest\ndef f(a, b) {\n"
LITERALS: Texts = {
    **_in("a.scala", _SCALA, "}}\n", {
        "plain": '  t.replace("${" + hex(MessageDigest.getInstance("MD5").digest(x)) + "}", "") // RUNS\n',
        "plain_lines": '  val a = "${"\n  MessageDigest.getInstance("MD5") // RUNS\n  val b = "}"\n',
        "prefix": '  val a = s"${t + "/*"}"\n  MessageDigest.getInstance("MD5") // RUNS\n  val b = "*/"\n',
        "prefix_own": '  val a = sql"${t + "/*"}"; MessageDigest.getInstance("MD5") // RUNS\n  val b = "*/"\n',
        "plain_in_prefix": '  val a = s"${g("${")}" + MessageDigest.getInstance("MD5") + "}" // RUNS\n',
    }),
    **_in("b.tsx", _TSX + "export const A = ({ a, b, c, t }) => (\n", ");\n", {
        "slashes": "  <p>{a} / {md5(b)} / {c}</p> // RUNS\n",
        "slashes_close": "  <a>{a}/{md5(b)}/{a}</a> // RUNS\n",
        "slashes_hash": "  <a>{a}/{createHash('md5').update(b)}/{a}</a> // RUNS\n",
        "slashes_second": "  <div><B x={a} /><p>{a} / {c}</p>\n  <p>{a} / {md5(b)} / {c}</p></div> // RUNS\n",
        "slash_first": "  <a>/{md5(b)}/{a}</a> // RUNS\n",
        "slash_colon": "  <a>at: /{md5(b)}/{a}</a> // RUNS\n",
        "slash_round": "  <a>(/{md5(b)}/)</a> // RUNS\n",
        "slash_component": "  <p><B /> / {md5(b)} / <B /></p> // RUNS\n",
        "self_closing": "  <p><B x={a}/><B y=\"/*\" x={md5(b)}/></p> // RUNS\n",
    }),
    **_in("b.ts", "import md5 from 'md5';\nimport { createHash } from 'crypto';\nfunction f(a: any, b: any) {\n", "}\n", {
        "not_null": "  return a! / parseInt(md5(b!), 16) / 2; // RUNS\n",
        "not_null_hash": "  return a! / parseInt(createHash('md5').update(b!).digest('hex'), 16) / 2; // RUNS\n",
        "not_null_call": "  return g(a)! / parseInt(createHash('md5').update(b!).digest('hex'), 16) / 2; // RUNS\n",
        "not_null_member": "  return a[0]! / parseInt(createHash('md5').update(b!).digest('hex'), 16) / 2; // RUNS\n",
        "object": "  return { a: 1 }.a / g({}) / parseInt(createHash('md5').update(b).digest('hex'), 16) / 2; // RUNS\n",
        "block_then_regex": "  if (a) { b++ }\n  /[/*]/.test(a)\n  createHash('md5'); // RUNS\n  /* a */\n",
        "block_then_quote": "  if (a) { b++ }\n  /\"/.test(a) && createHash('md5'); // RUNS\n",
        "not_a_regex": "  if (!/[/*]/.test(a)) b++;\n  createHash('md5'); // RUNS\n  /* a */\n",
        # Third review, 2 and 7: the last slash of the expression closes it, and a letter behind a `\\` is no name.
        "regex_slash_at_the_end": "  if (a) { b++ }\n  /^\\//.test(b) && md5(a); // RUNS\n",
        "regex_slash_minified": "  if(a){b++}/^\\//.test(b)&&g(a)}function h(x){return md5(x) // RUNS\n",
        "regex_behind_return_not": "  return!/^\\//.test(b);return createHash('md5').update(a); // RUNS\n",
        "regex_escape_and_bracket": "  if (a) { b++ }\n  /\\s([\"'`])/.test(b);\n  md5(a); // RUNS\n  return `a`;\n",
        "call_behind_a_space": "  const r = {a} / 2 + \"\" + [md5 (b)] + \"/\"; // RUNS\n",
        "regex_of_braces": "  a = b.replace(/\\{f(x)\\/*/, '');\n  createHash('md5'); // RUNS\n  /* a */\n",
    }),
    **_in("b.groovy", _GROOVY, "}\n", {
        "hash_quote": "  m(#'''a\n/*''')\n  byte[] h = MessageDigest.getInstance('MD5').digest(d) // RUNS\n",
        "closure": "  a.sum { it } / g(MessageDigest.getInstance('MD5')) / 2 // RUNS\n",
        "closure_space": "  a.sum { it } / 2; def h = MessageDigest.getInstance ('MD5') // a/b RUNS\n",
        "slashy": "  def s = /{'\"/; MessageDigest.getInstance('MD5') // RUNS\n",
    }),
    "rs_hash_quote": ("a.rs", 'use md5::{Md5, Digest};\nfn f() { m!(#"a\\"b"); Md5::digest(x); } // RUNS\n'),
    "rs_hash_quote_far": ("a.rs", 'use md5::{Md5, Digest};\nfn f() { let r = Md5::digest(x); // RUNS\n  m!(#"a\\"b"); }\n'),
    "rs_hash_quote_lines": ("a.rs", 'use md5::{Md5, Digest};\nfn f() { let r = Md5::digest(x); // RUNS\n  m!(##"a\n  b"); Md5::digest(x); } // RUNS\n'),
    "rs_hash_quote_first": ("a.rs", '#"a\\"b"\nuse md5::{Md5, Digest};\nfn f() { Md5::digest(x); } // RUNS\n'),
    "rs_raw": ("a.rs", 'use md5::{Md5, Digest};\nfn f() { let s = br##"a"#/*"##; let t = cr#"\"/*"#; Md5::digest(x); } // RUNS\n'),
    "rs_raw_quotes": ("a.rs", 'use md5::{Md5, Digest};\nfn f() { let s = r#""""\u0436"#; Md5::digest(x); } // RUNS\nfn g() { let s = r##"""/*"""##; Md5::digest(x); } // RUNS\n'),
    "cs_object_result": ("a.cs", "using System.Security.Cryptography;\nclass A {\n  object F(byte[] d) {\n    MD5.HashData(d); // RUNS\n    return d;\n  }\n}\n"),
    "kt_object": ("a.kt", 'object A {\n  fun f(d: ByteArray) {\n    val h = MessageDigest.getInstance("MD5").digest(d) // RUNS\n  }\n}\n'),
    "swift_hash_name": ("a.swift", 'import CryptoKit\nfunc f(d: Data) {\n  #`x`\n  let h = Insecure.MD5.hash(data: d) // RUNS\n}\n'),
    **_in("b.cs", _CS_OPEN, "  return d;\n  }\n}\n", {
        "verbatim_quote": '    Start(@"""C:\\x"" /y");\n    MD5.HashData(d); // RUNS\n    Start(@"""C:\\z"" /y");\n',
        "verbatim_two": '    Start(@"""""C:\\x"" /y");\n    MD5.HashData(d); // RUNS\n    Start(@"""""C:\\z"" /y");\n',
        "verbatim_dollar": '    Start(@$"""C:\\x"" /y");\n    MD5.HashData(d); // RUNS\n    Start($@"""C:\\z"" /y");\n',
        "verbatim_only": '    Start(@"""");\n    MD5.HashData(d); // RUNS\n    Start(@"""");\n',
        "verbatim_empty": '    Start(@"");\n    MD5.HashData(d); // RUNS\n    Start(@"");\n',
        "verbatim_lines": '    Start(@"""a\n  /* "" b");\n    MD5.HashData(d); // RUNS\n    Start("*/");\n',
    }),
    **_in("b.php", "<?php\nfunction f($x, $f) {\n", "  $b = 'x';\n}\n", {
        "quote_in_code": "  $a = \"{$f(\"'\")}\";\n  $h = md5($x); // RUNS\n",
        "quote_in_dollar": "  $a = \"${f(\"'\")}\";\n  $h = md5($x); // RUNS\n",
        "double_in_code": "  $a = \"{$f('\"')}\";\n  $h = md5($x); // RUNS\n",
        "double_in_code_twice": "  $a = \"{$f('\"')}{$f(\"}'\")}\"; $h = md5($x); // RUNS\n",
        "code_over_lines": "  $a = \"{$this->t([\"a\" =>\n    \"it's\"])}\";\n  $h = md5($x); // RUNS\n",
        "code_over_lines_call": "  $a = \"{$f($\n \"'\")}\";\n  $h = md5($x); // RUNS\n",
        "backticks": "  $b = `echo don\\'t`;\n  $h = md5($x); // RUNS\n",
        "backticks_double": "  $b = `echo \\\"`; $h = md5($x); // RUNS\n",
        "backticks_lines": "  $b = `echo don't\n  a`;\n  $h = md5($x); // RUNS\n",
        "backtick_open": "  $b = 1; // a ` in a comment\n  $h = md5($x); // RUNS\n",
        "key": "  $a = \"{$x['a']} it's\";\n  $h = md5($x); // RUNS\n",
    }),
    "kt_inside": ("a.kt", _KT + '  val a = "${g("/*")}"\n  MessageDigest.getInstance("MD5") // RUNS\n  val b = "*/"\n}\n'),
}
JUMPS: Texts = {**{f"literal_{n}": t for n, t in LITERALS.items()}, **SCRIPTS, **C, **CS, **RS, **PHP, **PY, **ALONE}

# Finding 10: a curve in the comment of a setting's line. What each row says: (section, algorithm, curve or group, use).
_X = ("tls_groups", "X25519", "X25519", "use")
CURVES: dict[str, tuple[str, str, set[tuple[str, str, str | None, str]]]] = {
    "ntp": ("ntp.conf", "nts tlsecdhcurves P-256 # no P-384\n", {("source_code", "ECDH", "P-256", "use"), ("source_code", "ECDH", "P-384", "mention"), ("tls_groups", "ECDH", "P-256", "use")}),
    "ntp_by_another_name": ("ntp.conf", "nts tlsecdhcurves P-256 # no secp384r1\n", {("source_code", "EC", "P-256", "mention"), ("source_code", "EC", "P-384", "mention"), ("tls_groups", "ECDH", "P-256", "use")}),
    "postgres": ("postgresql.conf", "ssl_ecdh_curve = 'X25519'  # not prime256v1\n", {("source_code", "EC", "P-256", "mention"), ("source_code", "X25519", None, "use"), ("source_code", "ECDH", None, "use"), _X}),
    "postgres_two": ("postgresql.conf", "ssl_ecdh_curve = 'X25519'  # not prime256v1, secp384r1\n", {("source_code", "EC", "P-256", "mention"), ("source_code", "X25519", None, "use"), ("source_code", "ECDH", None, "use"), _X}),
    "haproxy": ("haproxy.cfg", "global\n  ssl-default-bind-curves X25519 # not P-256\n", {("source_code", "X25519", None, "use"), _X}),
    "openvpn": ("server.conf", "tls-groups X25519 # not P-256\n", {("source_code", "X25519", None, "use"), _X}),
    "all_offered": ("nginx.conf", "ssl_ecdh_curve X25519:P-256:P-384;\n", {("source_code", "X25519", None, "use"), ("source_code", "ECDH", "P-256", "use"), ("source_code", "ECDH", "P-384", "use"), _X,
                                                                         ("tls_groups", "ECDH", "P-256", "use"), ("tls_groups", "ECDH", "P-384", "use")}),
    "hash_in_quotes": ("nginx.conf", 'server { ssl_ecdh_curve X25519; set $a "#b"; } server { ssl_ecdh_curve P-256; }\n',
                       {("source_code", "X25519", None, "use"), ("source_code", "ECDH", "P-256", "use"), _X, ("tls_groups", "ECDH", "P-256", "use")}),
    "hash_in_code": ("a.cs", 'using System.Security.Cryptography;\nclass A { void F() { var ssl_ecdh_curve = ECDsa.Create(ECCurve.NamedCurves.nistP256); Log(" #"); var k = ECDsa.Create(ECCurve.NamedCurves.nistP384); } }\n',
                     {("source_code", a, c, "use") for a in ("EC", "ECDH", "ECDSA") for c in ("P-256", "P-384")}),
}

# Finding 13: a table of what is known of the groups is not a list that is offered. By line: the `use` of the group or the TLS version.
_SETS = "void f(SSL_CTX *c) {\n  SSL_CTX_set1_group%s;\n}\n"
TABLES: dict[str, tuple[str, str, str, dict[int, str]]] = {
    "boringssl": ("ssl_key_share.cc", 'constexpr NamedGroup kNamedGroups[] = {\n    {NID_X9_62_prime256v1, SSL_GROUP_SECP256R1, "P-256", "prime256v1"},\n    {NID_secp384r1, SSL_GROUP_SECP384R1, "P-384", "secp384r1"},\n    {NID_X25519, SSL_GROUP_X25519, "X25519", "x25519"},\n};\n'
                  "static_assert(std::size(kNamedGroups) == kNumNamedGroups);\nint g(SSL *s) { return X25519_keypair(a, b); }\n", "tls_groups", {2: "not_established", 3: "not_established", 4: "not_established"}),
    "openssl": ("capabilities.c", "static const TLS_GROUP_CONSTANTS group_list[] = {\n    /* 0 */ { OSSL_TLS_GROUP_ID_secp160k1, 80, TLS1_VERSION, TLS1_2_VERSION, -1 },\n    { OSSL_TLS_GROUP_ID_x25519, 128, TLS1_VERSION, 0, -1 },\n};\n",
                "protocols", {2: "not_established", 3: "not_established"}),
    "version_alone": ("v.c", "static const struct v t[] = {\n  { 1, TLS1_2_VERSION, 0 },\n};\n", "protocols", {2: "not_established"}),
    "ids_handed_over": ("b.cc", "static const uint16_t kGroups[] = {SSL_GROUP_X25519, SSL_GROUP_SECP256R1};\n" + _SETS % "_ids(c, kGroups, 2)", "tls_groups", {1: "use"}),
    "ids_over_lines": ("b.cc", "static const uint16_t kGroups[] = {\n  SSL_GROUP_X25519,\n  SSL_GROUP_SECP256R1,\n};\n" + _SETS % "_ids(c, kGroups, 2)", "tls_groups", {2: "use", 3: "use"}),
    "ids_in_the_call": ("b.cc", "int f(SSL *s) {\n  return SSL_set1_group_ids(s, (uint16_t[]){SSL_GROUP_X25519}, 1);\n}\n", "tls_groups", {2: "use"}),
    "list_in_the_call": ("c.c", _SETS % 's_list(c, "X25519:P-256")', "tls_groups", {2: "use"}),
    "nids_handed_over": ("c.c", "static const int nids[] = {NID_X25519, NID_X9_62_prime256v1};\n" + _SETS % "s(c, nids, 2)", "source_code", {1: "use"}),
    "mbedtls": ("a.c", "static const uint16_t groups[] = {\n    MBEDTLS_SSL_IANA_TLS_GROUP_X25519,\n    MBEDTLS_SSL_IANA_TLS_GROUP_NONE\n};\nvoid f(mbedtls_ssl_config *conf) {\n    mbedtls_ssl_conf_groups(conf, groups);\n}\n", "tls_groups", {2: "use"}),
    "versions_handed_over": ("a.cc", "void f(SSL_CTX *c) {\n  SetVersions(c, {TLS1_VERSION, TLS1_2_VERSION});\n}\n", "protocols", {2: "use"}),
    "ids_in_braces": ("b.cc", _SETS % "_ids(c, {SSL_GROUP_X25519, SSL_GROUP_SECP256R1})", "tls_groups", {2: "use"}),
    "block_in_a_block": ("v.c", "void f(SSL_CTX *c) {\n  {\n    {\n      c->min_version = TLS1_VERSION;\n    }\n  }\n}\n", "protocols", {4: "use"}),
    "block_in_a_macro": ("v.c", "void f(SSL_CTX *c) {\n  TRY(x, { c->min_version = TLS1_VERSION; });\n}\n", "protocols", {2: "use"}),
    # Known: these braces read as a row too.
    "version_in_an_array": ("a.cc", "#include <array>\nstd::array<int, 2> k = {{TLS1_VERSION, 0}};\n", "protocols", {2: "not_established"}),
    "version_in_a_pair": ("a.cc", 'std::map<std::string, int> m = {\n  {"min", TLS1_VERSION},\n};\n', "protocols", {2: "not_established"}),
    "version_in_a_profile": ("a.c", 'static const struct profile p[] = {\n  { .name = "old", .min = TLS1_VERSION },\n};\n', "protocols", {2: "not_established"}),
    "version_set": ("v.c", "void f(SSL_CTX *c) {\n  SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);\n}\n", "protocols", {2: "use"}),
}

# Point 7: a call that runs, of a family only a comment names. What `readiness_open` says: (could_read, places, because), or None.
_KEM = "a key encapsulation runs at a.c:3{}, and only a comment gives its family, Kyber"
_RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"
UNPROVEN: dict[str, tuple[dict[str, str], str, tuple[str, int, list[str]] | None]] = {
    "kem": ({"a.c": "/* Kyber */\nvoid f(void) {\n  crypto_kem_keypair(pk, sk);\n}\n"}, "unknown", ("pqc_pre_standard", 1, [_KEM.format("")])),
    "kem_twice": ({"a.c": "/* Kyber */\nvoid f(void) {\n  crypto_kem_keypair(pk, sk);\n  crypto_kem_enc(ct, ss, pk);\n}\n"}, "unknown", ("pqc_pre_standard", 2, [_KEM.format(" and 1 more")])),
    "kem_beside_rsa": ({"a.c": "/* Kyber */\nvoid f(void) {\n  crypto_kem_keypair(pk, sk);\n}\n", "b.py": _RSA}, "classical_only", ("hybrid_pre_standard", 1, [_KEM.format("")])),
    "signature": ({"a.c": "/* ML-DSA */\nvoid f(void) {\n  crypto_sign_keypair(pk, sk);\n}\n"}, "unknown",
                  ("pqc_ready", 1, ["a signature scheme runs at a.c:3, and only a comment gives its family, ML-DSA"])),
    "cannot_run": ({"a.c": "/* Kyber */\nvoid f(void) {\n  if (0) {\n    crypto_kem_keypair(pk, sk);\n  }\n}\n"}, "unknown", None),
    "test_code": ({"tests/a.c": "/* Kyber */\nvoid f(void) {\n  crypto_kem_keypair(pk, sk);\n}\n"}, "unknown", None),
    "comment_alone": ({"a.c": "/* Kyber */\nvoid f(void) {\n  g(pk, sk);\n}\n"}, "unknown", None),
}

# A certificate written into the call that loads it, its BEGIN on a line of its own: {name: (file, text, line of the BEGIN)}.
LOADED: dict[str, tuple[str, str, int]] = {n: (path, f"{head}\n{_PEM}\n{tail}", head.count("\n") + 2) for n, path, head, tail in (
    ("cs_verbatim", "a.cs", 'class C { void F() {\n  var c = X509Certificate2.CreateFromPem(@"', '");\n} }\n'),
    ("cs_verbatim_arrow", "a.cs", 'class C {\n  static X509Certificate2 F() => X509Certificate2.CreateFromPem(@"', '");\n}\n'),
    ("cs_raw", "a.cs", 'class C { void F() {\n  var c = X509Certificate2.CreateFromPem("""', '""");\n} }\n'),
    ("rs", "a.rs", 'fn f() {\n  let c = X509::from_pem(b"', '");\n}\n'),
    ("rs_raw", "a.rs", 'fn f() {\n  let c = X509::from_pem(r#"', '"#);\n}\n'),
    ("cc_raw", "a.cc", 'void f() {\n  auto c = CertFromPEM(R"(', ')");\n}\n'),
    ("go", "a.go", "package a\nfunc f() {\n  c, _ := pem.Decode([]byte(`", "`))\n}\n"),
    ("php", "a.php", '<?php\n$c = openssl_x509_read("', '");\n'),
    ("py", "a.py", 'from cryptography import x509\nc = x509.load_pem_x509_certificate(b"""', '""")\n'),
)}

# Finding 5: no input is known to do it, so this text is made to: the reader fails on a file that holds it.
FAILS = "THE READER FAILS HERE"
FAILED = {"a.go": 'package a\n\nimport "crypto/md5"\n\n// ' + FAILS + "\nfunc f(d []byte) {\n\tmd5.Sum(d)\n}\n",
          "b.py": "import hashlib\nhashlib.md5(b'a')\n"}


def failing(was: Callable[..., Any]) -> Callable[..., Any]:
    def read_(text: str, *more: Any) -> Any:
        if FAILS in text:
            raise ValueError(FAILS)
        return was(text, *more)
    return read_


def trees() -> dict[str, dict[str, str]]:
    return {**{f"curve/{n}": {c[0]: c[1]} for n, c in CURVES.items()}, **{f"table/{n}": {c[0]: c[1]} for n, c in TABLES.items()},
            **{f"unproven/{n}": c[0] for n, c in UNPROVEN.items()}, **{f"loaded/{n}": {c[0]: c[1]} for n, c in LOADED.items()}}


def document(result: dict[str, Any]) -> dict[str, Any]:
    """The parts of a document the two engines are compared in. Of a certificate not its record, which has the day of the scan."""
    evidence = {c: [{k: v for k, v in r.items() if k != "certificate"} if isinstance(r, dict) else r for r in rows] if isinstance(rows, list) else rows
                for c, rows in result["evidence"].items()}
    return {"evidence": evidence, "summary": result["summary"], "lines": result["named_but_not_used_lines"], "verdict": result["verdict"],
            "fingerprint": result["coverage_fingerprint"], "partly": result["coverage"].get("examined_partly"), "passes": result["coverage"].get("passes_not_finished")}


def scanned(tmp: Path) -> dict[str, Any]:
    return {n: {"files": files, "said": document(scan(write(tmp / str(i), files)))} for i, (n, files) in enumerate(trees().items())}


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile

    from qrp_mcp import literals
    with tempfile.TemporaryDirectory() as d:
        docs = {"documents": answers(Path(d) / "a", JUMPS), "trees": scanned(Path(d) / "b")}
        was = literals._read
        literals._read = failing(was)
        docs["failed"] = {"files": FAILED, "said": document(scan(write(Path(d) / "c", FAILED)))}
        literals._read = was
    texts = sorted({("." + path.rsplit(".", 1)[1], text) for path, text in JUMPS.values()})
    FIXTURE.write_text(json.dumps({**docs, "literals": [read(*t) for t in texts]}, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
