"""The inputs of tests/test_batch062_1017.py: name -> (the tree is ready, files).

`READY` and `NOT_READY` hold each shape in more than one layout. The Rust twin reads the same
inputs with Python's answers from crates/qrpscan/tests/fixtures/row1017.json, which
`python tests/_cases_1017.py` writes and test_batch062_1017.py checks."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

OQS = "import oqs\n"
JCA = ' java.security.KeyPairGenerator.getInstance(alg);\n'

NOT_READY: dict[str, dict[str, str]] = {
    # The external test's seven inputs (chatgpt-2026-12-25/zip/isolated-results.json).
    "zip_plain": {"a.py": 'display_label = "no label"\n'},
    "zip_label": {"a.py": 'display_label = "ML-KEM-768"\n'},
    "zip_comment": {"a.py": "# ML-KEM-768\n"},
    "zip_log": {"a.py": 'print("ML-KEM-768")\n'},
    # 1. A variable nothing reads.
    "py_indented": {"a.py": 'def f():\n    display_label = "ML-KEM-768"\n    return 1\n'},
    "py_comment": {"a.py": 'display_label = "ML-KEM-768"  # display_label is shown\n'},
    "py_single": {"a.py": "display_label = 'ML-KEM-768'\n"},
    "py_typed": {"a.py": 'label: str = "ML-KEM-768"\n'},
    "py_printed": {"a.py": 'label = "ML-KEM-768"\nprint(label)\n'},
    "py_printed_fstring": {"a.py": 'label = "ML-KEM-768"\nprint(f"alg: {label}", 1)\n'},
    "py_logged": {"a.py": 'import logging\nlogger = logging.getLogger()\ndef f():\n'
                          '    label = "ML-KEM-768"\n    logger.info("uses %s", label)\n'},
    "py_upper_printed": {"a.py": 'LABEL = "ML-KEM-768"\nprint(LABEL)\n'},
    "py_twice": {"a.py": 'label = "ML-KEM-512"\nlabel = "ML-KEM-768"\n'},
    "py_read_in_prose_only": {"a.py": 'label = "ML-KEM-768"\n', "README.md": "the label\n"},
    "js": {"a.js": 'const label = "ML-KEM-768";\n'},
    "js_indented": {"a.mjs": "function f() {\n  let label = 'ML-KEM-768' // shown\n  return 1\n}\n"},
    "js_logged": {"a.js": 'const label = `ML-KEM-768`;\nconsole.log("alg", label);\n'},
    "ts": {"a.ts": 'const label: string = "ML-KEM-768";\n'},
    "ts_export": {"a.ts": "export const label = 'ML-KEM-768';\n"},
    "java": {"A.java": 'class A { void f() {\n  String label = "ML-KEM-768";\n} }\n'},
    "java_final": {"A.java": 'class A {\n  void f() {\n    final String label = "ML-KEM-768"; // x\n'
                             '    System.out.println(label);\n  }\n}\n'},
    "java_static": {"A.java": 'class A {\n  private static final String label = "ML-KEM-768";\n}\n'},
    "kotlin": {"a.kt": 'fun f() {\n    val label = "ML-KEM-768"\n}\n'},
    "kotlin_typed": {"a.kt": 'fun f() {\n    val label: String = "ML-KEM-768"\n    println(label)\n}\n'},
    "scala": {"A.scala": 'def f() = {\n  val label = "ML-KEM-768"\n  1\n}\n'},
    "swift": {"a.swift": 'func f() {\n    let label = "ML-KEM-768"\n}\n'},
    "swift_typed": {"a.swift": 'let label: String = "ML-KEM-768"\nprint(label)\n'},
    "go": {"a.go": 'package a\nfunc f() {\n\tlabel := "ML-KEM-768"\n\t_ = 1\n}\n'},
    "go_var": {"a.go": 'package a\nimport "fmt"\nfunc f() {\n\tvar label string = "ML-KEM-768"\n'
                       '\tfmt.Println(label)\n}\n'},
    "rust": {"a.rs": 'fn f() {\n    let label = "ML-KEM-768";\n}\n'},
    "rust_typed": {"a.rs": "const label: &'static str = \"ML-KEM-768\";\nfn f() {\n"
                           '    println!("{}", label);\n}\n'},
    "cs": {"a.cs": 'class A { void F() {\n  var label = "ML-KEM-768";\n} }\n'},
    "cs_typed": {"a.cs": 'class A {\n  void F() {\n    string label = "ML-KEM-768"; // x\n'
                         '    Console.WriteLine(label);\n  }\n}\n'},
    "rb": {"a.rb": "label = 'ML-KEM-768'\n"},
    "rb_puts": {"a.rb": 'def f\n  label = "ML-KEM-768"\n  puts label\nend\n'},
    "php": {"a.php": '<?php\n$label = "ML-KEM-768";\n'},
    "php_echo": {"a.php": "<?php\nfunction f() {\n  $label = 'ML-KEM-768'; # x\n  echo $label;\n}\n"},
    "c": {"a.c": 'void f(void) {\n  const char *label = "ML-KEM-768";\n}\n'},
    "c_array": {"a.c": 'void f(void)\n{\n    char label[] = "ML-KEM-768"; /* x */\n'
                       '    printf("%s\\n", label);\n}\n'},
    "cpp": {"a.cpp": 'void f() {\n  std::string label = "ML-KEM-768";\n}\n'},
    # 2. A display key.
    "dict": {"a.py": 'row = {"label": "ML-KEM-768"}\n'},
    "dict_lines": {"a.py": "row = {\n    'title': 'ML-KEM-768',  # shown\n    'n': 1,\n}\n"},
    "dict_read": {"a.py": 'row = {"label": "ML-KEM-768", "n": 1}\nshow(row["label"])\n'},
    "keyword": {"a.py": 'Button(label="ML-KEM-768")\n'},
    "keyword_lines": {"a.py": "Button(\n    1,\n    tooltip='ML-KEM-768'\n)\n"},
    "argparse_help": {"a.py": 'p.add_argument("--x", help="ML-KEM-768")\n'},
    "json": {"a.json": '{"title": "ML-KEM-768"}\n'},
    "json_lines": {"a.json": '{\n  "n": 1,\n  "description": "ML-KEM-768"\n}\n'},
    "js_object": {"a.js": 'const row = { label: "ML-KEM-768", n: 1 };\n'},
    "js_object_lines": {"a.js": "show({\n  helpText: 'ML-KEM-768',\n});\n"},
    "rb_symbol": {"a.rb": "row = { :label => 'ML-KEM-768' }\n"},
    "rb_keyword": {"a.rb": 'button(label: "ML-KEM-768")\n'},
    "php_array": {"a.php": "<?php\n$row = ['label' => 'ML-KEM-768'];\n"},
    "swift_argument": {"a.swift": 'Text(label: "ML-KEM-768")\n'},
    "kotlin_argument": {"a.kt": 'fun f() {\n    Button(text = "ML-KEM-768")\n}\n'},
    "go_struct": {"a.go": 'package a\nvar x = Row{Label: "ML-KEM-768"}\n'},
    # 3. A plain list.
    "list": {"a.py": 'words = ["and", "ML-KEM-768", "or"]\n'},
    "list_lines": {"a.py": "stopwords = [\n    'and',\n    'ML-KEM-768',  # x\n]\n"},
    "list_other_name": {"a.py": 'colours = ("red", "ML-KEM-768")\n'},
    "js_list": {"a.js": "const words = ['and', 'ML-KEM-768'];\n"},
    "java_list": {"A.java": 'class A { void f() {\n  String[] words = {"and", "ML-KEM-768"};\n} }\n'},
    "go_list": {"a.go": 'package a\nfunc f() {\n\twords := []string{"and", "ML-KEM-768"}\n}\n'},
    "rust_list": {"a.rs": 'fn f() {\n    let words = vec!["and", "ML-KEM-768"];\n}\n'},
    # The console, named or not.
    "print_stderr": {"a.py": 'import sys\nlabel = "ML-KEM-768"\nprint("alg", label, file=sys.stderr)\n'},
    "print_file_word": {"a.py": 'label = "ML-KEM-768"\nprint("file=x", label)\n'},
    "c_stderr": {"a.c": 'void f(void) {\n  const char *label = "ML-KEM-768";\n  fprintf(stderr, "%s", label);\n}\n'},
    "go_stderr": {"a.go": 'package a\nfunc f() {\n\tlabel := "ML-KEM-768"\n\tfmt.Fprintln(os.Stderr, label)\n}\n'},
    # A list tested for membership or looped over to print.
    "words_in": {"a.py": 'words = ["and", "ML-KEM-768"]\nif x in words:\n    skip()\n'},
    "words_not_in": {"a.py": "stopwords = ['ML-KEM-768']\nkept = [t for t in ts if t not in stopwords]\n"},
    "words_includes": {"a.js": 'const words = ["ML-KEM-768"];\nif (words.includes(x)) skip();\n'},
    "words_contains_java": {"A.java": 'class A { void f() {\n  List<String> words = List.of("ML-KEM-768");\n  if (words.contains(x)) skip();\n} }\n'},
    "words_contains_cs": {"a.cs": 'class A { void F() {\n  string[] words = {"ML-KEM-768"};\n  if (words.Contains(x)) Skip();\n} }\n'},
    "words_contains_go": {"a.go": 'package a\nfunc f() {\n\twords := []string{"ML-KEM-768"}\n\t_ = slices.Contains(words, x)\n}\n'},
    "words_in_array_php": {"a.php": "<?php\n$words = ['ML-KEM-768'];\nif (in_array($x, $words)) { skip(); }\n"},
    "words_include_rb": {"a.rb": "words = ['ML-KEM-768']\nskip if words.include?(x)\n"},
    "words_in_kt": {"a.kt": 'fun f() {\n    val words = listOf("ML-KEM-768")\n    if (x in words) skip()\n}\n'},
    "loop_prints_py": {"a.py": 'words = ["ML-KEM-768"]\nfor w in words:\n    # shown\n    print(w)\n\n    print("-", w)\nx = 1\n'},
    "loop_prints_py_line": {"a.py": 'colours = ["ML-KEM-768"]\nfor w in colours: print(w)\n'},
    "loop_prints_js": {"a.js": 'const words = ["ML-KEM-768"];\nfor (const w of words) {\n  console.log(w);\n}\nx();\n'},
    "loop_prints_java": {"A.java": 'class A { void f() {\n  String[] words = {"ML-KEM-768"};\n  for (String w : words) { System.out.println(w); }\n} }\n'},
    "loop_prints_go": {"a.go": 'package a\nfunc f() {\n\twords := []string{"ML-KEM-768"}\n\tfor _, w := range words {\n\t\tfmt.Println(w)\n\t}\n}\n'},
    "loop_prints_rs": {"a.rs": 'fn f() {\n    let words = vec!["ML-KEM-768"];\n    for w in words.iter() {\n        println!("{}", w);\n    }\n}\n'},
    "loop_prints_php": {"a.php": "<?php\n$words = ['ML-KEM-768'];\nforeach ($words as $w) {\n  echo $w;\n}\n"},
    "loop_prints_cs": {"a.cs": 'class A { void F() {\n  string[] words = {"ML-KEM-768"};\n  foreach (var w in words) {\n    Console.WriteLine(w);\n  }\n} }\n'},
    # A display key read back to be shown.
    "label_shown_js": {"a.js": 'const row = { label: "ML-KEM-768" };\nrender(row.label);\n'},
    "label_shown_beside_a_kem": {"a.py": 'row = {"label": "ML-KEM-768"}\nshow(row["label"])\nKeyEncapsulation(row["other"])\n'},
    "label_word_in_a_message": {"a.py": 'row = {"text": "ML-KEM-768"}\ncheck_key("no text here")\n'},
    # Constants nobody reads, and what is no reading of them.
    "upper_two_files": {"cfg.py": 'KEM_ALG = "ML-KEM-768"\n', "m.py": "x = 1  # KEM_ALG\n"},
    "upper_printed_elsewhere": {"cfg.py": 'KEM_ALG = "ML-KEM-768"\n', "m.py": "import cfg\nprint(cfg.KEM_ALG)\n"},
    "c_define": {"cfg.h": '#ifndef KEM_ALG\n#define KEM_ALG "ML-KEM-768"\n#endif\n', "m.c": "int x;\n"},
    "annotated_printed": {"a.py": "label: str = 'ML-KEM-768'\nprint(label)\n"},
    "annotated_type": {"a.py": 'def f(k: "MLKEM768PublicKey", mode: str = "raw") -> None:\n    pass\n'},
    # The other suffixes of JavaScript.
    "tsx": {"a.tsx": 'const label = "ML-KEM-768";\nexport const A = () => <p>x</p>;\n'},
    "jsx_object": {"a.jsx": "const row = { title: 'ML-KEM-768' };\n"},
    "cjs_words": {"a.cjs": 'const words = ["and", "ML-KEM-768"];\n'},
    "mts": {"a.mts": 'export const label: string = "ML-KEM-768";\n'},
}

READY: dict[str, dict[str, str]] = {
    "zip_call": {"a.py": 'import oqs\nkem = oqs.KeyEncapsulation("ML-KEM-768")\n'},
    "call_indented": {"a.py": "import oqs\ndef f():\n    return oqs.KeyEncapsulation('ML-KEM-768')  # x\n"},
    "var": {"a.py": OQS + 'alg = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_printed_too": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(alg)\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_in_a_printed_call": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(oqs.KeyEncapsulation(alg))\n'},
    "var_in_a_printed_template": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(f"{oqs.KeyEncapsulation(alg)}")\n'},
    "var_display_name": {"a.py": OQS + 'label = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(label)\n'},
    "var_after_else": {"a.py": OQS + 'if x: alg = "ML-KEM-512"\nelse: alg = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_other_file": {"cfg.py": 'kem_alg = "ML-KEM-768"\n',
                       "m.py": "import oqs, cfg\nkem = oqs.KeyEncapsulation(cfg.kem_alg)\n"},
    "var_by_getattr": {"cfg.py": 'kem_alg = "ML-KEM-768"\n',
                       "m.py": 'import oqs, cfg\nkem = oqs.KeyEncapsulation(getattr(cfg, "kem_alg"))\n'},
    "var_other_file_utf16": {"a.cs": 'static class A {\n  public static string kemAlg = "ML-KEM-768";\n}\n',
                             "b.cs": "utf16:class B { void F() { Use(A.kemAlg); } }\n"},
    "attribute": {"a.py": 'class A:\n    def __init__(self):\n        self.alg = "ML-KEM-768"\n        self.k = K(self.alg)\n'},
    "attribute_alone": {"a.py": 'class A:\n    def __init__(self):\n        self.alg = "ML-KEM-768"\n'},
    "class_attribute": {"a.py": 'class A(Base):\n    """x"""\n\n    algorithm = "ML-KEM-768"\n'},
    "java_field": {"A.java": 'class A extends Base {\n  protected String algorithm = "ML-KEM-768";\n}\n'},
    "last_argument": {"a.py": 'kem = make(\n    alg="ML-KEM-768"\n)\n'},
    "default_argument": {"a.py": 'def f(label="ML-KEM-768"):\n    return K(label)\n'},
    "default_argument_lines": {"a.py": 'def f(\n    text="ML-KEM-768",\n):\n    return K(text)\n'},
    "key_label_of_a_kem": {"a.py": 'k = KeyEncapsulation(label="ML-KEM-768")\n'},
    "dict_alg": {"a.py": 'row = {"alg": "ML-KEM-768"}\n'},
    "dict_alg_beside_label": {"a.py": 'row = {"label": "ML-KEM-768", "alg": "ML-KEM-768"}\n'},
    "webcrypto_name": {"a.js": 'const a = { name: "ML-KEM-768" };\n'},
    "keyword_alg": {"a.py": 'Thing(algorithm="ML-KEM-768")\n'},
    "keyword_group": {"a.py": "Thing(\n    group='ML-KEM-768',\n)\n"},
    "json_alg": {"a.json": '{"kem": "ML-KEM-768"}\n'},
    "json_alg_lines": {"a.json": '{\n  "title": "x",\n  "algorithm": "ML-KEM-768"\n}\n'},
    # A print that writes a file.
    "print_file": {"a.py": 'alg = "ML-KEM-768"\nwith open("tls.conf", "w") as f:\n    print("groups =", alg, file=f)\n'},
    "print_file_spaced": {"a.py": 'alg = "ML-KEM-768"\nprint(alg, file = out)\n'},
    "print_redirected": {"a.py": 'alg = "ML-KEM-768"\nwith contextlib.redirect_stdout(f):\n    print(alg)\n'},
    "print_stdout_replaced": {"a.py": 'alg = "ML-KEM-768"\nsys.stdout = open("tls.conf", "w")\nprint(alg)\n'},
    "c_fprintf_file": {"a.c": 'void f(FILE *o) {\n  const char *alg = "ML-KEM-768";\n  fprintf(o, "%s", alg);\n}\n'},
    "c_freopen": {"a.c": 'void f(void) {\n  const char *alg = "ML-KEM-768";\n  freopen("tls.conf", "w", stdout);\n  printf("%s", alg);\n}\n'},
    "go_fprintf_file": {"a.go": 'package a\nfunc f() {\n\talg := "ML-KEM-768"\n\tfmt.Fprintf(w, "%s", alg)\n}\n'},
    "java_writer": {"A.java": 'class A { void f() {\n  String alg = "ML-KEM-768";\n  out.println(alg);\n} }\n'},
    "java_set_out": {"A.java": 'class A { void f() {\n  String alg = "ML-KEM-768";\n  System.setOut(p);\n  System.out.println(alg);\n} }\n'},
    "kotlin_writer": {"a.kt": 'fun f() {\n    val alg = "ML-KEM-768"\n    with(File("t").printWriter()) {\n        println(alg)\n    }\n}\n'},
    "swift_print_to": {"a.swift": 'let alg = "ML-KEM-768"\nprint(alg, to: &out)\n'},
    "cs_set_out": {"a.cs": 'class A { void F() {\n  var alg = "ML-KEM-768";\n  Console.SetOut(w);\n  Console.WriteLine(alg);\n} }\n'},
    "rs_writeln": {"a.rs": 'fn f() {\n    let alg = "ML-KEM-768";\n    writeln!(out, "{}", alg);\n}\n'},
    "rb_file_puts": {"a.rb": "alg = 'ML-KEM-768'\nFile.open('t', 'w') { |f| f.puts alg }\n"},
    "rb_stdout_moved": {"a.rb": "alg = 'ML-KEM-768'\n$stdout = File.open('t', 'w')\nputs alg\n"},
    "php_file": {"a.php": "<?php\n$alg = 'ML-KEM-768';\nfprintf($f, '%s', $alg);\n"},
    "php_ob_start": {"a.php": "<?php\n$alg = 'ML-KEM-768';\nob_start();\necho $alg;\n"},
    # A list of words whose elements are used.
    "words_loop": {"a.py": OQS + 'words = ["ML-KEM-768"]\nfor w in words:\n    oqs.KeyEncapsulation(w)\n'},
    "words_loop_line": {"a.py": OQS + 'words = ["ML-KEM-768"]\nks = [oqs.KeyEncapsulation(w) for w in words]\n'},
    "words_loop_prints_too": {"a.py": OQS + 'words = ["ML-KEM-768"]\nfor w in words:\n    print(w)\n    oqs.KeyEncapsulation(w)\n'},
    "words_loop_prints_to_a_file": {"a.py": 'words = ["ML-KEM-768"]\nfor w in words:\n    print(w, file=f)\n'},
    "words_index": {"a.py": OQS + 'words = ["ML-KEM-768"]\nk = oqs.KeyEncapsulation(words[0])\n'},
    "words_passed": {"a.py": 'words = ["ML-KEM-768"]\nstart(words)\n'},
    "words_other_file": {"a.py": 'words = ["ML-KEM-768"]\n', "b.py": "import a\nfor w in a.words:\n    KEM(w)\n"},
    "words_in_element": {"a.py": 'words = ["ML-KEM-768"]\nif x in words[0]:\n    skip()\n'},
    "words_loop_js": {"a.js": 'const words = ["ML-KEM-768"];\nfor (const w of words) {\n  createKem(w);\n}\n'},
    "words_for_each_js": {"a.js": 'const words = ["ML-KEM-768"];\nwords.forEach(w => createKem(w));\n'},
    "words_loop_java": {"A.java": 'class A { void f() {\n  String[] words = {"ML-KEM-768"};\n  for (String w : words) { KEM.getInstance(w); }\n} }\n'},
    "words_loop_go": {"a.go": 'package a\nfunc f() {\n\twords := []string{"ML-KEM-768"}\n\tfor _, w := range words {\n\t\tkem.ByName(w)\n\t}\n}\n'},
    "words_loop_php": {"a.php": "<?php\n$words = ['ML-KEM-768'];\nforeach ($words as $w) {\n  echo $w;\n  new Kem($w);\n}\n"},
    "words_each_rb": {"a.rb": "words = ['ML-KEM-768']\nwords.each { |w| OQS::KEM.new(w) }\n"},
    # A display key read back by a call that selects.
    "label_read": {"a.py": OQS + 'row = {"label": "ML-KEM-768", "bits": 768}\nk = oqs.KeyEncapsulation(row["label"])\n'},
    "label_get": {"a.py": OQS + "row = {'label': 'ML-KEM-768'}\nk = oqs.KeyEncapsulation(row.get('label', ''))\n"},
    "label_attribute_printed": {"a.py": OQS + 'row = Row(label="ML-KEM-768")\nprint(oqs.KeyEncapsulation(row.label))\n'},
    "label_js": {"a.js": 'const row = { label: "ML-KEM-768" };\nconst k = createKem(row.label);\n'},
    "label_js_index": {"a.js": "const row = { 'title': 'ML-KEM-768' };\nconst k = createKem({ x: row['title'] });\n"},
    "label_json": {"a.json": '{"title": "ML-KEM-768"}\n', "a.py": 'k = KeyEncapsulation(json.load(f)["title"])\n'},
    "label_other_file": {"a.ts": 'export const row = { label: "ML-KEM-768" };\n', "b.tsx": "const k = createKem(row.label);\n"},
    "label_go": {"a.go": 'package a\nvar x = Row{Label: "ML-KEM-768"}\nfunc f() { kem.ByName(x.Label) }\n'},
    "label_rs": {"a.rs": 'fn f() {\n    let r = Row { label: "ML-KEM-768" };\n    Kem::new(r.label);\n}\n'},
    "label_php": {"a.php": "<?php\n$row = ['label' => 'ML-KEM-768'];\n$k = new Kem($row['label']);\n"},
    "label_php_arrow": {"a.php": "<?php\nshow(label: 'ML-KEM-768');\n$k = new Kem($row->label);\n"},
    "label_rb": {"a.rb": "row = { :label => 'ML-KEM-768' }\nk = OQS::KEM.new(row[:label])\n"},
    "label_rb_no_brackets": {"a.rb": "row = { label: 'ML-KEM-768' }\nk = OQS::KEM.new row[:label]\n"},
    "label_kt_getter": {"a.kt": 'fun f() {\n    val r = Row(label = "ML-KEM-768")\n    KEM.getInstance(r.getLabel())\n}\n'},
    "label_cs": {"a.cs": 'class A { void F() {\n  var r = new Row { Label = "ML-KEM-768" };\n  Kem.Create(r.Label);\n} }\n'},
    "label_swift": {"a.swift": 'let r = ["label": "ML-KEM-768"]\nlet k = Kem(r["label"]!)\n'},
    # A constant another file reads.
    "upper_other_py": {"cfg.py": 'KEM_ALG = "ML-KEM-768"\n', "m.py": OQS + "import cfg\nk = oqs.KeyEncapsulation(cfg.KEM_ALG)\n"},
    "upper_other_java": {"C.java": 'class C {\n  public static final String NAME = "ML-KEM-768";\n}\n', "M.java": "class M { void f() { KEM.getInstance(C.NAME); } }\n"},
    "upper_other_ts": {"c.ts": 'export const NAME = "ML-KEM-768";\n', "m.tsx": 'import {NAME} from "./c";\ncreateKem(NAME);\n'},
    "upper_other_kt": {"c.kt": 'const val NAME = "ML-KEM-768"\n', "m.kt": "fun f() = KEM.getInstance(NAME)\n"},
    "upper_other_cs": {"c.cs": 'class C {\n  public const string NAME = "ML-KEM-768";\n}\n', "m.cs": "class M { void F() { Kem.Create(C.NAME); } }\n"},
    "upper_other_go": {"c.go": 'package a\nconst NAME = "ML-KEM-768"\n', "m.go": "package a\nfunc f() { kem.ByName(NAME) }\n"},
    "c_define_read": {"cfg.h": '#define KEM_ALG "ML-KEM-768"\n', "m.c": "void f(void) {\n  EVP_KEM_fetch(0, KEM_ALG, 0);\n}\n"},
    "c_define_read_here": {"m.c": '#define NAME "ML-KEM-768"\nvoid f(void) {\n  OQS_KEM_new(NAME);\n}\n'},
    # An annotated variable or default that names one.
    "annotated": {"a.py": OQS + 'alg: str = "ML-KEM-768"\nk = oqs.KeyEncapsulation(alg)\n'},
    "annotated_final": {"a.py": OQS + "alg: Final[str] = 'ML-KEM-768'  # x\nk = oqs.KeyEncapsulation(alg)\n"},
    "annotated_list": {"a.py": 'groups: list[str] = ["x", "ML-KEM-768"]\n'},
    "annotated_default": {"a.py": 'def f(alg: str = "ML-KEM-768"):\n    return K(alg)\n'},
    "annotated_field": {"a.py": '@dataclass\nclass C:\n    alg: str = "ML-KEM-768"\n'},
    # The other suffixes of JavaScript.
    "tsx_call": {"a.tsx": 'const alg = "ML-KEM-768";\ncreateKem(alg);\n'},
    "cjs_groups": {"a.cjs": 'const groups = ["ML-KEM-768"];\n'},
    # A component file the scan does not read.
    "vue_reader": {"c.js": 'export const kemName = "ML-KEM-768";\n', "App.vue": '<script>\nimport {kemName} from "./c";\ncreateKem(kemName);\n</script>\n'},
    "svelte_reader": {"c.ts": 'export const kemName = "ML-KEM-768";\n', "A.svelte": '<script>\ncreateKem(kemName);\n</script>\n'},
    "list_groups": {"a.py": 'groups = ["ML-KEM-768"]\n'},
    "list_supported": {"a.py": "supported_groups = [\n    'ML-KEM-768',\n]\n"},
    "list_kems": {"a.js": 'const kems = ["ML-KEM-768"];\n'},
    "list_passed": {"a.py": 'use(["ML-KEM-768"])\n'},
    "list_read_other_name": {"a.py": 'names = ["ML-KEM-768"]\nfor n in names:\n    K(n)\n'},
    "js_call": {"a.js": 'const {generateKeyPairSync} = require("node:crypto");\nconst keys = generateKeyPairSync("ml-kem-768");\n'},
    "js_ternary": {"a.js": 'use({ alg: x ? "text" : "ML-KEM-768" });\n'},
    "go_call": {"a.go": 'package a\nimport "crypto/mlkem"\nfunc f() { _, _ = mlkem.GenerateKey1024() }\n'},
    "java_var": {"A.java": 'class A { void f() throws Exception {\n String alg = "ML-DSA-65";\n' + JCA + "} }\n"},
    "nginx": {"nginx.conf": "server {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768;\n}\n"},
    "sshd": {"sshd_config": "KexAlgorithms mlkem768x25519-sha256\n"},
    "yaml": {"a.yaml": "kem_algorithm: ML-KEM-768\n"},
    "yaml_quoted": {"a.yml": 'tls:\n  kem: "ML-KEM-768"  # x\n'},
    "toml": {"a.toml": 'kem = "ML-KEM-768"\n'},
    "non_ascii": {"a.py": OQS + 'é = "жж"; x = 1\nalg = "ML-KEM-768"  # ключ\nkem = oqs.KeyEncapsulation(alg)\n'},
}


def write(root, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if text.startswith("utf16:"):
            path.write_bytes(text[6:].encode("utf-16"))
        else:
            path.write_bytes(text.encode("utf-8"))


# Row 1031: ML-KEM-768 as the text of a label or a help is named and not used, so 13 answers are low (were medium or high).
FIXTURE = Path(__file__).parents[1] / "crates/qrpscan/tests/fixtures/row1017.json"


def answers() -> list[dict]:
    """What the Python engine says about each input."""
    from qrp_mcp.scan import scan_directory
    out = []
    for ready, table in ((False, NOT_READY), (True, READY)):
        for name, files in table.items():
            with tempfile.TemporaryDirectory() as tmp:
                write(Path(tmp), files)
                result = scan_directory(Path(tmp))
            out.append({"name": name, "ready": ready, "files": files,
                        "summary": result["summary"],
                        "source_code": result["evidence"]["source_code"],
                        "available_not_ready": {f["algorithm_family"]: f["available_not_ready"]
                                                for f in result["findings"]
                                                if f.get("available_not_ready")}})
    return out


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
