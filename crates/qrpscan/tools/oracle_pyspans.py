"""Oracle for row 690: the (names, calls) line sets of qrp-mcp 0.57.0's
scan._python_named_only, computed with the same ast walk, for every .py file under the given
trees; compared with `qrpscan pyspans` on the same files.

    python -I -X utf8 oracle_pyspans.py <qrpscan.exe> <tree>...
"""
import ast
import json
import pathlib
import subprocess
import sys
import warnings


def spans(path):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(pathlib.Path(path).read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    names, calls, called, imports = set(), set(), set(), []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.append(node)
        elif isinstance(node, ast.Call):
            calls.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            func = node.func
            while isinstance(func, ast.Attribute):
                called.add(func.attr)
                func = func.value
            if isinstance(func, ast.Name):
                called.add(func.id)
        annotations = ([node.annotation] if isinstance(node, (ast.arg, ast.AnnAssign)) else
                       [node.returns] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else [])
        for a in filter(None, annotations):
            names.update(range(a.lineno, (a.end_lineno or a.lineno) + 1))
    for node in imports:
        bound = {(a.asname or a.name).split(".")[0] for a in node.names}
        if "*" not in bound and not bound & called:
            names.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return sorted(names), sorted(calls)


def main():
    exe, trees = sys.argv[1], sys.argv[2:]
    files = [str(p) for t in trees for p in sorted(pathlib.Path(t).rglob("*.py")) if p.is_file()]
    rust = {}
    for i in range(0, len(files), 200):
        out = subprocess.run([exe, "pyspans", *files[i:i + 200]], capture_output=True, text=True,
                             encoding="utf-8", check=True).stdout
        for line in out.splitlines():
            d = json.loads(line)
            rust[d["path"]] = None if d["names"] is None else (d["names"], d["calls"])
    same = names_diff = calls_diff = parse_diff = 0
    shown = 0
    for f in files:
        a, b = spans(f), rust.get(f)
        if a == (None if b is None else (b[0], b[1])):
            same += 1
            continue
        if (a is None) != (b is None):
            parse_diff += 1
            kind = f"parse: ast {'fails' if a is None else 'ok'}, qrpscan {'fails' if b is None else 'ok'}"
        else:
            nd = set(a[0]) ^ set(b[0])
            cd = set(a[1]) ^ set(b[1])
            names_diff += bool(nd)
            calls_diff += bool(cd)
            kind = f"names only ast {sorted(set(a[0]) - set(b[0]))[:8]} only rust {sorted(set(b[0]) - set(a[0]))[:8]}; " \
                   f"calls only ast {sorted(set(a[1]) - set(b[1]))[:8]} only rust {sorted(set(b[1]) - set(a[1]))[:8]}"
        if shown < 40:
            print(f"- {f}: {kind}")
            shown += 1
    print(f"files {len(files)}; equal {same}; parse differs {parse_diff}; names differ {names_diff}; calls differ {calls_diff}")


if __name__ == "__main__":
    main()
