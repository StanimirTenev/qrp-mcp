"""Cases for ike.ppk_secrets and qrp-mcp's own answers (tests/fixtures/ppk_secrets.json)."""
import json, sys
from qrp_mcp import ike
cases = [
    ["secrets {", "  ppk1 {", "    secret = 0x0123456789abcdef", "    id = a", "  }", "}"],
    ["secrets { ppk-x { secret = 0sAAECAwQ= } }"],
    ["secrets {", " ppk { secret=\"plain text\" }", " ike1 { secret = 0x00 }", "}"],
    ["# secrets { ppk { secret = 0x00 } }", "secrets{ppk2{secret = 0sAA== secret=0x1}}"],
    ["mysecrets { ppk { secret = 0x10 } }", "secrets { ppkx {secret = \"unterminated }", "}}"],
    ["secrets {", "ppk.a-b { xsecret = 0x10 secret = 0xZZ secret= 0s@@ }", "}"],
    ["a" * 5000 + " {", "}", "secrets { ppk { secret = 0x" + "f" * 64 + " } }"],
    ["secrets { ppk { secret = } }", "secrets { ppk { secret =\t0x20}}"],
]
out = [{"lines": c, "rows": ike.ppk_secrets(c)} for c in cases]
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1)
print(sum(len(o["rows"]) for o in out), "rows")
