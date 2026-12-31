// node main.mjs DIR    (qrpscan on the PATH: cargo install qrpscan)
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "qrpscan-"));
try {
  const out = join(dir, "result.json");
  // Throws when qrpscan exits with anything but 0: then there is no result.
  execFileSync("qrpscan", ["scan", process.argv[2], "--out", out], { stdio: ["ignore", "ignore", "pipe"] });
  const result = JSON.parse(readFileSync(out, "utf8"));
  const rows = [...Object.values(result.evidence).flat(), ...result.symmetric.places];
  for (const r of rows) if (r.use === "use") console.log(`${r.path}:${r.line} ${r.algorithm}`);
  console.log(`read ${result.files_read.length} of ${result.files_present} files`);
} finally {
  rmSync(dir, { recursive: true });
}
