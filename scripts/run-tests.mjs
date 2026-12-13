// Test runner for the compiled frontend regression suite.
// The TS tests compile to CommonJS into .test-build/; this writes the
// nearest package.json marker so Node uses the CJS loader, then runs
// every *.test.js file with `node --test`.
import { writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

writeFileSync(".test-build/package.json", JSON.stringify({ type: "commonjs" }, null, 2) + "\n");

const result = spawnSync(
  process.execPath,
  ["--test", ".test-build/lib/__tests__/*.test.js"],
  { stdio: "inherit", shell: true },
);
process.exit(result.status ?? 1);
