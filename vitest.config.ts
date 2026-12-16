// Vitest config so `npx vitest run` can execute the regression suite.
// The tests import `test`/`beforeEach` from "node:test" (the repo's own
// runner is `node --test`); aliasing that module to "vitest" lets the same
// files run under either runner without rewriting 108 existing tests.
import { fileURLToPath, URL } from "node:url";

export default {
  resolve: {
    alias: {
      // Mirror the "@/..." alias from vite.config.ts / tsconfig.json.
      "@": fileURLToPath(new URL("./src", import.meta.url)),
      "node:test": "vitest",
    },
  },
  test: {
    include: ["src/lib/__tests__/**/*.test.ts"],
  },
};
