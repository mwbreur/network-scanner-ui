// #167 field ask: range-aware port list parsing (utils.parsePorts).
// Runs under the built-in Node test runner: npm run test
import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePorts, MAX_PORTS } from "../utils";

test("empty input means defaults", () => {
  assert.deepEqual(parsePorts(""), { ports: null });
});

test("parses comma-separated singles", () => {
  assert.deepEqual(parsePorts("22, 80, 443"), { ports: [22, 80, 443] });
});

test("expands ranges", () => {
  assert.deepEqual(parsePorts("80-82"), { ports: [80, 81, 82] });
});

test("mixes singles and ranges, dedupes and sorts", () => {
  assert.deepEqual(parsePorts("22, 1-3, 3"), { ports: [1, 2, 3, 22] });
});

test("rejects junk tokens", () => {
  for (const bad of ["abc", "0", "70000", "5-1", "1-2-3"]) {
    const r = parsePorts(bad);
    assert.ok("error" in r, `${bad} must error, got ${JSON.stringify(r)}`);
  }
});

test("caps the expanded set at MAX_PORTS", () => {
  const big = parsePorts("1-5000");
  assert.ok("error" in big, "absurd range must error");
  const many = Array.from({ length: MAX_PORTS + 1 }, (_, i) => i + 1).join(", ");
  assert.ok("error" in parsePorts(many), "over-cap list must error");
});
