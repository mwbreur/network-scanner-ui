import { test } from "node:test";
import assert from "node:assert/strict";
import { planRemainingPrefixes, stageAllowed, continuePrefixLoop } from "../scan-stop";

const PREFIXES = [{ prefix: "fe80::/64" }, { prefix: "fd00:1::/64" }];

/** Scenario A (issue #117): Stop pressed during IPv4 — no later stage may launch. */
test("stop during IPv4 skips ALL later stages", () => {
  const remaining = planRemainingPrefixes(PREFIXES, true);
  assert.equal(remaining.length, 0, "no IPv6 prefix may start after Stop");
  assert.equal(stageAllowed(true), false, "discovery must be skipped after Stop");
});

/** Scenario B (issue #117): cancellation observed during the FIRST of several prefixes. */
test("stop during first prefix halts the remaining prefixes and discovery", () => {
  // Emulates the App pipeline loop: prefix 0 returns cancelled ⇒ token set ⇒
  // the loop breaks before prefix 1 and discovery never starts.
  let token = false;
  const launched: string[] = [];
  for (const selected of planRemainingPrefixes(PREFIXES, token)) {
    if (!continuePrefixLoop(token)) break;
    launched.push(selected.prefix);
    token = true; // v6.cancelled observed on the first prefix
  }
  assert.deepEqual(launched, ["fe80::/64"], "exactly the first prefix runs");
  assert.equal(stageAllowed(token), false, "discovery skipped once cancelled");
});

/** Baseline: an unstopped scan runs everything it selected. */
test("unstopped scan runs every prefix and honours discovery opt-in", () => {
  assert.equal(planRemainingPrefixes(PREFIXES, false).length, 2);
  assert.equal(stageAllowed(false), true);
  assert.equal(continuePrefixLoop(false), true);
});