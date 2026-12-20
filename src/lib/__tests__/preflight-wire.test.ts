// #167 black-screen regression: the Rust PreflightSummary arrives snake_case;
// the UI needs camelCase numbers or the confirm dialog throws mid-render.
// Runs under the built-in Node test runner: npm run test
import { test } from "node:test";
import assert from "node:assert/strict";
import { toPreflight } from "../profiles";

test("toPreflight normalizes the snake_case Rust payload", () => {
  const out = toPreflight({
    profile_name: "home",
    target_count: 254,
    port_count: 6,
    probe_count: 1524,
    all_targets_local: true,
    local_ip: "192.168.1.50",
  });
  assert.deepEqual(out, {
    profileName: "home",
    targetCount: 254,
    portCount: 6,
    probeCount: 1524,
    allTargetsLocal: true,
    localIp: "192.168.1.50",
  });
});

test("toPreflight accepts camelCase too and fills gaps", () => {
  const out = toPreflight({ profileName: "x", probeCount: 3 });
  assert.equal(out.targetCount, 0);
  assert.equal(out.probeCount, 3);
  assert.equal(out.allTargetsLocal, false);
  assert.equal(out.localIp, null);
});
