// Regression tests for the wave-5 hardening (#126 validation, #128 misc bugs).
// Runs under the built-in Node test runner after `npm run test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { validateProfile, type ScanProfile } from "../profiles";
import { snapshotFromWire } from "../wire";
import { pruneAlertState, type AlertState, type AlertKind } from "../alerts";
import { loadHistory } from "../history";

// Minimal localStorage stub so DOM-touching modules behave under the node runner.
function stubWindow(): Map<string, string> {
  const store = new Map<string, string>();
  (globalThis as unknown as { window?: unknown }).window = {
    localStorage: {
      getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
      setItem: (k: string, v: string) => void store.set(k, String(v)),
      removeItem: (k: string) => void store.delete(k),
    },
  };
  return store;
}

const baseProfile: ScanProfile = { name: "p", targets: ["192.168.1.0/24"], ports: [80] };

test("validateProfile rejects malformed CIDRs and bad ports (#126)", () => {
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["999.1.1.0/24"] })); // octet > 255
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["10.0.0.0/33"] })); // prefix > MAX_PREFIX
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["10.0.0.0/15"] })); // prefix < MIN_PREFIX
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["192.168.1.5/24"] })); // host bits set
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["192.168.01.1/24"] })); // leading-zero octet
  assert.ok("error" in validateProfile({ ...baseProfile, ports: [0] })); // port < 1
  assert.ok("error" in validateProfile({ ...baseProfile, ports: [70000] })); // port > 65535
  const ok = validateProfile(baseProfile);
  assert.ok("profile" in ok);
});

test("validateProfile caps total address space (#126)", () => {
  // A /16 target alone is 65536 hosts, far above the 4096-address cap.
  assert.ok("error" in validateProfile({ ...baseProfile, targets: ["10.0.0.0/16"] }));
});

test("snapshotFromWire drops snake_case aliases and keeps camelCase (#128)", () => {
  const snap = snapshotFromWire({
    id: "x", name: "n", saved_at: 1, hosts: [], duration_ms: 120, host_count: 2,
  });
  assert.equal(snap.durationMs, 120);
  assert.equal(snap.hostCount, 2);
  const bag = snap as unknown as Record<string, unknown>;
  assert.ok(!("duration_ms" in bag));
  assert.ok(!("host_count" in bag));
});

test("pruneAlertState caps events and prunes stale lookup maps (#128)", () => {
  const mk = (i: number) => ({
    id: String(i), kind: "new-device" as AlertKind, ip: "1.2.3.4", message: "m", timestamp: i, acked: false,
  });
  const state: AlertState = {
    events: Array.from({ length: 300 }, mk),
    missCounts: { "1.2.3.4": 3, "5.6.7.8": 0 },
    lastFired: Object.fromEntries(Array.from({ length: 600 }, (_, i) => [`k${i}`, i])),
  };
  const pruned = pruneAlertState(state, 200, 500);
  assert.equal(pruned.events.length, 200);
  assert.equal(pruned.missCounts["1.2.3.4"], 3); // pending offline signal retained
  assert.ok(!("5.6.7.8" in pruned.missCounts)); // zero miss-count dropped
  assert.equal(Object.keys(pruned.lastFired).length, 500); // cooldown map capped
});

test("loadHistory salvages valid rows and parks a fully corrupt payload (#128)", () => {
  const store = stubWindow();
  const good = { id: "1", timestamp: 1, subnet: "10.0.0.0/24", hostCount: 1, durationMs: 5, added: 1, modified: 0, unchanged: 0, removed: 0 };
  store.set("nsr-scan-history", JSON.stringify([good, { bad: true }]));
  assert.equal(loadHistory().length, 1); // one bad row dropped, good kept

  store.set("nsr-scan-history", "{not json");
  assert.deepEqual(loadHistory(), []);
  assert.ok(store.has("nsr-scan-history.corrupt")); // raw parked for recovery
});