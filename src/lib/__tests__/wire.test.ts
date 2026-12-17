// Issue #88: pin the shared wire convention with a serialisation test per
// shared type - snake_case Tauri rows must decode to the camelCase shapes
// consumers rely on, identically for whichever client produced the row.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  snapshotSummaryFromWire,
  snapshotFromWire,
  timelineFromWire,
  ipv6PrefixFromWire,
} from "../wire";

test("snapshot summary row decodes snake_case wire to camelCase", () => {
  const out = snapshotSummaryFromWire({
    id: "scan-1",
    timestamp: 1700000000000,
    subnet: "192.168.1.0/24",
    status: "complete",
    duration_ms: 1234,
    host_count: 7,
  });
  assert.equal(out.id, "scan-1");
  assert.equal(out.durationMs, 1234);
  assert.equal(out.hostCount, 7);
  assert.equal(out.status, "complete");
});

test("persisted snapshot JSON decodes duration/host-count aliases", () => {
  const out = snapshotFromWire({
    id: "scan-2",
    timestamp: 5,
    subnet: "10.0.0.0/24",
    status: "cancelled",
    duration_ms: 42,
    host_count: 3,
    hosts: {},
  });
  assert.equal(out.durationMs, 42);
  assert.equal(out.hostCount, 3);
  assert.deepEqual(out.hosts, {});
});

test("device timeline row decodes first/last/appearances", () => {
  const out = timelineFromWire({ ip: "192.168.1.9", first_seen: 100, last_seen: 900, appearances: 4 });
  assert.equal(out.ip, "192.168.1.9");
  assert.equal(out.firstSeen, 100);
  assert.equal(out.lastSeen, 900);
  assert.equal(out.appearances, 4);
});

test("IPv6 prefix row decodes sample bounds and address total", () => {
  const out = ipv6PrefixFromWire({
    prefix: "fd29::/64",
    sample_first: "fd29::",
    sample_last: "fd29::1ff",
    scope: "ula",
    interface: "eth0",
    total_addrs: 512,
  });
  assert.equal(out.prefix, "fd29::/64");
  assert.equal(out.sampleFirst, "fd29::");
  assert.equal(out.sampleLast, "fd29::1ff");
  assert.equal(out.scope, "ula");
  assert.equal(out.interface, "eth0");
  assert.equal(out.totalAddrs, 512);
});

test("missing optional wire fields stay undefined instead of crashing", () => {
  const out = ipv6PrefixFromWire({
    prefix: "fe80::/64",
    sample_first: "fe80::",
    sample_last: "fe80::1ff",
    scope: "link-local",
    total_addrs: 1,
  });
  assert.equal(out.interface, undefined);
});
