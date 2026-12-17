// Coverage for the scan-completion pipeline (issue #95, scan-outcome area).
// Tests buildScanOutcome from scan-outcome-pure.ts: count classification,
// snapshot construction and cancelled-scan removal suppression.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildScanOutcome } from "../scan-outcome-pure";
import type { HostInfo, ScanResult } from "../../types";

const host = (over: Partial<HostInfo> = {}): HostInfo => ({
  open_ports: [],
  services: {},
  ...over,
});

const result = (hosts: Record<string, HostInfo>, over: Partial<ScanResult> = {}): ScanResult => ({
  hosts,
  scanTime: 1234,
  totalScanned: Object.keys(hosts).length,
  subnet: "192.168.1.0/24",
  localIp: "192.168.1.15",
  ...over,
});

test("empty scan against empty baseline yields all-zero counts", () => {
  const { counts, snapshot } = buildScanOutcome(result({}), {}, false);
  assert.deepEqual(counts, { added: 0, modified: 0, unchanged: 0, removed: 0 });
  assert.equal(snapshot.status, "complete");
  assert.equal(snapshot.hostCount, 0);
});

test("new hosts count as added, known-identical as unchanged, changed as modified", () => {
  const baseline: Record<string, HostInfo> = {
    "192.168.1.5": host({ open_ports: [22], services: { "22": "ssh" }, hostname: "old" }),
    "192.168.1.6": host(),
  };
  const scanned = result({
    "192.168.1.5": host({ open_ports: [22], services: { "22": "ssh" }, hostname: "renamed" }), // modified (hostname)
    "192.168.1.6": host(),                                                                  // unchanged
    "192.168.1.7": host({ open_ports: [80] }),                                             // added
  });
  const { counts, snapshot } = buildScanOutcome(scanned, baseline, false);
  assert.deepEqual(counts, { added: 1, modified: 1, unchanged: 1, removed: 0 });
  assert.equal(snapshot.hostCount, 3);
  assert.equal(snapshot.subnet, "192.168.1.0/24");
  assert.equal(snapshot.durationMs, 1234);
  assert.ok(snapshot.id.startsWith("scan-"));
});

test("port change alone marks the host modified", () => {
  const baseline: Record<string, HostInfo> = { "10.0.0.1": host({ open_ports: [22], services: { "22": "ssh" } }) };
  const scanned = result({ "10.0.0.1": host({ open_ports: [22, 80], services: { "22": "ssh", "80": "http" } }) });
  const { counts } = buildScanOutcome(scanned, baseline, false);
  assert.equal(counts.modified, 1);
  assert.equal(counts.added, 0);
  assert.equal(counts.unchanged, 0);
});

test("service banner change marks the host modified", () => {
  const baseline: Record<string, HostInfo> = { "10.0.0.2": host({ services: { "80": "nginx/1.0" } }) };
  const scanned = result({ "10.0.0.2": host({ services: { "80": "nginx/1.2" } }) });
  assert.equal(buildScanOutcome(scanned, baseline, false).counts.modified, 1);
});

test("baseline hosts missing from a complete scan count as removed", () => {
  const baseline: Record<string, HostInfo> = { "10.0.0.3": host(), "10.0.0.4": host() };
  const scanned = result({ "10.0.0.3": host() });
  const { counts, snapshot } = buildScanOutcome(scanned, baseline, false);
  assert.equal(counts.removed, 1);
  assert.equal(counts.unchanged, 1);
  assert.equal(snapshot.status, "complete");
});

test("a cancelled scan suppresses removals entirely (no mass-loss illusion)", () => {
  const baseline: Record<string, HostInfo> = { "10.0.0.3": host(), "10.0.0.4": host() };
  const partial = result({ "10.0.0.3": host() });
  const { counts, snapshot } = buildScanOutcome(partial, baseline, true);
  assert.equal(counts.removed, 0);
  assert.equal(counts.added, 0);
  assert.equal(counts.unchanged, 1);
  assert.equal(snapshot.status, "cancelled");
  assert.equal(snapshot.hostCount, 1);
});

test("snapshot id is unique per call even at identical timestamps", () => {
  const r = result({});
  const a = buildScanOutcome(r, {}, false).snapshot.id;
  const b = buildScanOutcome(r, {}, false).snapshot.id;
  assert.notEqual(a, b);
});