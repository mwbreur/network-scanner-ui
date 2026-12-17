// Regression tests for stable device identities (issue #48).
// Covers: duplicate MACs, MAC randomization, missing MACs, IPv6 privacy
// addresses, manual overrides (annotations) and snapshot migration.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  normalizeMac,
  isRandomizedMac,
  resolveDeviceIdentity,
  buildInventory,
  reconcileRegistry,
  sanitizeAnnotation,
  applyAnnotations,
  migrateHostMap,
  loadDeviceRegistry,
  saveDeviceRegistry,
  saveDeviceAnnotation,
  loadDeviceAnnotations,
  clearDeviceAnnotation,
  type DeviceRecord,
} from "../device-identity";
import type { HostInfo } from "../../types";

// Minimal window.localStorage stand-in so the persistence helpers behave
// as they do in a browser (same pattern as history.test.ts).
class FakeStorage {
  private map = new Map<string, string>();
  getItem(k: string) { return this.map.get(k) ?? null; }
  setItem(k: string, v: string) { this.map.set(k, v); }
  removeItem(k: string) { this.map.delete(k); }
}

beforeEach(() => {
  (globalThis as any).window = { localStorage: new FakeStorage() };
});

const host = (extra?: Partial<HostInfo>): HostInfo => ({
  open_ports: [80],
  services: { "80": "nginx" },
  hostname: null,
  mac: null,
  tls: null,
  latency_ms: 2,
  vendor: null,
  ...extra,
});

// ---- MAC validation ----

test("normalizeMac accepts colon, dash and dot separators and lowercases", () => {
  assert.equal(normalizeMac("00:1B:44:11:3A:B5"), "00:1b:44:11:3a:b5");
  assert.equal(normalizeMac("00-1B-44-11-3A-B5"), "00:1b:44:11:3a:b5");
  assert.equal(normalizeMac("001b.4411.3ab5"), "00:1b:44:11:3a:b5");
});

test("normalizeMac rejects malformed, all-zero and broadcast addresses", () => {
  assert.equal(normalizeMac(""), null);
  assert.equal(normalizeMac(null), null);
  assert.equal(normalizeMac("zz:1b:44:11:3a:b5"), null);
  assert.equal(normalizeMac("00:1b:44:11:3a"), null, "too few octets");
  assert.equal(normalizeMac("00:00:00:00:00:00"), null);
  assert.equal(normalizeMac("ff:ff:ff:ff:ff:ff"), null);
});

test("normalizeMac rejects multicast/group addresses", () => {
  assert.equal(normalizeMac("01:00:5e:00:00:01"), null, "IPv4 multicast MAC");
  assert.equal(normalizeMac("33:33:00:00:00:01"), null, "IPv6 multicast MAC");
  assert.equal(normalizeMac("00:1b:44:11:3a:b5"), "00:1b:44:11:3a:b5", "unicast remains valid");
});

test("isRandomizedMac flags the IEEE locally-administered bit", () => {
  // Globally administered: bit 0x02 of the first octet cleared.
  assert.equal(isRandomizedMac("00:1b:44:11:3a:b5"), false);
  // Locally administered (randomized/private MACs set this bit).
  assert.equal(isRandomizedMac("02:1b:44:11:3a:b5"), true);
  assert.equal(isRandomizedMac("12:1b:44:11:3a:b5"), true);
  assert.equal(isRandomizedMac("de:ad:be:ef:00:02"), true);
  assert.equal(isRandomizedMac(null), false, "invalid input is not 'randomized'");
});

// ---- Identity resolution ----

test("a validated MAC yields a high-confidence MAC-keyed identity", () => {
  const id = resolveDeviceIdentity(host({ mac: "00:1B:44:11:3A:B5" }), "192.168.1.25");
  assert.equal(id.key, "mac:00:1b:44:11:3a:b5");
  assert.equal(id.basis, "mac");
  assert.equal(id.confidence, "high");
});

test("a randomized MAC falls back to an IP-scoped identity", () => {
  const id = resolveDeviceIdentity(host({ mac: "02:1b:44:11:3a:b5" }), "192.168.1.26");
  assert.equal(id.key, "ip:192.168.1.26");
  assert.equal(id.basis, "ip");
  assert.equal(id.confidence, "low");
  assert.ok(id.evidence.some((e) => e.includes("locally administered")));
});

test("two hosts with different randomized MACs never merge", () => {
  const a = resolveDeviceIdentity(host({ mac: "02:11:22:33:44:55" }), "192.168.1.30");
  const b = resolveDeviceIdentity(host({ mac: "02:66:77:88:99:aa" }), "192.168.1.31");
  assert.notEqual(a.key, b.key, "randomized MACs must not create a shared identity");
});

test("a hostname alone never merges two devices", () => {
  const a = resolveDeviceIdentity(host({ hostname: "printer.lan" }), "192.168.1.40");
  const b = resolveDeviceIdentity(host({ hostname: "printer.lan" }), "192.168.1.41");
  assert.notEqual(a.key, b.key);
});

test("an IPv6-only host with no MAC gets its own IP-scoped identity", () => {
  const id = resolveDeviceIdentity(host(), "fe80::1a2b:3c4d:5e6f:7a8b");
  assert.equal(id.key, "ip:fe80::1a2b:3c4d:5e6f:7a8b");
  assert.equal(id.basis, "ip");
  assert.equal(id.confidence, "medium");
});

// ---- Inventory grouping ----

test("duplicate MAC across two addresses collapses into one device", () => {
  const inventory = buildInventory(
    {
      "192.168.1.25": host({ mac: "00:1b:44:11:3a:b5" }),
      "192.168.1.26": host({ mac: "00:1b:44:11:3a:b5" }),
    },
    1000,
  );
  assert.equal(inventory.length, 1);
  assert.deepEqual(inventory[0].ips, ["192.168.1.25", "192.168.1.26"]);
});

test("MAC-less hosts stay individually distinguishable", () => {
  const inventory = buildInventory(
    { "192.168.1.10": host(), "192.168.1.11": host() },
    1000,
  );
  assert.equal(inventory.length, 2);
  assert.ok(inventory.every((r) => r.basis === "ip"));
});

// ---- Registry reconciliation (DHCP change survival) ----

test("a device changing IPv4 address but keeping its MAC is the same record", () => {
  const scan1 = buildInventory({ "192.168.1.25": host({ mac: "00:1b:44:11:3a:b5" }) }, 1000);
  let registry = reconcileRegistry({}, scan1, 1000);
  const scan2 = buildInventory({ "192.168.1.99": host({ mac: "00:1b:44:11:3a:b5" }) }, 2000);
  registry = reconcileRegistry(registry, scan2, 2000);
  const keys = Object.keys(registry);
  assert.equal(keys.length, 1, "old and new address are ONE device");
  const record = registry[keys[0]!];
  assert.deepEqual(record.ips, ["192.168.1.25", "192.168.1.99"], "IP history updated");
  assert.equal(record.firstSeen, 1000);
  assert.equal(record.lastSeen, 2000);
});

test("reconcile preserves accumulated evidence instead of eroding it (issue #87)", () => {
  const key = "mac:00:1b:44:11:3a:b5";
  const registry: Record<string, DeviceRecord> = {
    [key]: {
      key,
      basis: "mac",
      confidence: "high",
      evidence: ["user confirmed via hostname 'living-room-tv'"],
      ips: ["192.168.1.25"],
      firstSeen: 1000,
      lastSeen: 1000,
      info: host({ mac: "00:1b:44:11:3a:b5" }),
    },
  };
  const scan = buildInventory({ "192.168.1.99": host({ mac: "00:1b:44:11:3a:b5" }) }, 2000);
  const after = reconcileRegistry(registry, scan, 2000);
  const rec = after[key]!;
  assert.ok(
    rec.evidence.includes("user confirmed via hostname 'living-room-tv'"),
    "previously accumulated evidence must survive the rescan",
  );
  assert.ok(
    rec.evidence.some((e) => e.startsWith("validated MAC")),
    "fresh scan evidence is appended, not replacing the old list",
  );
  // Re-reconciling the same observation is idempotent: no duplicate lines.
  const sameScan = buildInventory({ "192.168.1.99": host({ mac: "00:1b:44:11:3a:b5" }) }, 3000);
  const again = reconcileRegistry(after, sameScan, 3000);
  assert.equal(again[key]!.evidence.length, rec.evidence.length);
});

test("registry entries persist through save/load and keep annotations by key", () => {
  const scan = buildInventory({ "192.168.1.25": host({ mac: "00:1b:44:11:3a:b5" }) }, 1000);
  saveDeviceRegistry(reconcileRegistry(loadDeviceRegistry(), scan, 1000));
  saveDeviceAnnotation("mac:00:1b:44:11:3a:b5", { displayName: "Living-room TV", tags: ["media"] });
  // Rescan at a NEW address: the annotation must follow the same device.
  const rescan = buildInventory({ "192.168.1.77": host({ mac: "00:1b:44:11:3a:b5" }) }, 2000);
  const annotated = applyAnnotations(rescan, loadDeviceAnnotations());
  assert.equal(annotated.length, 1);
  assert.equal(annotated[0]!.annotation?.displayName, "Living-room TV");
  assert.equal(annotated[0]!.key, "mac:00:1b:44:11:3a:b5");
});

// ---- Annotations (manual overrides) ----

test("sanitizeAnnotation trims, caps sizes and drops empty or wrong-typed fields", () => {
  const cleaned = sanitizeAnnotation({
    displayName: "  Kitchen Pod  ",
    notes: "n".repeat(900),
    tags: ["  iot ", "", 42, "x".repeat(80)] as unknown as string[],
    owner: "   ",
    deviceType: 7 as unknown as string,
  });
  assert.equal(cleaned.displayName, "Kitchen Pod");
  assert.equal(cleaned.notes!.length, 500);
  assert.deepEqual(cleaned.tags, ["iot", "x".repeat(40)]);
  assert.equal(cleaned.owner, undefined);
  assert.equal(cleaned.deviceType, undefined);
});

test("saveDeviceAnnotation round-trips and supports per-field clearing", () => {
  saveDeviceAnnotation("ip:192.168.1.5", { displayName: "Router", location: "Hall" });
  assert.equal(loadDeviceAnnotations()["ip:192.168.1.5"]?.location, "Hall");
  saveDeviceAnnotation("ip:192.168.1.5", { displayName: "", location: undefined });
  const after = loadDeviceAnnotations()["ip:192.168.1.5"];
  assert.equal(after?.displayName, undefined, "explicit empty clears the field");
  assert.equal(after?.location, "Hall", "untouched fields survive");
  clearDeviceAnnotation("ip:192.168.1.5");
  assert.equal(loadDeviceAnnotations()["ip:192.168.1.5"], undefined);
});

test("an all-empty annotation removes the stored entry entirely", () => {
  saveDeviceAnnotation("ip:10.0.0.2", { displayName: "Temp" });
  saveDeviceAnnotation("ip:10.0.0.2", { displayName: "" });
  assert.equal(loadDeviceAnnotations()["ip:10.0.0.2"], undefined);
});

// ---- Snapshot migration ----

test("legacy host maps without MAC data migrate to IP-scoped records", () => {
  const legacy: Record<string, HostInfo> = {
    "192.168.1.2": { open_ports: [22], services: {} }, // pre-migration shape
    "192.168.1.3": host({ mac: "00:1b:44:11:3a:b5" }),
  };
  const registry = migrateHostMap(legacy, 500);
  assert.ok(registry["ip:192.168.1.2"], "MAC-less legacy entry migrates by IP");
  assert.ok(registry["mac:00:1b:44:11:3a:b5"], "MAC-bearing legacy entry keeps MAC identity");
  assert.equal(registry["ip:192.168.1.2"]!.confidence, "medium");
});

test("migrated registry merges cleanly with later scans", () => {
  const registry = migrateHostMap({ "192.168.1.2": host() }, 500);
  const next = buildInventory({ "192.168.1.2": host({ mac: "00:1b:44:11:3a:b5" }) }, 600);
  const merged = reconcileRegistry(registry, next, 600);
  // The MAC-less IP record and the new MAC record coexist safely; nothing
  // is silently merged on incomplete evidence.
  assert.equal(Object.keys(merged).length, 2);
});

test("records survive a storage round-trip intact", () => {
  const record: DeviceRecord = {
    key: "mac:00:1b:44:11:3a:b5",
    basis: "mac",
    confidence: "high",
    evidence: ["validated MAC 00:1b:44:11:3a:b5"],
    ips: ["192.168.1.25"],
    firstSeen: 100,
    lastSeen: 200,
    info: host({ mac: "00:1b:44:11:3a:b5" }),
  };
  saveDeviceRegistry({ [record.key]: record });
  const loaded = loadDeviceRegistry()[record.key]!;
  assert.deepEqual(loaded.ips, record.ips);
  assert.equal(loaded.firstSeen, 100);
  assert.equal(loaded.info.mac, "00:1b:44:11:3a:b5");
});