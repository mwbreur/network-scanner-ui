// Regression tests for device identity management (issue #54).
// Covers: merge/split semantics, audit trail bounding, supporting evidence
// beyond MAC, strict export/import validation and persistence round-trips.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  mergeDevices,
  splitDevice,
  supportingEvidenceLines,
  enrichEvidence,
  buildIdentityExport,
  parseIdentityImport,
  loadAuditLog,
  appendAudit,
  clearAuditLog,
  managedMerge,
  managedSplit,
  exportIdentityBundle,
  importIdentityBundle,
  IDENTITY_EXPORT_VERSION,
} from "../device-management";
import type { DeviceRecord } from "../device-identity";
import type { HostInfo } from "../../types";

// Minimal window.localStorage stand-in (same pattern as device-identity.test).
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
  ...extra,
});

const record = (key: string, extra?: Partial<DeviceRecord>): DeviceRecord => ({
  key,
  basis: key.startsWith("mac:") ? "mac" : "ip",
  confidence: key.startsWith("mac:") ? "high" : "medium",
  evidence: [`seeded ${key}`],
  // Derive the seed address from the ip-scoped key so split/export fixtures
  // reference an address the record actually holds.
  ips: key.startsWith("ip:") ? [key.slice(3)] : ["192.168.1.10"],
  firstSeen: 1000,
  lastSeen: 2000,
  info: host(),
  ...extra,
});

// ---- Merge ------------------------------------------------------------------

test("merge folds a second-address IP record into a MAC-keyed survivor", () => {
  const registry: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { ips: ["192.168.1.50"] }),
    "ip:192.168.1.50": record("ip:192.168.1.50"),
  };
  const result = mergeDevices(registry, "mac:00:1b:44:11:3a:b5", "ip:192.168.1.50", 3000);
  assert.equal(result.ok, true);
  assert.equal(Object.keys(result.registry).length, 1);
  const merged = result.registry["mac:00:1b:44:11:3a:b5"];
  assert.deepEqual([...merged.ips].sort(), ["192.168.1.50"], "both records had seen only .50 - dedup keeps one entry");
  assert.equal(merged.firstSeen, 1000, "survivor keeps earliest firstSeen");
  assert.equal(merged.lastSeen, 3000);
  assert.equal(merged.basis, "mac");
  assert.ok(merged.evidence.includes("detached") === false && merged.evidence.length >= 2);
});

test("merge dedupes overlapping IPs and evidence lines", () => {
  const registry: Record<string, DeviceRecord> = {
    "ip:10.0.0.1": record("ip:10.0.0.1", { ips: ["10.0.0.1", "10.0.0.2"] }),
    "ip:10.0.0.2": record("ip:10.0.0.2", { ips: ["10.0.0.2"], evidence: ["seeded ip:10.0.0.2"] }),
  };
  const result = mergeDevices(registry, "ip:10.0.0.1", "ip:10.0.0.2", 5000);
  assert.equal(result.ok, true);
  assert.deepEqual(result.registry["ip:10.0.0.1"].ips, ["10.0.0.1", "10.0.0.2"]);
  assert.equal(result.registry["ip:10.0.0.1"].evidence.filter((e) => e === "seeded ip:10.0.0.2").length, 1);
});

test("merge keeps the annotation only when the target has none", () => {
  const registry: Record<string, DeviceRecord> = {
    "ip:10.0.0.1": record("ip:10.0.0.1", { annotation: { displayName: "printer" } }),
    "ip:10.0.0.2": record("ip:10.0.0.2", { annotation: { displayName: "old alias" } }),
  };
  const keptOwn = mergeDevices(registry, "ip:10.0.0.1", "ip:10.0.0.2", 6000);
  assert.equal(keptOwn.registry["ip:10.0.0.1"].annotation?.displayName, "printer");
  const emptyTarget = mergeDevices(
    { "ip:10.0.0.1": record("ip:10.0.0.1"), "ip:10.0.0.2": record("ip:10.0.0.2", { annotation: { owner: "lab" } }) },
    "ip:10.0.0.1", "ip:10.0.0.2", 6000,
  );
  assert.equal(emptyTarget.registry["ip:10.0.0.1"].annotation?.owner, "lab");
});

test("merge refuses unknown keys and self-merges", () => {
  const registry: Record<string, DeviceRecord> = { "ip:10.0.0.1": record("ip:10.0.0.1") };
  const missing = mergeDevices(registry, "ip:10.0.0.1", "ip:10.0.0.9", 7000);
  assert.equal(missing.ok, false);
  assert.ok(String(missing.error).includes("unknown"), String(missing.error));
  const self = mergeDevices(registry, "ip:10.0.0.1", "ip:10.0.0.1", 7000);
  assert.equal(self.ok, false);
  assert.ok(String(self.error).includes("itself"), String(self.error));
});

test("merge prefers the observation carrying more identity signal", () => {
  const registry: Record<string, DeviceRecord> = {
    "ip:10.0.0.1": record("ip:10.0.0.1", { info: host({ mac: "aa:bb:cc:dd:ee:ff" }) }),
    "ip:10.0.0.2": record("ip:10.0.0.2", { info: host({ open_ports: [], services: {} }) }),
  };
  const result = mergeDevices(registry, "ip:10.0.0.1", "ip:10.0.0.2", 8000);
  assert.equal(result.registry["ip:10.0.0.1"].info.mac, "aa:bb:cc:dd:ee:ff");
});

// ---- Split -------------------------------------------------------------------

test("split detaches one address into an IP-scoped fragment with low confidence", () => {
  const registry: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { ips: ["192.168.1.10", "192.168.1.11"] }),
  };
  const result = splitDevice(registry, "mac:00:1b:44:11:3a:b5", ["192.168.1.11"], 9000);
  assert.equal(result.ok, true);
  assert.deepEqual(result.registry["mac:00:1b:44:11:3a:b5"].ips, ["192.168.1.10"]);
  const frag = result.registry["ip:192.168.1.11"];
  assert.equal(frag.basis, "ip");
  assert.equal(frag.confidence, "low", "MAC-derived fragment downgrades to low confidence");
  assert.ok(frag.evidence.some((e) => e.includes("manual split")));
});

test("split moves onto an existing ip record instead of duplicating", () => {
  const registry: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { ips: ["10.0.0.1", "10.0.0.2"] }),
    "ip:10.0.0.2": record("ip:10.0.0.2", { evidence: ["pre-existing"] }),
  };
  const result = splitDevice(registry, "mac:00:1b:44:11:3a:b5", ["10.0.0.2"], 9500);
  assert.equal(result.ok, true);
  assert.equal(Object.keys(result.registry).length, 2, "no duplicate ip record created");
  assert.deepEqual(result.registry["ip:10.0.0.2"].ips, ["10.0.0.2"]);
});

test("split refuses unlisted addresses and emptying the record", () => {
  const registry: Record<string, DeviceRecord> = { "ip:10.0.0.1": record("ip:10.0.0.1") };
  const unlisted = splitDevice(registry, "ip:10.0.0.1", ["10.0.0.9"], 10000);
  assert.equal(unlisted.ok, false);
  assert.ok(String(unlisted.error).includes("no listed addresses"), String(unlisted.error));
  const all = splitDevice(registry, "ip:10.0.0.1", ["10.0.0.1"], 10000);
  assert.equal(all.ok, false);
  assert.ok(String(all.error).includes("empty"), String(all.error));
  const missing = splitDevice(registry, "ip:10.0.0.77", ["10.0.0.77"], 10000);
  assert.equal(missing.ok, false);
});

// ---- Supporting evidence beyond MAC ------------------------------------------

test("supporting evidence covers hostname, vendor, ports and banners", () => {
  const lines = supportingEvidenceLines(host({
    hostname: "living-room-tv.local",
    vendor: "Samsung",
    open_ports: [22, 80, 443],
    services: { "22": "OpenSSH 9.2", "80": "  nginx/1.25 \n banner  " },
  }));
  assert.ok(lines.includes('hostname "living-room-tv.local" observed'));
  assert.ok(lines.includes('OUI vendor "Samsung"'));
  assert.ok(lines.includes("open TCP ports: 22, 80, 443"));
  assert.ok(lines.includes("service fingerprint 22: OpenSSH 9.2"));
  assert.ok(lines.some((l) => l === "service fingerprint 80: nginx/1.25 banner"));
});

test("enrichEvidence appends newest-first, dedupes and caps at 8 lines", () => {
  let registry: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { evidence: ["validated MAC 00:1b:44:11:3a:b5"] }),
  };
  registry = enrichEvidence(registry, "mac:00:1b:44:11:3a:b5", host({ hostname: "tv", open_ports: [80] }));
  assert.equal(registry["mac:00:1b:44:11:3a:b5"].evidence[0], 'hostname "tv" observed');
  // Same info again: no-op (everything already present).
  const again = enrichEvidence(registry, "mac:00:1b:44:11:3a:b5", host({ hostname: "tv", open_ports: [80] }));
  assert.equal(again, registry);
  // Cap: many distinct sources never exceed 8 lines.
  let many = registry;
  for (let i = 0; i < 12; i++) {
    many = enrichEvidence(many, "mac:00:1b:44:11:3a:b5", host({ hostname: `h${i}`, open_ports: [1000 + i] }));
  }
  assert.equal(many["mac:00:1b:44:11:3a:b5"].evidence.length, 8);
  assert.equal(enrichEvidence(registry, "missing:key", host()), registry);
});

// ---- Export / import ---------------------------------------------------------

test("export is versioned and deep-copies so later mutations do not leak", () => {
  const registry: Record<string, DeviceRecord> = { "ip:10.0.0.1": record("ip:10.0.0.1") };
  const bundle = buildIdentityExport(registry, { "ip:10.0.0.1": { displayName: "router" } }, 11000);
  assert.equal(bundle.version, IDENTITY_EXPORT_VERSION);
  assert.equal(bundle.exportedAt, 11000);
  registry["ip:10.0.0.1"].ips.push("10.0.0.2");
  assert.deepEqual(bundle.registry["ip:10.0.0.1"].ips, ["10.0.0.1"]);
});

test("import validates strictly: bad version, bad shapes and poisoned entries are skipped", () => {
  const good: Record<string, DeviceRecord> = {
    "ip:10.0.0.1": record("ip:10.0.0.1", { annotation: undefined }),
  };
  const payload = {
    version: IDENTITY_EXPORT_VERSION,
    exportedAt: 12000,
    registry: {
      "ip:10.0.0.1": good["ip:10.0.0.1"],
      "mac:02:aa:bb:cc:dd:ee": record("mac:02:aa:bb:cc:dd:ee"),   // randomized MAC -> refused
      "mac:001b.4411.3ab5": record("mac:001b.4411.3ab5", {         // dot-format key is not colon-normalized -> refused
        key: "mac:001b.4411.3ab5",
        evidence: ["dot format"],
      }),
      "ip:999.1.1.1": record("ip:999.1.1.1"),                       // bad IP octet -> refused
      "ip:10.0.0.2": { ...record("ip:10.0.0.2"), info: { open_ports: ["x"], services: {} } }, // port type poison -> refused
      "ip:10.0.0.3": { ...record("ip:10.0.0.3", { evidence: ["ok"] }), basis: "weird" },     // bad basis -> refused
    },
    annotations: { "ip:10.0.0.1": { displayName: "gateway", tags: ["core"], notes: "x".repeat(900) } },
  };
  const report = parseIdentityImport(payload, {});
  assert.equal(report.ok, true);
  // Dotted MAC keys normalize to the canonical colon form before storage
  // (issue #86) instead of importing under their raw spelling.
  assert.equal(report.importedRecords, 2);
  assert.equal(report.skippedRecords, 4);
  assert.equal(report.importedAnnotations, 1);
  assert.equal(report.registry["ip:10.0.0.1"].ips[0], "10.0.0.1");
  assert.ok(report.registry["mac:00:1b:44:11:3a:b5"], "dotted key stored in canonical form");
  assert.equal(report.registry["mac:001b.4411.3ab5"], undefined, "no raw-key duplicate");
  assert.equal(report.registry["mac:00:1b:44:11:3a:b5"].evidence[0], "dot format");
  const ann = report.annotations["ip:10.0.0.1"];
  assert.equal(ann.displayName, "gateway");
  assert.equal(String(ann.notes).length, 500, "notes capped by sanitizeAnnotation");

  const wrongVersion = parseIdentityImport({ ...payload, version: 7 }, {});
  assert.equal(wrongVersion.ok, false);
  assert.ok(String(wrongVersion.error).includes("version"), String(wrongVersion.error));
  assert.equal(parseIdentityImport(null, {}).ok, false);
  assert.equal(parseIdentityImport({ version: 1 }, {}).ok, false);
});

test("import merges MAC variants onto one canonical entry instead of duplicating", () => {
  const existing = record("mac:00:1b:44:11:3a:b5", { evidence: ["existing"] });
  const payload = {
    version: IDENTITY_EXPORT_VERSION,
    exportedAt: 12000,
    registry: {
      // Case- and separator-varied spelling of the SAME mac; inner key matches
      // the raw export spelling, which the alias path accepts.
      "mac:001B.4411.3AB5": { ...record("mac:001B.4411.3AB5"), key: "mac:001B.4411.3AB5", evidence: ["variant"] },
    },
    annotations: {},
  };
  const report = parseIdentityImport(payload, { "mac:00:1b:44:11:3a:b5": existing });
  assert.equal(report.ok, true);
  const macKeys = Object.keys(report.registry).filter((k) => k.startsWith("mac:"));
  assert.equal(macKeys.length, 1, "no duplicate MAC entry created");
  assert.equal(macKeys[0], "mac:00:1b:44:11:3a:b5");
  assert.equal(report.registry[macKeys[0]].evidence[0], "variant");
});
test("import replaces same-key records but preserves untouched current ones", () => {
  const current: Record<string, DeviceRecord> = { "ip:10.0.0.9": record("ip:10.0.0.9", { ips: ["10.0.0.9", "10.0.0.8"] }) };
  const imported = record("ip:10.0.0.9", { ips: ["10.0.0.9"], evidence: ["from file"] });
  const report = parseIdentityImport(
    { version: IDENTITY_EXPORT_VERSION, registry: { "ip:10.0.0.9": imported }, annotations: {} },
    current,
  );
  assert.equal(report.ok, true);
  assert.deepEqual(report.registry["ip:10.0.0.9"].ips, ["10.0.0.9"], "file entry replaces same-key record");
  assert.ok(report.registry["ip:10.0.0.9"].evidence.includes("from file"));
  assert.ok("ip:10.0.0.9" in report.registry && Object.keys(report.registry).length === 1);
});

// ---- Audit log ---------------------------------------------------------------

test("audit log appends bounded entries and survives restarts via storage", () => {
  assert.deepEqual(loadAuditLog(), []);
  appendAudit(1000, "merge", ["a", "b"], "merged b into a");
  appendAudit(2000, "split", ["c"], "split x off c");
  const log = loadAuditLog();
  assert.equal(log.length, 2);
  assert.equal(log[0].action, "merge");
  assert.equal(log[1].at, 2000);
  for (let i = 0; i < 250; i++) appendAudit(3000 + i, "import", [], `entry ${i}`);
  assert.equal(loadAuditLog().length, 200, "audit trail is capped at 200 entries");
  clearAuditLog();
  assert.deepEqual(loadAuditLog(), []);
});

// ---- Persisted management actions ---------------------------------------------

test("managedMerge persists and audits; failures never touch storage", () => {
  // Seed a registry through storage directly.
  const seed: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { ips: ["10.0.0.1"] }),
    "ip:10.0.0.2": record("ip:10.0.0.2", { ips: ["10.0.0.2"] }),
  };
  (globalThis as any).window.localStorage.setItem("nsr-device-registry", JSON.stringify(seed));

  const fail = managedMerge("ip:10.0.0.2", "missing", 4000);
  assert.equal(fail.ok, false);
  const stored = JSON.parse((globalThis as any).window.localStorage.getItem("nsr-device-registry"));
  assert.ok("missing" in stored === false && Object.keys(stored).length === 2, "failed merge leaves registry untouched");
  assert.deepEqual(loadAuditLog(), []);

  const ok = managedMerge("mac:00:1b:44:11:3a:b5", "ip:10.0.0.2", 4000);
  assert.equal(ok.ok, true);
  const after = JSON.parse((globalThis as any).window.localStorage.getItem("nsr-device-registry"));
  assert.deepEqual([...after["mac:00:1b:44:11:3a:b5"].ips].sort(), ["10.0.0.1", "10.0.0.2"]);
  const log = loadAuditLog();
  assert.equal(log.length, 1);
  assert.equal(log[0].action, "merge");
  assert.deepEqual(log[0].keys, ["mac:00:1b:44:11:3a:b5", "ip:10.0.0.2"]);
});

test("managedSplit refuses empty splits, then audits; export/import round-trips through storage", () => {
  const seed: Record<string, DeviceRecord> = {
    "mac:00:1b:44:11:3a:b5": record("mac:00:1b:44:11:3a:b5", { ips: ["10.0.0.1", "10.0.0.2"] }),
  };
  (globalThis as any).window.localStorage.setItem("nsr-device-registry", JSON.stringify(seed));
  (globalThis as any).window.localStorage.setItem("nsr-device-annotations", JSON.stringify({ "mac:00:1b:44:11:3a:b5": { displayName: "server" } }));

  const refused = managedSplit("mac:00:1b:44:11:3a:b5", [], 5000); // no addresses selected
  assert.equal(refused.ok, false);
  assert.deepEqual(loadAuditLog(), [], "refusals are never audited");

  // Legit split: detach .2 from the MAC record -> low-confidence ip fragment.
  const okSplit = managedSplit("mac:00:1b:44:11:3a:b5", ["10.0.0.2"], 5000);
  assert.equal(okSplit.ok, true);
  const auditAfterSplit = loadAuditLog();
  assert.equal(auditAfterSplit[auditAfterSplit.length - 1]?.action, "split");

  const bundle = exportIdentityBundle(6000);
  assert.equal(bundle.version, IDENTITY_EXPORT_VERSION);
  assert.equal(bundle.annotations["mac:00:1b:44:11:3a:b5"]?.displayName, "server");

  // Wipe storage, then re-import the bundle: everything comes back.
  (globalThis as any).window.localStorage.removeItem("nsr-device-registry");
  (globalThis as any).window.localStorage.removeItem("nsr-device-annotations");
  const report = importIdentityBundle(JSON.parse(JSON.stringify(bundle)), 7000);
  assert.equal(report.ok, true);
  assert.equal(report.importedRecords, 2, "mac record + detached ip:10.0.0.2 fragment");
  const restored = JSON.parse((globalThis as any).window.localStorage.getItem("nsr-device-registry"));
  assert.ok("mac:00:1b:44:11:3a:b5" in restored && "ip:10.0.0.2" in restored);
  const restoredAnn = JSON.parse((globalThis as any).window.localStorage.getItem("nsr-device-annotations"));
  assert.equal(restoredAnn["mac:00:1b:44:11:3a:b5"].displayName, "server");
  const auditAfterImport = loadAuditLog();
  assert.equal(auditAfterImport[auditAfterImport.length - 1]?.action, "import");
});