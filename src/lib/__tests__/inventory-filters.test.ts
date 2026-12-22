// Regression tests for the admin-grade device table support (issue #170):
// built-in predicates, AND/OR view composition, search, sorting, saved-view
// sanitisation/migration + export/import, bulk selection edge cases and
// guarded localStorage persistence.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { HostState } from "../../types";
import {
  matchesPredicate, matchesSearch, matchesView, applyInventoryFilters, sortHosts,
  sanitizeViews, sanitizeColumnOrder, sanitizeTablePrefs, makeView,
  exportViewsJson, parseImportedViews, selectHostsById, bulkRescanTargets,
  loadSavedViews, saveSavedViews, loadTablePrefs, saveTablePrefs,
  MGMT_PORTS, TLS_EXPIRY_DAYS, DEFAULT_COLUMNS,
} from "../inventory-filters";

const host = (ip: string, over: Partial<HostState["info"]> = {}, status: HostState["status"] = "unchanged"): HostState => ({
  ip, status, lastSeen: 1700000000000,
  info: { open_ports: [], services: {}, ...over },
});

test("built-in predicates match their intended classes", () => {
  assert.ok(matchesPredicate("new-devices", host("10.0.0.5", {}, "added")));
  assert.ok(!matchesPredicate("new-devices", host("10.0.0.5", {}, "unchanged")));
  assert.ok(matchesPredicate("offline", host("10.0.0.5", {}, "removed")));
  assert.ok(matchesPredicate("windows", host("10.0.0.6", { hostname: "WS-01", vendor: "Microsoft" })));
  assert.ok(!matchesPredicate("windows", host("10.0.0.7", { hostname: "raspberrypi" })));
  assert.ok(matchesPredicate("printers", host("10.0.0.8", { open_ports: [9100] })));
  assert.ok(matchesPredicate("printers", host("10.0.0.9", { hostname: "HP-Printer" })));
  assert.ok(matchesPredicate("cameras", host("10.0.0.10", { open_ports: [554] })));
  assert.ok(matchesPredicate("exposed-mgmt-ports", host("10.0.0.11", { open_ports: [22, 80] })));
  assert.ok(!matchesPredicate("exposed-mgmt-ports", host("10.0.0.12", { open_ports: [80, 443] })));
  assert.ok(matchesPredicate("exposed-mgmt-ports", host("10.0.0.13", { open_ports: [...MGMT_PORTS.slice(3)] })));
  const tls = (days: number) => ({ subject: "x", not_before: 0, not_after: days * 86400, days_remaining: days });
  assert.ok(matchesPredicate("expiring-tls", host("10.0.0.14", { tls: tls(TLS_EXPIRY_DAYS) })));
  assert.ok(!matchesPredicate("expiring-tls", host("10.0.0.15", { tls: tls(TLS_EXPIRY_DAYS + 1) })));
  assert.ok(!matchesPredicate("expiring-tls", host("10.0.0.16")));
});

test("search matches across fields and requires every term (AND)", () => {
  const h = host("10.0.0.21", { hostname: "web-server", vendor: "Dell", open_ports: [443] });
  assert.ok(matchesSearch(h, "dell"));
  assert.ok(matchesSearch(h, "10.0.0.21 443"));
  assert.ok(!matchesSearch(h, "dell 8080"));
  assert.ok(matchesSearch(h, "")); // empty query matches all
});

test("saved views compose with AND/OR semantics and combine across views", () => {
  const hosts = [
    host("10.0.0.30", { open_ports: [22] }, "added"),
    host("10.0.0.31", { hostname: "printer-1", open_ports: [9100] }),
    host("10.0.0.32", {}, "removed"),
  ];
  const orView = makeView("either", "or", ["new-devices", "printers"]);
  assert.deepEqual(applyInventoryFilters(hosts, "", [orView]).map((h) => h.ip), ["10.0.0.30", "10.0.0.31"]);
  const andView = makeView("both", "and", ["new-devices", "exposed-mgmt-ports"]);
  assert.deepEqual(applyInventoryFilters(hosts, "", [andView]).map((h) => h.ip), ["10.0.0.30"]);
  // Two views combine with AND between them; search applies first.
  const combined = applyInventoryFilters(hosts, "printer", [makeView("v1", "or", ["printers"])]);
  assert.deepEqual(combined.map((h) => h.ip), ["10.0.0.31"]);
  // An empty view list = search only.
  assert.equal(applyInventoryFilters(hosts, "", []).length, 3);
  // Per-view TLS threshold override narrows the expiring-tls predicate.
  const tlsHost = host("10.0.0.50", { tls: { subject: "", not_before: 0, not_after: 0, days_remaining: 20 } });
  assert.ok(!matchesView(tlsHost, makeView("strict", "and", ["expiring-tls"], 14)));
  assert.ok(matchesView(tlsHost, makeView("loose", "and", ["expiring-tls"], 30)));
});

test("sorting orders ip numerically and handles null tls/latency", () => {
  const hosts = [host("10.0.0.9"), host("10.0.0.10"), host("10.0.0.2")];
  assert.deepEqual(sortHosts(hosts, "ip", "asc").map((h) => h.ip), ["10.0.0.2", "10.0.0.9", "10.0.0.10"]);
  assert.deepEqual(sortHosts(hosts, "ip", "desc").map((h) => h.ip).slice(0, 1), ["10.0.0.10"]);
  const tlsHosts = [host("a", { tls: { subject: "", not_before: 0, not_after: 0, days_remaining: 5 } }), host("b")];
  assert.equal(sortHosts(tlsHosts, "tls", "asc")[0].ip, "a"); // known expiry first, null last
  assert.equal(sortHosts(tlsHosts, "tls", "desc")[0].ip, "b"); // largest expiry first descending
});

test("sanitizeViews migrates junk and legacy entries without crashing", () => {
  const legacy = [
    { id: "v1", name: "Printers", predicates: ["printers"] },
    { id: "v2", name: "Old label view", predicates: ["some-old-label", "printers", "printers"] }, // unknown dropped, dupes deduped
    { name: "" },                     // nameless -> dropped
    { name: "printers", predicates: [] }, // duplicate name (case-insensitive) -> dropped
    42, null,                         // garbage -> dropped
  ];
  const views = sanitizeViews(legacy);
  assert.equal(views.length, 2);
  assert.deepEqual(views[1].predicates, ["printers"]);
  assert.equal(sanitizeViews("not an array").length, 0);
});

test("view export/import round-trips and skips name clashes", () => {
  const views = [makeView("Cameras", "or", ["cameras"])];
  const json = exportViewsJson(views);
  const existing = [makeView("Cameras", "and", ["new-devices"]), makeView("Offline", "or", ["offline"])];
  const report = parseImportedViews(json, existing);
  assert.equal(report.imported, 0); // name clash skipped
  assert.equal(report.skipped, 1);
  const report2 = parseImportedViews(json, [existing[1]]);
  assert.equal(report2.imported, 1);
  assert.equal(parseImportedViews("{broken", []).imported, 0);
});

test("bulk selection edge cases: empty, unknown and duplicate ids", () => {
  const hosts = [host("10.0.0.40"), host("fe80::1"), host("10.0.0.41")];
  assert.deepEqual(selectHostsById(hosts, []), []);
  assert.deepEqual(selectHostsById(hosts, ["nope", "10.0.0.40", "10.0.0.40"]).map((h) => h.ip), ["10.0.0.40"]);
  // v6 excluded from rescan targets; IPv4 deduped.
  assert.deepEqual(bulkRescanTargets(hosts, ["10.0.0.40", "fe80::1", "10.0.0.40"]), ["10.0.0.40"]);
});

test("column order and prefs sanitise to safe defaults", () => {
  assert.deepEqual(sanitizeColumnOrder(["ip", "ip", "bogus"]), ["ip"]);
  assert.deepEqual(sanitizeColumnOrder(null), DEFAULT_COLUMNS);
  assert.deepEqual(sanitizeTablePrefs({ columns: ["hostname"], density: "cozy" }),
    { columns: ["hostname"], density: "cozy" });
  assert.equal(sanitizeTablePrefs({ density: "weird" }).density, "compact");
});

test("guarded localStorage persistence falls back gracefully", () => {
  // Simulated storage (shim ambient declares window as any).
  const store = new Map<string, string>();
  (globalThis as any).window = { localStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => { store.set(k, v); } } };
  try {
    saveSavedViews([makeView("Risky", "or", ["printers"]), { id: "x", name: "", mode: "and", predicates: [] } as never]);
    const loaded = loadSavedViews();
    assert.equal(loaded.length, 1); // the nameless entry is dropped by sanitisation
    saveTablePrefs({ columns: ["ip", "status"], density: "cozy" });
    assert.deepEqual(loadTablePrefs(), { columns: ["ip", "status"], density: "cozy" });
  } finally {
    delete (globalThis as any).window;
  }
  // No window at all (pure Node test run): fallbacks, never throws.
  assert.equal(loadSavedViews().length, 0);
  assert.deepEqual(loadTablePrefs(), { columns: DEFAULT_COLUMNS, density: "compact" });
});