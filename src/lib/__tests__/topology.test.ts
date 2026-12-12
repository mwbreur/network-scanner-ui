// Regression tests for the topology model (issue #10).
// Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import { subnetOf, subnetSortKey, inferRole, buildTopology, filterHosts } from "../topology";
import type { HostInfo, HostState } from "../../types";

const host = (ip: string, status: HostState["status"] = "unchanged", extra?: Partial<HostInfo>): HostState => ({
  ip,
  status,
  lastSeen: 0,
  info: { open_ports: [], services: {}, hostname: null, mac: null, tls: null, latency_ms: 1, vendor: null, ...extra },
});

test("subnetOf extracts /24 for IPv4 and returns null otherwise", () => {
  assert.equal(subnetOf("192.168.1.42"), "192.168.1.0/24");
  assert.equal(subnetOf("10.0.5.7"), "10.0.5.0/24");
  assert.equal(subnetOf("fe80::1"), null);
});

test("subnetSortKey orders subnets numerically", () => {
  assert.ok(subnetSortKey("192.168.1.0/24") < subnetSortKey("192.168.2.0/24"));
  assert.ok(subnetSortKey("10.0.0.0/24") < subnetSortKey("192.168.1.0/24"));
  assert.equal(subnetSortKey("garbage"), 0);
});

test("inferRole is conservative and evidence-based", () => {
  assert.equal(inferRole({ open_ports: [53, 67], services: {} }, "192.168.1.1"), "gateway");
  assert.equal(inferRole({ open_ports: [], services: {} }, "10.0.0.254"), "gateway");
  assert.equal(inferRole({ open_ports: [9100], services: {} }, "10.0.0.9"), "printer");
  assert.equal(inferRole({ open_ports: [2049], services: {} }, "10.0.0.10"), "nas");
  assert.equal(inferRole({ open_ports: [554], services: {} }, "10.0.0.11"), "camera");
  assert.equal(inferRole({ open_ports: [902], services: {} }, "10.0.0.12"), "hypervisor");
  assert.equal(inferRole({ open_ports: [22, 443], services: {} }, "10.0.0.13"), "server");
  assert.equal(inferRole({ open_ports: [3389], services: {} }, "10.0.0.14"), "workstation");
  assert.equal(inferRole({ open_ports: [8080], services: {} }, "10.0.0.15"), "device");
  assert.equal(inferRole({ open_ports: [], services: {}, hostname: "office-printer" }, "10.0.0.16"), "printer");
});

test("buildTopology groups by subnet, sorts deterministically and places nodes", () => {
  const hosts = [
    host("192.168.2.5"), host("192.168.1.10", "added"), host("192.168.1.2"),
    host("fe80::1"), host("192.168.1.3"),
  ];
  const a = buildTopology(hosts, "192.168.1.1");
  const b = buildTopology(hosts, "192.168.1.1");
  // Deterministic: identical input yields identical layout.
  assert.deepEqual(a, b);
  assert.equal(a.subnets.length, 3);
  assert.equal(a.subnets[0].label, "192.168.1.0/24"); // lowest sort key first
  assert.equal(a.subnets[1].label, "192.168.2.0/24");
  assert.equal(a.subnets[2].label, "IPv6");           // non-v4 bucket last
  // Hosts sorted by IP inside the group (numeric-aware).
  assert.deepEqual(a.subnets[0].nodes.map(n => n.ip), ["192.168.1.2", "192.168.1.3", "192.168.1.10"]);
  // Statuses carried through for change highlighting.
  assert.equal(a.subnets[0].nodes.find(n => n.ip === "192.168.1.10")?.status, "added");
  assert.equal(a.scanner?.ip, "192.168.1.1");
  // Positions are finite numbers and unique within a group.
  const xs = a.subnets[0].nodes.map(n => `${n.x},${n.y}`);
  assert.equal(new Set(xs).size, xs.length);
});

test("buildTopology scales to 500 hosts without collapsing rows", () => {
  const hosts = Array.from({ length: 500 }, (_, i) => host(`192.168.1.${(i % 254) + 1}`));
  const layout = buildTopology(hosts);
  assert.equal(layout.subnets[0].nodes.length, 500);
  assert.ok(layout.subnets[0].height > 96 * 6, "many rows expected"); // 500/8 per row
});

test("filterHosts matches ip/hostname/vendor and statuses", () => {
  const hosts = [
    host("192.168.1.5", "added", { hostname: "NAS-Box", vendor: "Synology" }),
    host("192.168.1.6", "unchanged", { hostname: "printer-office" }),
    host("192.168.1.7", "removed"),
  ];
  assert.equal(filterHosts(hosts, { query: "synology" }).length, 1);
  assert.equal(filterHosts(hosts, { query: "192.168.1.6" }).length, 1);
  assert.equal(filterHosts(hosts, { statuses: ["added", "removed"] }).length, 2);
  assert.equal(filterHosts(hosts, {}).length, 3);
  assert.equal(filterHosts(hosts, { query: "nothing-matches" }).length, 0);
});
