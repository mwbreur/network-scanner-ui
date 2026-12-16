// Regression tests for the multicast discovery merge (issue #46).
// Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeDiscoveredDevices } from "../discovery-merge";
import type { DiscoveredDevice, HostInfo } from "../../types";

const mdns = (ip: string, hostname?: string): DiscoveredDevice => ({
  ip, source: "mdns", hostname: hostname ?? null, mac: null, vendor: null, detail: null,
});
const ssdp = (ip: string, detail?: string): DiscoveredDevice => ({
  ip, source: "ssdp", hostname: null, mac: null, vendor: null, detail: detail ?? null,
});

test("creates presence-only entries for devices the TCP scan never saw", () => {
  const hosts: Record<string, HostInfo> = {};
  mergeDiscoveredDevices([mdns("10.0.0.50", "printer")], hosts);
  assert.deepEqual(hosts["10.0.0.50"], {
    open_ports: [], services: {}, hostname: "printer", mac: null, vendor: null,
  });
});

test("fills identity blanks on scanned hosts without claiming ports", () => {
  const hosts: Record<string, HostInfo> = {
    "10.0.0.8": { open_ports: [22], services: { ssh: "OpenSSH 9.6" }, hostname: null, mac: null, vendor: null },
  };
  mergeDiscoveredDevices([mdns("10.0.0.8", "devbox")], hosts);
  assert.equal(hosts["10.0.0.8"].hostname, "devbox");
  assert.deepEqual(hosts["10.0.0.8"].open_ports, [22]); // never claimed by discovery
});

test("never overwrites existing scan evidence", () => {
  const hosts: Record<string, HostInfo> = {
    "10.0.0.3": { open_ports: [443], services: {}, hostname: "router.lan", mac: "aa:bb:cc:dd:ee:ff", vendor: "Ubiquiti" },
  };
  mergeDiscoveredDevices([mdns("10.0.0.3", "some-other-name")], hosts);
  assert.equal(hosts["10.0.0.3"].hostname, "router.lan");
  assert.equal(hosts["10.0.0.3"].mac, "aa:bb:cc:dd:ee:ff");
  assert.equal(hosts["10.0.0.3"].vendor, "Ubiquiti");
});

test("still records devices that advertise no identity fields", () => {
  const hosts: Record<string, HostInfo> = {};
  mergeDiscoveredDevices([ssdp("10.0.0.9")], hosts);
  assert.deepEqual(hosts["10.0.0.9"], { open_ports: [], services: {}, hostname: null, mac: null, vendor: null });
});

test("is idempotent when the same device is reported twice", () => {
  const hosts = mergeDiscoveredDevices([mdns("10.0.0.50", "printer"), mdns("10.0.0.50", "printer")], {});
  assert.deepEqual(Object.keys(hosts), ["10.0.0.50"]);
});