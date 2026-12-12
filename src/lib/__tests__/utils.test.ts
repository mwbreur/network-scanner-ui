// Regression tests for pure frontend helpers (issue #17).
// Runs under the built-in Node test runner with type stripping:
//   npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  formatDuration,
  getPortServiceName,
  getStatusColor,
  getStatusBadgeVariant,
  truncateBanner,
  parseSubnet,
  sameHostInfo,
} from "../utils";
import type { HostInfo } from "../../types";

test("formatDuration spans ms, seconds and minutes", () => {
  assert.equal(formatDuration(0), "0ms");
  assert.equal(formatDuration(999), "999ms");
  assert.equal(formatDuration(1000), "1.0s");
  assert.equal(formatDuration(59_500), "59.5s");
  assert.equal(formatDuration(60_000), "1m 0s");
  assert.equal(formatDuration(125_400), "2m 5s");
});

test("getPortServiceName maps known ports and falls back", () => {
  assert.equal(getPortServiceName(22), "SSH");
  assert.equal(getPortServiceName(443), "HTTPS");
  assert.equal(getPortServiceName(3389), "RDP");
  assert.equal(getPortServiceName(12345), "Port 12345");
});

test("status helpers map every classification", () => {
  assert.equal(getStatusColor("added"), "text-emerald-400");
  assert.equal(getStatusColor("removed"), "text-red-400");
  assert.equal(getStatusBadgeVariant("modified"), "secondary");
  assert.equal(getStatusBadgeVariant("removed"), "destructive");
  assert.equal(getStatusBadgeVariant("weird"), "outline");
});

test("truncateBanner keeps short banners intact and ellipsizes long ones", () => {
  assert.equal(truncateBanner("short"), "short");
  assert.equal(truncateBanner("short", 10), "short");
  const long = truncateBanner("a".repeat(200), 80);
  assert.equal(long.length, 80);
  assert.ok(long.endsWith("..."));
});

test("parseSubnet derives the /24 from an IPv4 address", () => {
  assert.equal(parseSubnet("192.168.1.42"), "192.168.1.0/24");
  assert.equal(parseSubnet("10.0.0.1"), "10.0.0.0/24");
  assert.equal(parseSubnet("not-an-ip"), "");
  assert.equal(parseSubnet("1.2.3"), "");
});

function host(overrides: Partial<HostInfo> = {}): HostInfo {
  return {
    open_ports: [80, 443],
    services: { "80": "nginx", "443": "nginx" },
    hostname: "host.lan",
    mac: "aa:bb:cc:dd:ee:ff",
    vendor: "Realtek Semiconductor",
    tls: { subject: "host.lan", not_before: 1_767_225_600, not_after: 1_798_761_600, days_remaining: 30 },
    latency_ms: 12,
    ...overrides,
  };
}

test("sameHostInfo ignores latency but notices identity changes", () => {
  assert.ok(sameHostInfo(host(), host())); // identical
  assert.ok(sameHostInfo(host(), host({ latency_ms: 999 }))); // latency excluded on purpose
  assert.ok(!sameHostInfo(host(), host({ hostname: "other.lan" }))); // #7: hostname diff
  assert.ok(!sameHostInfo(host(), host({ mac: "11:22:33:44:55:66" }))); // #7: MAC diff
  assert.ok(!sameHostInfo(host(), host({ vendor: "Apple" }))); // #7: vendor diff
  assert.ok(
    !sameHostInfo(host(), host({ tls: { subject: "other", not_before: 1_767_225_600, not_after: 1_798_761_600, days_remaining: 30 } })),
  ); // #7: TLS diff
  assert.ok(!sameHostInfo(host(), host({ tls: { subject: "host.lan", not_before: 1, not_after: 2, days_remaining: 30 } }))); // #7: reissued cert
  assert.ok(!sameHostInfo(host(), host({ services: { "80": "apache" } }))); // service set changed
  assert.ok(!sameHostInfo(host(), host({ open_ports: [80] }))); // port set changed
});
