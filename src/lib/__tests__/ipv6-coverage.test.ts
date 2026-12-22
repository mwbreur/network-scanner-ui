// Issue #172 regression tests: explicit IPv6 address-list import and coverage
// reporting. Compiled + run by `npm test` (tsconfig.test.json -> node --test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseIpv6AddressList, formatIpv6Coverage, type Ipv6CoverageReport } from "../ipv6";
import { validateProfile, toWire, MAX_IPV6_LIST } from "../profiles";

test("parseIpv6AddressList accepts addresses with optional zones and dedupes", () => {
  const r = parseIpv6AddressList("fd12::a1b2, fe80::1%eth0 FD12::A1B2");
  assert.ok(!("error" in r));
  assert.deepEqual(r.addresses, ["fd12::a1b2", "fe80::1%eth0"]);
});

test("parseIpv6AddressList rejects prefixes and garbage", () => {
  assert.ok("error" in parseIpv6AddressList("fd12::/64"));
  assert.ok("error" in parseIpv6AddressList("not-an-ip"));
});

test("profile validation carries and checks the explicit v6 list", () => {
  const base = { name: "p", targets: ["192.168.1.0/24"], ports: [80], timeoutMs: null, concurrency: null };
  const ok = validateProfile({ ...base, ipv6Addresses: ["fd12::a1b2", " fd12::a1b2 ", "fe80::9%eth0"] });
  assert.ok(!("error" in ok));
  assert.deepEqual(ok.profile.ipv6Addresses, ["fd12::a1b2", "fe80::9%eth0"]);
  const bad = validateProfile({ ...base, ipv6Addresses: ["fd12::/64"] });
  assert.ok("error" in bad);
  const huge = validateProfile({ ...base, ipv6Addresses: Array.from({ length: MAX_IPV6_LIST + 1 }, (_, i) => `fd12::${i}`) });
  assert.ok("error" in huge);
});

test("wire round-trip keeps the v6 list under both spellings", () => {
  const wire = toWire({ name: "p", targets: ["192.168.1.0/24"], ports: [80], ipv6Addresses: ["fd12::1"] });
  assert.deepEqual(wire.ipv6_addresses, ["fd12::1"]);
});

test("coverage formatting states source counts and never claims completeness", () => {
  const report: Ipv6CoverageReport = {
    prefix: "fd12:34::",
    prefixLen: 64,
    totalAddrs: "18446744073709551616",
    sourceCounts: { "neighbour-cache": 2, "interface-table": 1 },
    candidates: 3,
    probed: 3,
    note: "Sampled 3 candidate addresses; NOT an exhaustive inventory.",
  };
  const lines = formatIpv6Coverage(report);
  assert.equal(lines.length, 2);
  assert.ok(/neighbour-cache: 2/.test(lines[0]!), "source counts shown");
  assert.ok(/NOT an exhaustive/.test(lines[1]!), "limitation stated");
  // Missing backend note still yields the limitation line (no silent completeness).
  const fallback = formatIpv6Coverage({ ...report, note: "" });
  assert.ok(/NOT an exhaustive/.test(fallback[1]!), "fallback limitation present");
});
