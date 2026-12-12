// Regression tests for the IPv6 helpers (issue #14).
// Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import { isValidIpv6Address, validateIpv6Prefix, parseIpv6PrefixList, mergeHostMaps } from "../ipv6";

test("isValidIpv6Address accepts full and compressed forms", () => {
  assert.ok(isValidIpv6Address("2001:0db8:85a3:0000:0000:8a2e:0370:7334"));
  assert.ok(isValidIpv6Address("2001:db8:85a3::8a2e:370:7334"));
  assert.ok(isValidIpv6Address("::"));
  assert.ok(isValidIpv6Address("::1"));
  assert.ok(isValidIpv6Address("fe80::"));
  assert.ok(isValidIpv6Address("fd29:ab3c:9e11::"));
  assert.ok(isValidIpv6Address("fe80::a2c3:45d6:78e9:f10%eth0")); // zone id allowed
});

test("isValidIpv6Address rejects malformed addresses", () => {
  assert.ok(!isValidIpv6Address(""));
  assert.ok(!isValidIpv6Address("192.168.1.1")); // bare IPv4 is not v6
  assert.ok(!isValidIpv6Address("2001:db8:85a3::8a2e:0370:7334:extra:more")); // >8 groups via ::
  assert.ok(!isValidIpv6Address("2001:db8:::1")); // triple colon
  assert.ok(!isValidIpv6Address("2001:db8::1::2")); // two :: compressions
  assert.ok(!isValidIpv6Address("2001:gg8::1")); // non-hex group
  assert.ok(!isValidIpv6Address("2001:12345::1")); // group too long
  assert.ok(!isValidIpv6Address("2001:db8:85a3:0:0:8a2e:370")); // only 7 groups, no ::
  assert.ok(!isValidIpv6Address("%eth0")); // zone without address
});

test("validateIpv6Prefix accepts valid CIDR prefixes and empty input", () => {
  assert.equal(validateIpv6Prefix(""), null); // empty = unset
  assert.equal(validateIpv6Prefix("fd00:1234:5678::/64"), null);
  assert.equal(validateIpv6Prefix("2001:db8::/32"), null);
  assert.equal(validateIpv6Prefix("fe80::/10"), null);
  assert.equal(validateIpv6Prefix("  fd00::/64 "), null); // whitespace tolerated
});

test("validateIpv6Prefix rejects malformed prefixes with useful messages", () => {
  const expectMsg = (input: string, fragment: string) => {
    const msg = validateIpv6Prefix(input);
    assert.ok(msg !== null, `expected error for ${input}`);
    assert.ok(msg!.includes(fragment), `expected '${fragment}' in '${msg}'`);
  };
  expectMsg("fd00-1234", ":");
  expectMsg("fd00::", "length");
  expectMsg("fd00::/0", "1-128");
  expectMsg("fd00::/129", "1-128");
  expectMsg("fd00::/abc", "1-128");
  expectMsg("fd00::x/64", "not valid IPv6");
});

test("parseIpv6PrefixList splits, dedupes and normalizes", () => {
  const ok = parseIpv6PrefixList("fd00::/64, FE80::/10 fd00::/64");
  assert.ok(!("error" in ok));
  assert.deepEqual(ok.prefixes, ["fd00::/64", "fe80::/10"]); // case-insensitive dedupe

  const bad = parseIpv6PrefixList("fd00::/64 nope");
  assert.ok("error" in bad);
  assert.ok(bad.error.includes("nope"));
});

type FakeHost = { kind: string };
test("mergeHostMaps keeps IPv4 hosts and appends IPv6 results", () => {
  const v4: Record<string, FakeHost> = { "192.168.1.1": { kind: "router" } };
  const v6: Record<string, FakeHost> = { "fe80::1": { kind: "host" }, "192.168.1.1": { kind: "v6-shadow" } };
  const merged = mergeHostMaps(v4, v6);
  assert.deepEqual(Object.keys(merged).sort(), ["192.168.1.1", "fe80::1"]);
  assert.equal(merged["192.168.1.1"].kind, "v6-shadow"); // later map wins on collision
  assert.equal(v4["192.168.1.1"].kind, "router"); // inputs untouched
});
