import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveDemoTargets, DEMO_LOCAL_LAST_OCTET } from "../demo-targets";

const DEMO_MSG = "Demo mode supports /24";

/** resolveDemoTargets must reject anything the synthetic /24 scanner cannot model. */
function expectRejected(input?: string | null, targets?: string[] | null): void {
  let err: unknown = null;
  try {
    resolveDemoTargets(input, targets);
  } catch (e) {
    err = e;
  }
  assert.ok(err instanceof Error, "expected resolveDemoTargets to throw");
  assert.ok(
    (err as Error).message.includes(DEMO_MSG),
    "error should name the /24 demo limit",
  );
}

test("default target is 192.168.1.0/24 when nothing is given", () => {
  const r = resolveDemoTargets();
  assert.deepEqual(r.prefixes, ["192.168.1"]);
  assert.equal(r.localIp, `192.168.1.${DEMO_LOCAL_LAST_OCTET}`);
  assert.equal(r.subnetLabel, "192.168.1.0/24");
});

test("single /24 subnet resolves to one prefix", () => {
  const r = resolveDemoTargets("192.168.1.0/24");
  assert.deepEqual(r.prefixes, ["192.168.1"]);
  assert.equal(r.localIp, "192.168.1.50");
  assert.equal(r.subnetLabel, "192.168.1.0/24");
});

test("3-octet base is accepted (192.168.1/24)", () => {
  const r = resolveDemoTargets("192.168.1/24");
  assert.deepEqual(r.prefixes, ["192.168.1"]);
});

test("multiple targets dedupe by prefix and keep request order", () => {
  const r = resolveDemoTargets(null, ["10.0.0.0/24", "10.0.0.0/24", "192.168.5.0/24"]);
  assert.deepEqual(r.prefixes, ["10.0.0", "192.168.5"]);
  assert.equal(r.localIp, "10.0.0.50");
  assert.equal(r.subnetLabel, "10.0.0.0/24, 192.168.5.0/24");
});

test("targets override the subnet when both are given", () => {
  const r = resolveDemoTargets("192.168.1.0/24", ["10.1.0.0/24"]);
  assert.deepEqual(r.prefixes, ["10.1.0"]);
});

test("empty targets array falls back to the subnet", () => {
  const r = resolveDemoTargets("172.16.4.0/24", []);
  assert.deepEqual(r.prefixes, ["172.16.4"]);
});

test("surrounding whitespace is trimmed", () => {
  const r = resolveDemoTargets(null, ["  10.2.0.0/24  "]);
  assert.deepEqual(r.prefixes, ["10.2.0"]);
});

test("non-/24 mask is rejected", () => {
  expectRejected("10.0.0.0/16");
});

test("host bits set (4th octet not 0) is rejected", () => {
  expectRejected("192.168.1.5/24");
});

test("non-numeric octet is rejected", () => {
  expectRejected("abc.0.0/24");
});

test("octet above 255 is rejected", () => {
  expectRejected("256.1.1.0/24");
});

test("missing CIDR slash is rejected", () => {
  expectRejected("192.168.1.0");
});