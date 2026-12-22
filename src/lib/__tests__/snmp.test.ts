// Issue #169: fixture-based tests for the SNMP wire decode helpers.
// Fixtures mirror the Rust backend's snake_case rows exactly.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  snmpFieldFromWire,
  snmpSettingsFromWire,
  snmpStatusText,
} from "../snmp";

const SYS_DESCR_ROW = {
  oid: "1.3.6.1.2.1.1.1.0",
  label: "Description",
  value: "Linux nsr-test 5.15",
  status: "ok",
  source: "snmp-v2c",
  timestamp_ms: 1797900000000,
  confidence: "high",
};

test("sysDescr fixture row decodes to camelCase with provenance intact", () => {
  const f = snmpFieldFromWire(SYS_DESCR_ROW);
  assert.equal(f.status, "ok");
  assert.equal(f.value, "Linux nsr-test 5.15");
  assert.equal(f.source, "snmp-v2c");
  assert.equal(f.timestampMs, 1797900000000);
  assert.equal(f.confidence, "high");
});

test("each failure class maps distinctly", () => {
  for (const status of ["empty", "unauthenticated", "timed_out", "unsupported"] as const) {
    const f = snmpFieldFromWire({ ...SYS_DESCR_ROW, status, value: null });
    assert.equal(f.status, status);
    assert.ok(snmpStatusText(f.status).length > 0);
  }
});

test("unknown status clamps to unsupported, never throws", () => {
  const f = snmpFieldFromWire({ ...SYS_DESCR_ROW, status: "weird-status" });
  assert.equal(f.status, "unsupported");
});

test("settings view exposes no community value", () => {
  const v = snmpSettingsFromWire({ enabled: true, has_community: true, timeout_ms: 1000, retries: 2 });
  assert.equal(v.enabled, true);
  assert.equal(v.hasCommunity, true);
  // No community field exists on the decoded shape at all.
  assert.ok(!("community" in v));
});