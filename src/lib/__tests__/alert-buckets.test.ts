// Issue #91 regression: TLS cooldown is tracked per expiry bucket, so a
// tighter threshold firing later must never be suppressed by the looser
// bucket's cooldown - while the SAME bucket stays deduplicated.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateScan, emptyAlertState, DEFAULT_ALERT_RULES } from "../alerts";
import type { HostInfo } from "../../types";

const tlsHost = (days: number): HostInfo => ({
  open_ports: [443],
  services: {},
  hostname: null,
  mac: null,
  latency_ms: 1,
  vendor: null,
  tls: { subject: "CN=example", not_before: 0, not_after: 0, days_remaining: days },
});

const t0 = 1_700_000_000_000;
const HALF_HOUR = 30 * 60 * 1000;

test("tighter TLS bucket fires while the looser bucket is still cooling down", () => {
  // Scan 1: 20 days left -> the <=30d bucket fires and stamps its key.
  const r1 = evaluateScan(emptyAlertState(), {}, { "10.0.0.9": tlsHost(20) }, { cancelled: false }, DEFAULT_ALERT_RULES, t0);
  const loose = r1.newAlerts.filter(a => a.kind === "tls-expiry");
  assert.equal(loose.length, 1);
  assert.ok(loose[0].message.includes("(<=30d"));

  // Scan 2 half an hour later: cert now at 6 days. The tighter <=7d bucket
  // has its own key and must fire even though the <=30d key is mid-cooldown.
  const r2 = evaluateScan(r1.state, {}, { "10.0.0.9": tlsHost(6) }, { cancelled: false }, DEFAULT_ALERT_RULES, t0 + HALF_HOUR);
  const tight = r2.newAlerts.filter(a => a.kind === "tls-expiry");
  assert.equal(tight.length, 1);
  assert.ok(tight[0].message.includes("(<=7d"));

  // Scan 3 inside the tighter bucket's cooldown: same key, suppressed again.
  const r3 = evaluateScan(r2.state, {}, { "10.0.0.9": tlsHost(6) }, { cancelled: false }, DEFAULT_ALERT_RULES, t0 + 40 * 60 * 1000);
  assert.equal(r3.newAlerts.filter(a => a.kind === "tls-expiry").length, 0);
});
