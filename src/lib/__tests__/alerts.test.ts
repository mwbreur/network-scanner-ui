// Regression tests for monitoring alerts (issue #11).
// Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluateScan,
  acknowledgeAlerts,
  pruneAlertState,
  emptyAlertState,
  DEFAULT_ALERT_RULES,
  type AlertState,
} from "../alerts";
import type { HostInfo } from "../../types";

const host = (ports: number[], extra?: Partial<HostInfo>): HostInfo => ({
  open_ports: ports,
  services: {},
  hostname: null,
  mac: null,
  tls: null,
  latency_ms: 1,
  vendor: null,
  ...extra,
});

test("new devices are detected against the trusted baseline", () => {
  const { newAlerts } = evaluateScan(
    emptyAlertState(),
    { "192.168.1.1": host([80]) },
    { "192.168.1.1": host([80]), "192.168.1.50": host([22, 443]) },
    { cancelled: false },
    DEFAULT_ALERT_RULES,
    1000,
  );
  assert.equal(newAlerts.length, 1);
  assert.equal(newAlerts[0].kind, "new-device");
  assert.equal(newAlerts[0].ip, "192.168.1.50");
  assert.ok(newAlerts[0].message.includes("22,443"));
});

test("cancelled scans never produce offline alerts or touch miss counts", () => {
  const baseline = { "192.168.1.1": host([80]), "192.168.1.2": host([80]) };
  const cancelled: AlertState = emptyAlertState();
  const r1 = evaluateScan(cancelled, baseline, { "192.168.1.1": host([80]) }, { cancelled: true }, DEFAULT_ALERT_RULES, 1000);
  assert.equal(r1.newAlerts.filter(a => a.kind === "device-offline").length, 0);
  assert.deepEqual(r1.state.missCounts, {}); // counters untouched by partial scans
});

test("a single missed scan does not trigger offline (default threshold 2)", () => {
  const baseline = { "192.168.1.2": host([80]) };
  const r1 = evaluateScan(emptyAlertState(), baseline, {}, { cancelled: false }, DEFAULT_ALERT_RULES, 1000);
  assert.equal(r1.newAlerts.length, 0);
  assert.equal(r1.state.missCounts["192.168.1.2"], 1);
  // Second consecutive miss fires exactly one alert.
  const r2 = evaluateScan(r1.state, baseline, {}, { cancelled: false }, DEFAULT_ALERT_RULES, 2000);
  assert.equal(r2.newAlerts.length, 1);
  assert.equal(r2.newAlerts[0].kind, "device-offline");
});

test("reappearing host resets the miss counter", () => {
  const baseline = { "192.168.1.2": host([80]) };
  const r1 = evaluateScan(emptyAlertState(), baseline, {}, { cancelled: false }, DEFAULT_ALERT_RULES, 1000);
  assert.equal(r1.state.missCounts["192.168.1.2"], 1);
  const r2 = evaluateScan(r1.state, baseline, baseline, { cancelled: false }, DEFAULT_ALERT_RULES, 2000);
  assert.equal(r2.state.missCounts["192.168.1.2"], 0);
  assert.equal(r2.newAlerts.length, 0);
});

test("cooldown dedupes repeated alerts for the same device + kind", () => {
  const baseline = { "192.168.1.2": host([80]) };
  let state = emptyAlertState();
  // Two full miss cycles within the cooldown window: only one alert total.
  const miss = (s: AlertState, now: number) =>
    evaluateScan(s, baseline, {}, { cancelled: false }, DEFAULT_ALERT_RULES, now);
  const r1 = miss(state, 1000);           // miss 1
  const r2 = miss(r1.state, 2000);        // miss 2 -> fires
  state = r2.state;
  assert.equal(r2.newAlerts.length, 1);
  const r3 = miss(state, 3000);           // miss 3 -> suppressed by cooldown
  assert.equal(r3.newAlerts.length, 0);
  const r4 = miss(r3.state, 4000);        // miss 4 -> still suppressed
  assert.equal(r4.newAlerts.length, 0);
});

test("category toggles disable alerts independently", () => {
  const baseline = { "192.168.1.1": host([80]), "192.168.1.2": host([80]) };
  const current = { "192.168.1.1": host([80, 443], { services: { "443": "http" } }), "192.168.1.50": host([22]) };
  const allOff = evaluateScan(
    emptyAlertState(), baseline, current, { cancelled: false },
    { ...DEFAULT_ALERT_RULES, newDevice: false, offline: false, serviceChange: false }, 1000,
  );
  assert.equal(allOff.newAlerts.length, 0); // 1.1 changed, .2 missing, .50 new — all muted
  const onlyNew = evaluateScan(
    emptyAlertState(), baseline, current, { cancelled: false },
    { ...DEFAULT_ALERT_RULES, offline: false, serviceChange: false }, 1000,
  );
  assert.equal(onlyNew.newAlerts.length, 1);
  assert.equal(onlyNew.newAlerts[0].kind, "new-device");
});

test("service changes are reported with before/after summaries", () => {
  const baseline = { "192.168.1.1": host([80]) };
  const current = { "192.168.1.1": host([80, 443], { services: { "443": "TLS" } }) };
  const r = evaluateScan(emptyAlertState(), baseline, current, { cancelled: false }, DEFAULT_ALERT_RULES, 1000);
  assert.equal(r.newAlerts.length, 1);
  assert.equal(r.newAlerts[0].kind, "service-change");
  assert.ok(r.newAlerts[0].message.includes("80 -> 80,443"));
});

test("TLS expiry fires per bucket window, tightest bucket wins", () => {
  const tls = { subject: "CN=example", not_before: 0, not_after: 0, days_remaining: 5 };
  const current = { "10.0.0.9": host([443], { tls }) };
  const r = evaluateScan(emptyAlertState(), {}, current, { cancelled: false }, DEFAULT_ALERT_RULES, 1000);
  const tlsAlerts = r.newAlerts.filter(a => a.kind === "tls-expiry");
  assert.equal(tlsAlerts.length, 1); // only the <=7d bucket, not 30 and 14 too
  assert.ok(tlsAlerts[0].message.includes("5 days"));
  // Same scan again within cooldown: suppressed.
  const r2 = evaluateScan(r.state, {}, current, { cancelled: false }, DEFAULT_ALERT_RULES, 2000);
  assert.equal(r2.newAlerts.filter(a => a.kind === "tls-expiry").length, 0);
});

test("acknowledge and prune keep the timeline bounded", () => {
  let state: AlertState = emptyAlertState();
  // Generate 250 events by bumping the clock past cooldown each time.
  for (let i = 0; i < 250; i++) {
    const r = evaluateScan(state, {}, { [`10.0.${i % 256}.${i}`]: host([80]) }, { cancelled: false }, DEFAULT_ALERT_RULES, 10_000 + i * 10_000);
    state = r.state;
  }
  assert.ok(state.events.length > 200);
  const pruned = pruneAlertState(state, 200);
  assert.equal(pruned.events.length, 200);
  const acked = acknowledgeAlerts(pruned);
  assert.ok(acked.events.every(e => e.acked));
});
