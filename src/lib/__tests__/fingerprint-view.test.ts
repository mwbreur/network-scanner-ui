// Host-switch reset semantics for the fingerprint panel (issue #93).
import { test } from "node:test";
import assert from "node:assert/strict";
import { applyHostSwitch, freshFingerprintView, type FingerprintViewState } from "../fingerprint-view";

interface FakeReport { role: string }

test("switching hosts clears stale report, error and busy flag", () => {
  const stale = { report: { role: "router" } as FakeReport, error: "boom", busy: true };
  const fresh = applyHostSwitch(stale);
  assert.equal(fresh.report, null);
  assert.equal(fresh.error, null);
  assert.equal(fresh.busy, false);
});

test("successive switches never resurrect older state", () => {
  let view: FingerprintViewState<FakeReport> = { report: { role: "nas" }, error: null, busy: false };
  view = applyHostSwitch(view); // host A -> B
  view = applyHostSwitch(view); // host B -> C
  assert.equal(view.report, null);
  assert.equal(view.error, null);
  assert.equal(view.busy, false);
  assert.deepEqual(freshFingerprintView<FakeReport>(), { report: null, error: null, busy: false });
});
