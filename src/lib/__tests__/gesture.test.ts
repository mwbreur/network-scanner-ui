// Gesture rule for topology drag-vs-click (issue #94).
import { test } from "node:test";
import assert from "node:assert/strict";
import { isClickGesture, DRAG_CLICK_THRESHOLD_PX } from "../gesture";

test("movement under the threshold counts as a click", () => {
  assert.equal(isClickGesture(0, 0), true);
  assert.equal(isClickGesture(3, 4), true); // hypot 5 < 8
  assert.equal(DRAG_CLICK_THRESHOLD_PX, 8);
});

test("movement at or beyond the threshold is a pan", () => {
  assert.equal(isClickGesture(7, 7), false); // hypot ~9.9 > 8
  assert.equal(isClickGesture(8, 0), false); // exactly at threshold -> pan
  assert.equal(isClickGesture(-100, 50), false);
});

test("custom thresholds still split cleanly", () => {
  assert.equal(isClickGesture(2, 0, 5), true);
  assert.equal(isClickGesture(6, 0, 5), false);
});
