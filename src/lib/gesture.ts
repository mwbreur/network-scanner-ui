// Drag-vs-click gesture rule for the topology canvas (issue #94).
//
// A pointer-up counts as a click only when total travel stayed under the
// threshold; beyond it the gesture was a pan and any node activation is
// suppressed. Kept JSX-free and pure so it is unit-tested directly.

export const DRAG_CLICK_THRESHOLD_PX = 8;

/** True when movement below `threshold` pixels (Euclidean) means click. */
export function isClickGesture(dxPx: number, dyPx: number, threshold = DRAG_CLICK_THRESHOLD_PX): boolean {
  return Math.hypot(dxPx, dyPx) < threshold;
}
