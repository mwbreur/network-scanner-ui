/**
 * Issue #117: Stop is a whole-scan cancellation token, not a per-command flag.
 * Once the user stops, EVERY later stage — remaining IPv6 prefix sweeps and
 * post-scan multicast discovery — must be skipped, while the partial result is
 * still recorded as "cancelled" (inventory baseline preserved). These pure
 * predicates encode exactly that policy; the App pipeline calls them at each
 * checkpoint so the regression tests cover real behaviour.
 */

/** Prefixes still allowed to launch after the IPv4 phase resolves. */
export function planRemainingPrefixes<T>(selected: T[], cancelledToken: boolean): T[] {
  return cancelledToken ? [] : selected;
}

/** Whether a later post-scan stage (multicast discovery) may start here. */
export function stageAllowed(cancelledToken: boolean): boolean {
  return !cancelledToken;
}

/** Loop predicate re-checked BEFORE each subsequent prefix launches. */
export function continuePrefixLoop(cancelledTokenBeforeNext: boolean): boolean {
  return !cancelledTokenBeforeNext;
}