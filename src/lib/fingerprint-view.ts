// Fingerprint view state for host switches (issue #93).
//
// HostFingerprint kept its report/error/busy state when the selected host
// changed, so the previous device's fingerprint lingered until manually
// refreshed. The component now applies this cleared view whenever host.ip
// changes; the helper is exported pure so the reset semantics are tested.

export interface FingerprintViewState<T> {
  report: T | null;
  error: string | null;
  busy: boolean;
}

/** The view shown for a freshly selected host: nothing stale, nothing running. */
export function freshFingerprintView<T>(): FingerprintViewState<T> {
  return { report: null, error: null, busy: false };
}

/** Apply on every host switch - mirrors the component's useEffect on host.ip. */
export function applyHostSwitch<T>(prev: FingerprintViewState<T>): FingerprintViewState<T> {
  void prev; // previous content must not survive the switch
  return freshFingerprintView<T>();
}
