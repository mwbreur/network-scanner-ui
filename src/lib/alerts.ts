// Monitoring alerts (issue #11): compare each completed scan against the last
// trusted baseline and emit deduplicated, cooldown-limited alert events for
// new devices, consecutive misses (offline), service changes and TLS expiry.
//
// All logic here is pure and unit-tested; persistence + UI live elsewhere.

import { sameHostInfo } from "./utils";
import type { HostInfo } from "@/types";

export type AlertKind = "new-device" | "device-offline" | "service-change" | "tls-expiry";

export interface AlertRules {
  /** Per-category toggles — each can be disabled independently. */
  newDevice: boolean;
  offline: boolean;
  serviceChange: boolean;
  tlsExpiry: boolean;
  /** Consecutive misses before a host counts as offline (default 2). */
  missThreshold: number;
  /** days_remaining thresholds that trigger a TLS-expiry alert (e.g. 30/14/7). */
  tlsDayBuckets: number[];
  /** Minimum gap between alerts for the same device + event type (ms). */
  cooldownMs: number;
  /** Desktop notification opt-in. */
  notifications: boolean;
}

export interface AlertEvent {
  id: string;
  kind: AlertKind;
  ip: string;
  message: string;
  timestamp: number;
  acked: boolean;
}

export interface AlertState {
  events: AlertEvent[];
  /** ip -> consecutive misses observed across completed scans. */
  missCounts: Record<string, number>;
  /** `${ip}:${kind}[:${bucket}]` -> timestamp of last fired alert. */
  lastFired: Record<string, number>;
}

export const DEFAULT_ALERT_RULES: AlertRules = {
  newDevice: true,
  offline: true,
  serviceChange: true,
  tlsExpiry: true,
  missThreshold: 2,
  tlsDayBuckets: [30, 14, 7],
  cooldownMs: 60 * 60 * 1000, // 1h per device+kind
  notifications: false,
};

export function emptyAlertState(): AlertState {
  return { events: [], missCounts: {}, lastFired: {} };
}

function portSummary(info: HostInfo | undefined): string {
  if (!info || info.open_ports.length === 0) return "none";
  return info.open_ports.join(",");
}

/**
 * Evaluate one completed scan against the trusted baseline.
 *
 * Semantics (issue #11 acceptance criteria):
 * - Cancelled scans only ever produce new-device alerts; they never touch miss
 *   counts, so a partial scan cannot mass-mark devices offline.
 * - A host must miss `missThreshold` consecutive completed scans before an
 *   offline alert fires; reappearing resets the counter.
 * - Alerts dedupe on device + kind with a cooldown window (and per expiry
 *   bucket for TLS), so monitoring never storms.
 */
export function evaluateScan(
  state: AlertState,
  baseline: Record<string, HostInfo>,
  current: Record<string, HostInfo>,
  opts: { cancelled: boolean },
  rules: AlertRules = DEFAULT_ALERT_RULES,
  now: number = Date.now(),
): { state: AlertState; newAlerts: AlertEvent[] } {
  const next: AlertState = {
    events: [...state.events],
    missCounts: { ...state.missCounts },
    lastFired: { ...state.lastFired },
  };
  const newAlerts: AlertEvent[] = [];

  const canFire = (ip: string, kind: string, bucket?: number): boolean => {
    const key = `${ip}:${kind}${bucket !== undefined ? `:${bucket}` : ""}`;
    const last = next.lastFired[key];
    if (last !== undefined && now - last < rules.cooldownMs) return false;
    next.lastFired[key] = now;
    return true;
  };

  const push = (kind: AlertKind, ip: string, message: string) => {
    const ev: AlertEvent = {
      id: `alert-${now}-${newAlerts.length + next.events.length}`,
      kind,
      ip,
      message,
      timestamp: now,
      acked: false,
    };
    next.events.push(ev);
    newAlerts.push(ev);
  };

  // New devices: seen now but not in the trusted baseline. Valid even for a
  // cancelled scan — the device really was observed.
  if (rules.newDevice) {
    for (const ip of Object.keys(current)) {
      if (!(ip in baseline) && canFire(ip, "new-device")) {
        push("new-device", ip, `New device ${ip} discovered (${portSummary(current[ip]) === "none" ? "no open ports" : portSummary(current[ip])})`);
      }
    }
  }

  if (!opts.cancelled) {
    // Misses: only completed scans accumulate; threshold gates the alert.
    for (const ip of Object.keys(baseline)) {
      if (ip in current) {
        next.missCounts[ip] = 0;
      } else {
        next.missCounts[ip] = (next.missCounts[ip] ?? 0) + 1;
        if (rules.offline && next.missCounts[ip] >= rules.missThreshold && canFire(ip, "offline")) {
          push("device-offline", ip, `${ip} missing from ${next.missCounts[ip]} consecutive scans`);
        }
      }
    }

    // Service changes on hosts present in both scans.
    if (rules.serviceChange) {
      for (const [ip, info] of Object.entries(current)) {
        const before = baseline[ip];
        if (!before || sameHostInfo(before, info)) continue;
        if (!canFire(ip, "service-change")) continue;
        const changed: string[] = [];
        const beforePorts = portSummary(before);
        const afterPorts = portSummary(info);
        if (beforePorts !== afterPorts) changed.push(`ports ${beforePorts} -> ${afterPorts}`);
        const beforeSvc = Object.keys(before.services ?? {}).sort().join(",");
        const afterSvc = Object.keys(info.services ?? {}).sort().join(",");
        if (beforeSvc !== afterSvc) changed.push(`services ${beforeSvc || "none"} -> ${afterSvc || "none"}`);
        // sameHostInfo also diffs hostname/mac/vendor/TLS, so a change confined to
        // those would otherwise yield an empty detail ("1.2.3.4: "). Capture them
        // too and guard against an empty message regardless.
        if ((before.hostname ?? "") !== (info.hostname ?? "")) changed.push(`hostname "${before.hostname ?? "-"}" -> "${info.hostname ?? "-"}"`);
        if ((before.mac ?? "") !== (info.mac ?? "")) changed.push(`mac ${before.mac ?? "-"} -> ${info.mac ?? "-"}`);
        if ((before.vendor ?? "") !== (info.vendor ?? "")) changed.push(`vendor ${before.vendor ?? "-"} -> ${info.vendor ?? "-"}`);
        const bSubj = before.tls?.subject ?? "";
        const aSubj = info.tls?.subject ?? "";
        if (bSubj !== aSubj) changed.push(`tls subject ${bSubj || "none"} -> ${aSubj || "none"}`);
        if (changed.length === 0) changed.push("inventory details changed");
        push("service-change", ip, `${ip}: ${changed.join("; ")}`);
      }
    }
  }

  // TLS expiry windows fire from whatever the current scan observed.
  if (rules.tlsExpiry && rules.tlsDayBuckets.length > 0) {
    for (const [ip, info] of Object.entries(current)) {
      const tls = info.tls;
      if (!tls) continue;
      // Tightest bucket the certificate falls into (ascending, first match):
      // a host at 5 days remaining alerts once against the 7d window, and a
      // repeat scan within cooldown hits the same key and is suppressed.
      for (const bucket of [...rules.tlsDayBuckets].sort((a, b) => a - b)) {
        if (tls.days_remaining <= bucket) {
          if (canFire(ip, "tls-expiry", bucket)) {
            push("tls-expiry", ip, `TLS certificate for ${ip} expires in ${tls.days_remaining} days (<=${bucket}d window)`);
          }
          break;
        }
      }
    }
  }

  return { state: next, newAlerts };
}

/** Acknowledge one (or all) events, immutably. */
export function acknowledgeAlerts(state: AlertState, id?: string): AlertState {
  return {
    ...state,
    events: state.events.map(e => (!id || e.id === id ? { ...e, acked: true } : e)),
  };
}

/** Cap the timeline so long-running monitoring cannot grow without bound. */
export function pruneAlertState(state: AlertState, maxEvents = 200, maxTracked = 500): AlertState {
  const events = state.events.length > maxEvents ? state.events.slice(-maxEvents) : state.events;
  // Bound the lookup maps too: miss counters of 0 carry no pending offline signal
  // (the host is present), and the cooldown map is capped to its most recent
  // timestamps so long-running monitoring cannot grow these without bound (#128).
  const missCounts: Record<string, number> = {};
  for (const [ip, n] of Object.entries(state.missCounts)) {
    if (n > 0) missCounts[ip] = n;
  }
  const fired = Object.entries(state.lastFired);
  const kept = fired.length > maxTracked ? fired.slice(-maxTracked) : fired;
  const lastFired: Record<string, number> = {};
  for (const [k, t] of kept) lastFired[k] = t;
  return { events, missCounts, lastFired };
}

// ---- persistence (localStorage, mirrors the app's other preferences) ----

const RULES_KEY = "nsr-alert-rules";
const STATE_KEY = "nsr-alert-state";

export function loadAlertRules(): AlertRules {
  try {
    const raw = JSON.parse(localStorage.getItem(RULES_KEY) ?? "{}");
    return { ...DEFAULT_ALERT_RULES, ...raw };
  } catch {
    return { ...DEFAULT_ALERT_RULES };
  }
}

export function saveAlertRules(rules: AlertRules): void {
  localStorage.setItem(RULES_KEY, JSON.stringify(rules));
}

export function loadAlertState(): AlertState {
  try {
    const raw = JSON.parse(localStorage.getItem(STATE_KEY) ?? "null");
    if (raw && Array.isArray(raw.events)) return { ...emptyAlertState(), ...raw };
  } catch { /* corrupted state falls back to empty */ }
  return emptyAlertState();
}

export function saveAlertState(state: AlertState): void {
  localStorage.setItem(STATE_KEY, JSON.stringify(state));
}
