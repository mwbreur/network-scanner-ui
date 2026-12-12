// Inventory snapshots + local schedules (issue #15).
// Desktop: persisted by the Rust backend in the app-data directory.
// Demo mode: best-effort localStorage with the same shape.

import type { HostInfo } from "@/types";

export type SnapshotStatus = "complete" | "cancelled" | "failed";

export interface Snapshot {
  id: string;
  timestamp: number;
  subnet: string;
  durationMs: number;
  status: SnapshotStatus;
  hostCount: number;
  hosts: Record<string, HostInfo>;
}

export interface SnapshotSummary {
  id: string;
  timestamp: number;
  subnet: string;
  durationMs: number;
  status: SnapshotStatus;
  hostCount: number;
}

export interface DeviceTimeline {
  ip: string;
  firstSeen: number;
  lastSeen: number;
  appearances: number;
}


// ---- demo-mode storage (pure localStorage helpers; no Tauri imports here) ----

const DEMO_KEY = "nsr-snapshots";
const DEMO_RETENTION_KEY = "nsr-snapshot-retention";
const MAX_DEMO_SNAPSHOTS = 20;

export function demoLoadSnapshots(): Snapshot[] {
  try {
    return JSON.parse(localStorage.getItem(DEMO_KEY) ?? "[]");
  } catch {
    return [];
  }
}

export function demoSaveSnapshot(snap: Snapshot): void {
  const all = demoLoadSnapshots();
  all.unshift(snap);
  localStorage.setItem(DEMO_KEY, JSON.stringify(all.slice(0, MAX_DEMO_SNAPSHOTS)));
}

export function demoLoadRetention(): number {
  return Number(localStorage.getItem(DEMO_RETENTION_KEY)) || 20;
}

export function demoSaveRetention(n: number): void {
  localStorage.setItem(DEMO_RETENTION_KEY, String(Math.max(1, Math.min(200, n))));
}

// ---- pure helpers (unit-tested) ----

export function computeTimelines(snaps: Snapshot[]): DeviceTimeline[] {
  const map = new Map<string, DeviceTimeline>();
  for (const snap of snaps) {
    for (const ip of Object.keys(snap.hosts ?? {})) {
      const entry = map.get(ip) ?? { ip, firstSeen: snap.timestamp, lastSeen: snap.timestamp, appearances: 0 };
      entry.lastSeen = snap.timestamp;
      entry.appearances += 1;
      map.set(ip, entry);
    }
  }
  return [...map.values()].sort((a, b) => a.ip.localeCompare(b.ip));
}

export interface DiffResult {
  added: number;
  modified: number;
  unchanged: number;
  /** Only meaningful when both scans were complete (see below). */
  removed: number;
  /** False when the baseline was cancelled/failed: removals are untrustworthy. */
  removalsTrustworthy: boolean;
}

/**
 * Diff a candidate scan against a baseline snapshot. A cancelled or failed
 * baseline may simply not have covered every host, so missing IPs are not
 * counted as removals — the acceptance criterion "never interpret an
 * incomplete scan as mass device removal".
 */
export function diffAgainstBaseline(
  baseline: Snapshot | null,
  candidate: { hosts: Record<string, HostInfo>; status: SnapshotStatus },
  sameHostInfo: (a: HostInfo, b: HostInfo) => boolean,
): DiffResult {
  if (!baseline) {
    const hosts = Object.keys(candidate.hosts);
    return { added: hosts.length, modified: 0, unchanged: 0, removed: 0, removalsTrustworthy: true };
  }
  const trustworthy = baseline.status === "complete" && candidate.status === "complete";
  let added = 0, modified = 0, unchanged = 0;
  for (const [ip, info] of Object.entries(candidate.hosts)) {
    const before = baseline.hosts[ip];
    if (!before) { added++; continue; }
    if (sameHostInfo(before, info)) unchanged++;
    else modified++;
  }
  const removed = trustworthy
    ? Object.keys(baseline.hosts).filter((ip) => !(ip in candidate.hosts)).length
    : 0;
  return { added, modified, unchanged, removed, removalsTrustworthy: trustworthy };
}

// ---- schedules ----

export type ScheduleFrequency = "daily" | "weekly";

export interface Schedule {
  id: string;
  name: string;
  frequency: ScheduleFrequency;
  /** Local time "HH:MM" at which the scan runs. */
  time: string;
  /** 0=Sunday..6=Saturday; required for weekly schedules. */
  weekday?: number;
  paused: boolean;
}

const SCHEDULE_KEY = "nsr-schedules";

export function loadSchedules(): Schedule[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(SCHEDULE_KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveSchedules(schedules: Schedule[]): void {
  localStorage.setItem(SCHEDULE_KEY, JSON.stringify(schedules));
}

/**
 * Next run strictly after `afterMs`. Never catches up on missed runs: if the
 * configured slot already passed, the result is the *following* day/week's
 * slot, so a laptop waking from sleep fires exactly one scan.
 */
export function computeNextRun(schedule: Schedule, afterMs: number): number | null {
  if (schedule.paused) return null;
  const m = /^(\d{1,2}):(\d{2})$/.exec(schedule.time ?? "");
  if (!m) return null;
  const hh = Number(m[1]), mm = Number(m[2]);
  if (hh > 23 || mm > 59) return null;
  const d = new Date(afterMs);
  const candidate = new Date(d.getFullYear(), d.getMonth(), d.getDate(), hh, mm, 0, 0);
  if (candidate.getTime() <= afterMs) {
    candidate.setDate(candidate.getDate() + (schedule.frequency === "daily" ? 1 : 7));
  }
  if (schedule.frequency === "weekly") {
    const target = schedule.weekday ?? 0;
    while (candidate.getDay() !== target) candidate.setDate(candidate.getDate() + 1);
  }
  return candidate.getTime();
}

/** True when `nowMs` falls inside the run window for this schedule's slot. */
export function isDueNow(schedule: Schedule, nowMs: number, windowMs = 60_000): boolean {
  if (schedule.paused) return false;
  const m = /^(\d{1,2}):(\d{2})$/.exec(schedule.time ?? "");
  if (!m) return false;
  const d = new Date(nowMs);
  const slot = new Date(d.getFullYear(), d.getMonth(), d.getDate(), Number(m[1]), Number(m[2]), 0, 0);
  if (schedule.frequency === "weekly" && d.getDay() !== (schedule.weekday ?? 0)) return false;
  const elapsed = nowMs - slot.getTime();
  return elapsed >= 0 && elapsed < windowMs;
}
