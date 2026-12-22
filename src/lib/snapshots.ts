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
  try {
    localStorage.setItem(DEMO_KEY, JSON.stringify(all.slice(0, MAX_DEMO_SNAPSHOTS)));
  } catch {
    // #124: quota / private-mode storage must not throw unhandled. Mirrors
    // the guards in history.ts and device-management.ts.
  }
}

export function demoDeleteSnapshot(id: string): void {
  const kept = demoLoadSnapshots().filter((s) => s.id !== id);
  try {
    localStorage.setItem(DEMO_KEY, JSON.stringify(kept.slice(0, MAX_DEMO_SNAPSHOTS)));
  } catch {
    // Best-effort demo persistence; a storage failure must not throw (#124/#128).
  }
}

export function demoLoadRetention(): number {
  return Number(localStorage.getItem(DEMO_RETENTION_KEY)) || 20;
}

export function demoSaveRetention(n: number): void {
  try {
    localStorage.setItem(DEMO_RETENTION_KEY, String(Math.max(1, Math.min(200, n))));
  } catch {
    // #124: best-effort demo persistence; a storage failure must not throw.
  }
}

// ---- pure helpers (unit-tested) ----

export function computeTimelines(snaps: Snapshot[]): DeviceTimeline[] {
  // #124: order-independent. Demo storage is newest-first (unshift), so sort
  // a copy ascending before accumulating firstSeen/lastSeen; a newest-first
  // caller would otherwise report firstSeen/lastSeen backwards.
  const ordered = [...snaps].sort((a, b) => a.timestamp - b.timestamp);
  const map = new Map<string, DeviceTimeline>();
  for (const snap of ordered) {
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

/**
 * Coerce any stored weekday value into a valid day index 0..6 (issue #78).
 * Non-numeric / non-finite values fall back to Sunday; out-of-range integers
 * wrap into range so `computeNextRun` can never chase an unreachable weekday.
 */
function sanitizeWeekday(value: unknown): number {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return 0;
  return ((Math.trunc(n) % 7) + 7) % 7;
}

/** Keep only well-formed schedule entries from untrusted storage (issue #78). */
function sanitizeSchedule(raw: unknown): Schedule | null {
  if (typeof raw !== "object" || raw === null) return null;
  const s = raw as Record<string, unknown>;
  if (typeof s.id !== "string" || typeof s.name !== "string") return null;
  if (s.frequency !== "daily" && s.frequency !== "weekly") return null;
  if (typeof s.time !== "string" || !/^\d{1,2}:\d{2}$/.test(s.time)) return null;
  return {
    id: s.id,
    name: s.name,
    frequency: s.frequency,
    time: s.time,
    weekday: s.weekday === undefined ? undefined : sanitizeWeekday(s.weekday),
    paused: s.paused === true,
  };
}

export function loadSchedules(): Schedule[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(SCHEDULE_KEY) ?? "[]");
    if (!Array.isArray(parsed)) return [];
    const out: Schedule[] = [];
    for (const raw of parsed) {
      const s = sanitizeSchedule(raw);
      if (s) out.push(s);
    }
    return out;
  } catch {
    return [];
  }
}

export function saveSchedules(schedules: Schedule[]): void {
  try {
    localStorage.setItem(SCHEDULE_KEY, JSON.stringify(schedules));
  } catch {
    // #124: quota / private-mode storage must not throw unhandled.
  }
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
    // Issue #78: an out-of-range weekday made the old `while` loop run forever
    // and hang the UI thread. Sanitize the target and bound the walk: with a
    // valid 0..6 target it terminates within 6 steps; the cap is a hard stop
    // even for corrupted schedules that reach this function directly.
    const target = sanitizeWeekday(schedule.weekday ?? 0);
    for (let i = 0; i < 7 && candidate.getDay() !== target; i++) {
      candidate.setDate(candidate.getDate() + 1);
    }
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
  // #124: sanitize like computeNextRun does. A corrupted weekday (8, 2.5)
  // must not make a weekly schedule silently never-due.
  if (schedule.frequency === "weekly" && d.getDay() !== sanitizeWeekday(schedule.weekday ?? 0)) return false;
  const elapsed = nowMs - slot.getTime();
  return elapsed >= 0 && elapsed < windowMs;
}

// ---- schedule run ledger (issue #40) ----

/** Identifies the slot a schedule occupies at `nowMs` (null when not due). */
export function slotKeyOf(schedule: Schedule, nowMs: number): string | null {
  if (!isDueNow(schedule, nowMs)) return null;
  const m = /^(\d{1,2}):(\d{2})$/.exec(schedule.time ?? "");
  if (!m) return null;
  const d = new Date(nowMs);
  const slot = new Date(d.getFullYear(), d.getMonth(), d.getDate(), Number(m[1]), Number(m[2]));
  return `${slot.getFullYear()}-${slot.getMonth() + 1}-${slot.getDate()}|${schedule.time}`;
}

/** What already ran and what is waiting; the hook keeps this across ticks. */
export interface ScheduleRunLedger {
  /** scheduleId -> slot key of the run that already started. */
  done: Record<string, string>;
  /** scheduleId -> slot key waiting for the scanner to be free. */
  queued: Record<string, string>;
}

export interface ScheduleTickPlan {
  /** Schedule id to start now (at most one — scans are serialized), or null. */
  start: string | null;
  /** Ids still waiting for the scanner. */
  queued: string[];
  /** Ids whose window expired while queued (surfaced, never silent). */
  dropped: string[];
}

/** Minutes-of-day for a schedule time string; Infinity when unparseable. */
function slotMinutesOf(time: string): number {
  const m = /^(\d{1,2}):(\d{2})$/.exec(time ?? "");
  if (!m) return Infinity;
  return Number(m[1]) * 60 + Number(m[2]);
}

/**
 * Pure tick planner: queue every due schedule that has not run yet, start at
 * most one when the scanner is free, and report queued schedules whose window
 * has expired. Paused schedules are unqueued silently (that is user intent);
 * expired windows are reported so the UI can surface them (issue #40).
 */
export function planScheduleTick(
  schedules: Schedule[],
  nowMs: number,
  ledger: ScheduleRunLedger,
  busy: boolean
): ScheduleTickPlan {
  const dropped: string[] = [];
  // #124: a schedule deleted while it was queued or done leaves its ledger
  // key behind; prune keys for ids no longer present so the ledger cannot
  // grow without bound across ticks.
  const present = new Set(schedules.map((s) => s.id));
  for (const id of Object.keys(ledger.queued)) {
    if (!present.has(id)) delete ledger.queued[id];
  }
  for (const id of Object.keys(ledger.done)) {
    if (!present.has(id)) delete ledger.done[id];
  }
  for (const s of schedules) {
    const key = slotKeyOf(s, nowMs);
    if (key === null) {
      if (ledger.queued[s.id] !== undefined) {
        delete ledger.queued[s.id];
        if (!s.paused) dropped.push(s.id);
      }
      continue;
    }
    if (ledger.done[s.id] === key) continue;
    if (ledger.queued[s.id] !== key) ledger.queued[s.id] = key;
  }
  let start: string | null = null;
  if (!busy) {
    // #124: start the earliest queued slot rather than the first in array
    // order, so two schedules sharing a window run chronologically. Strict
    // "<" keeps array order as the tie-break.
    let bestId: string | null = null;
    let bestKey = "";
    let bestMinutes = Infinity;
    for (const s of schedules) {
      const key = ledger.queued[s.id];
      if (key === undefined) continue;
      const minutes = slotMinutesOf(s.time);
      if (minutes < bestMinutes) {
        bestMinutes = minutes;
        bestId = s.id;
        bestKey = key;
      }
    }
    if (bestId !== null) {
      start = bestId;
      ledger.done[bestId] = bestKey;
      delete ledger.queued[bestId];
    }
  }
  const queued = schedules
    .filter((s) => ledger.queued[s.id] !== undefined)
    .map((s) => s.id);
  return { start, queued, dropped };
}

// ---- detailed scan diff for reports (issue #171) ----

export interface ScanDiffChange {
  ip: string;
  /** Deterministic, sorted change descriptions (e.g. "ports +443", "tls renewed"). */
  changes: string[];
}

export interface ScanDiffDetail {
  added: string[];
  /** null when untrustworthy (baseline or candidate incomplete) — removals are
   * then simply unknown, never counted as device loss. */
  removed: string[] | null;
  modified: ScanDiffChange[];
  counts: { added: number; modified: number; unchanged: number };
  /** True when either snapshot was cancelled/failed: export must flag this. */
  incompleteData: boolean;
}

function describeHostChanges(before: import("@/types").HostInfo, after: import("@/types").HostInfo): string[] {
  const changes: string[] = [];
  const beforePorts = new Set(before.open_ports.map(String));
  const afterPorts = new Set(after.open_ports.map(String));
  for (const p of [...afterPorts].sort()) if (!beforePorts.has(p)) changes.push(`ports +${p}`);
  for (const p of [...beforePorts].sort()) if (!afterPorts.has(p)) changes.push(`ports -${p}`);
  const beforeServices = Object.entries(before.services).sort(([a], [b]) => a.localeCompare(b));
  const afterServices = Object.entries(after.services).sort(([a], [b]) => a.localeCompare(b));
  for (const [port, banner] of afterServices) {
    const old = before.services[port];
    if (old === undefined) changes.push(`service +${port}`);
    else if (old !== banner) changes.push(`service ${port} changed`);
  }
  for (const [port] of beforeServices) if (after.services[port] === undefined) changes.push(`service -${port}`);
  if ((before.tls == null) !== (after.tls == null)) {
    changes.push(after.tls ? "tls acquired" : "tls lost");
  } else if (before.tls && after.tls) {
    if (before.tls.subject !== after.tls.subject) changes.push("tls subject changed");
    if (before.tls.not_after !== after.tls.not_after) changes.push("tls renewed");
  }
  return changes;
}

/**
 * Deterministic detailed diff of a candidate scan vs a baseline snapshot.
 * Same inputs always produce the same output: lists are sorted, and an
 * incomplete (cancelled/failed) baseline or candidate yields `removed: null`
 * and `incompleteData: true` rather than fabricated removals.
 */
export function computeScanDiff(
  baseline: Snapshot | null,
  candidate: { hosts: Record<string, import("@/types").HostInfo>; status: SnapshotStatus },
  sameHostInfo: (a: import("@/types").HostInfo, b: import("@/types").HostInfo) => boolean,
): ScanDiffDetail {
  const incompleteData =
    !baseline || baseline.status !== "complete" || candidate.status !== "complete";
  const added: string[] = [];
  const modified: ScanDiffChange[] = [];
  let unchanged = 0;
  if (baseline) {
    for (const ip of Object.keys(candidate.hosts).sort()) {
      const before = baseline.hosts[ip];
      if (!before) { added.push(ip); continue; }
      if (sameHostInfo(before, candidate.hosts[ip])) unchanged++;
      else modified.push({ ip, changes: describeHostChanges(before, candidate.hosts[ip]) });
    }
  } else {
    for (const ip of Object.keys(candidate.hosts).sort()) added.push(ip);
  }
  const removed = !incompleteData && baseline
    ? Object.keys(baseline.hosts).filter((ip) => !(ip in candidate.hosts)).sort()
    : null;
  modified.sort((a, b) => a.ip.localeCompare(b.ip));
  return { added: [...added].sort(), removed, modified, counts: { added: added.length, modified: modified.length, unchanged }, incompleteData };
}
