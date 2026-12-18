import { test } from "node:test";
import assert from "node:assert/strict";
import {
  computeTimelines,
  diffAgainstBaseline,
  computeNextRun,
  isDueNow,
  planScheduleTick,
  slotKeyOf,
  loadSchedules,
  saveSchedules,
  demoSaveSnapshot,
  demoSaveRetention,
  type ScheduleRunLedger,
  type Schedule,
  type Snapshot,
} from "../snapshots";
import type { HostInfo } from "@/types";

function snap(id: string, ts: number, ips: string[], status: Snapshot["status"] = "complete"): Snapshot {
  const hosts: Record<string, HostInfo> = {};
  for (const ip of ips) hosts[ip] = { open_ports: [], services: {} };
  return { id, timestamp: ts, subnet: "192.168.1.0/24", durationMs: 100, status, hostCount: ips.length, hosts };
}

const info = (over: Partial<HostInfo> = {}): HostInfo => ({
  open_ports: [80], services: {}, latency_ms: 5, ...over,
});

test("timelines track first/last appearance and counts", () => {
  const snaps = [
    snap("s1", 100, ["192.168.1.1", "192.168.1.2"]),
    snap("s2", 200, ["192.168.1.2", "192.168.1.3"]),
    snap("s3", 300, ["192.168.1.1"]),
  ];
  const timelines = computeTimelines(snaps);
  assert.equal(timelines.length, 3);
  const byIp = Object.fromEntries(timelines.map((t) => [t.ip, t]));
  assert.deepEqual(byIp["192.168.1.1"], { ip: "192.168.1.1", firstSeen: 100, lastSeen: 300, appearances: 2 });
  assert.deepEqual(byIp["192.168.1.2"], { ip: "192.168.1.2", firstSeen: 100, lastSeen: 200, appearances: 2 });
  assert.deepEqual(byIp["192.168.1.3"], { ip: "192.168.1.3", firstSeen: 200, lastSeen: 200, appearances: 1 });
});

test("complete baseline: removals counted", () => {
  const baseline = snap("s1", 100, ["a", "b"]);
  const candidate = { hosts: { a: info(), c: info() }, status: "complete" as const };
  const diff = diffAgainstBaseline(baseline, candidate, () => false);
  assert.equal(diff.added, 1);
  assert.equal(diff.removed, 1);
  assert.equal(diff.removalsTrustworthy, true);
});

test("cancelled baseline: missing hosts are NOT removals", () => {
  const baseline = snap("s1", 100, ["a", "b", "c"], "cancelled");
  const candidate = { hosts: { a: info() }, status: "complete" as const };
  const diff = diffAgainstBaseline(baseline, candidate, () => true);
  assert.equal(diff.removed, 0);
  assert.equal(diff.removalsTrustworthy, false);
  assert.equal(diff.unchanged, 1);
});

test("cancelled candidate scan: removals suppressed even with complete baseline", () => {
  const baseline = snap("s1", 100, ["a", "b"]);
  const candidate = { hosts: { a: info() }, status: "cancelled" as const };
  const diff = diffAgainstBaseline(baseline, candidate, () => true);
  assert.equal(diff.removed, 0);
  assert.equal(diff.removalsTrustworthy, false);
});

test("daily schedule rolls to tomorrow when the slot passed", () => {
  const sched: Schedule = { id: "x", name: "nightly", frequency: "daily", time: "03:00", paused: false };
  const now = new Date(2026, 11, 12, 10, 0).getTime(); // Dec 12, 10:00 local
  const next = computeNextRun(sched, now)!;
  assert.ok(next > now);
  const d = new Date(next);
  assert.equal(d.getDate(), 13);
  assert.equal(d.getHours(), 3);
  assert.equal(d.getMinutes(), 0);
});

test("daily schedule before the slot fires today", () => {
  const sched: Schedule = { id: "x", name: "early", frequency: "daily", time: "23:30", paused: false };
  const now = new Date(2026, 11, 12, 10, 0).getTime();
  const next = computeNextRun(sched, now)!;
  assert.equal(new Date(next).getDate(), 12);
});

test("weekly schedule lands on the requested weekday", () => {
  // Monday (weekday 1) at 06:15.
  const sched: Schedule = { id: "x", name: "weekly", frequency: "weekly", time: "06:15", weekday: 1, paused: false };
  const now = new Date(2026, 11, 12, 10, 0).getTime(); // a Saturday
  const next = computeNextRun(sched, now)!;
  const d = new Date(next);
  assert.equal(d.getDay(), 1);
  assert.equal(d.getHours(), 6);
  assert.ok(next > now + 24 * 3600_000); // at least tomorrow
});

test("paused schedules never run; malformed times return null", () => {
  const paused: Schedule = { id: "x", name: "p", frequency: "daily", time: "03:00", paused: true };
  assert.equal(computeNextRun(paused, Date.now()), null);
  const bad: Schedule = { id: "y", name: "b", frequency: "daily", time: "25:99", paused: false };
  assert.equal(computeNextRun(bad, Date.now()), null);
});

test("isDueNow fires inside the slot window only", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  assert.ok(isDueNow(sched, slot + 10_000));
  assert.ok(!isDueNow(sched, slot + 90_000)); // outside 60s window
  assert.ok(!isDueNow(sched, slot - 10_000));
});

test("weekly isDueNow respects the weekday", () => {
  const sched: Schedule = { id: "x", name: "w", frequency: "weekly", time: "03:00", weekday: 1, paused: false };
  const rightDay = new Date(2026, 11, 14, 3, 0, 30).getTime(); // a Monday, inside window
  assert.ok(isDueNow(sched, rightDay));
  const wrongDay = new Date(2026, 11, 15, 3, 0, 30).getTime(); // Tuesday
  assert.ok(!isDueNow(sched, wrongDay));
});

test("slotKeyOf identifies the due slot and is null when not due", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime(); // Dec 12 2026 03:00 local
  assert.equal(slotKeyOf(sched, slot + 10_000), "2026-12-12|03:00");
  assert.equal(slotKeyOf(sched, slot + 90_000), null); // outside the 60s window
});

test("due schedule starts immediately when the scanner is free", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: {}, queued: {} };
  const plan = planScheduleTick([sched], slot + 10_000, ledger, false);
  assert.equal(plan.start, "x");
  assert.deepEqual(plan.queued, []);
  assert.deepEqual(plan.dropped, []);
  assert.equal(ledger.done["x"], "2026-12-12|03:00");
});

test("due schedule is queued while busy, then starts when free", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: {}, queued: {} };
  const busy = planScheduleTick([sched], slot + 10_000, ledger, true);
  assert.equal(busy.start, null);
  assert.deepEqual(busy.queued, ["x"]);
  assert.deepEqual(busy.dropped, []);
  const free = planScheduleTick([sched], slot + 10_000, ledger, false);
  assert.equal(free.start, "x");
  assert.deepEqual(free.queued, []);
  assert.equal(ledger.done["x"], "2026-12-12|03:00");
});

test("a schedule that already ran this slot is not started again", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: { x: "2026-12-12|03:00" }, queued: {} };
  const plan = planScheduleTick([sched], slot + 10_000, ledger, false);
  assert.equal(plan.start, null);
  assert.deepEqual(plan.queued, []);
  assert.deepEqual(plan.dropped, []);
});

test("queued schedule whose window expires is dropped and reported", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: {}, queued: {} };
  planScheduleTick([sched], slot + 10_000, ledger, true); // queue it while busy
  const later = planScheduleTick([sched], slot + 90_000, ledger, true); // window expired
  assert.deepEqual(later.dropped, ["x"]);
  assert.deepEqual(later.queued, []);
  assert.equal(later.start, null);
});

test("paused queued schedule is unqueued silently (never dropped)", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: {}, queued: {} };
  planScheduleTick([sched], slot + 10_000, ledger, true); // queue it while busy
  sched.paused = true; // user pauses it while it waits
  const after = planScheduleTick([sched], slot + 10_000, ledger, true);
  assert.deepEqual(after.dropped, []); // silent: pausing is user intent
  assert.deepEqual(after.queued, []);
});

test("only one scan starts per tick even when several are due", () => {
  const a: Schedule = { id: "a", name: "a", frequency: "daily", time: "03:00", paused: false };
  const b: Schedule = { id: "b", name: "b", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: {}, queued: {} };
  const plan = planScheduleTick([a, b], slot + 10_000, ledger, false);
  assert.equal(plan.start, "a"); // scans are serialized: at most one starts
  assert.deepEqual(plan.queued, ["b"]);
  assert.deepEqual(plan.dropped, []);
});

// ---- issue #78: corrupted schedules must never hang the UI thread ----

function withStoredSchedules(raw: string | null, fn: () => void): void {
  const store = new Map<string, string>();
  if (raw !== null) store.set("nsr-schedules", raw);
  (globalThis as any).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
  };
  try {
    fn();
  } finally {
    delete (globalThis as any).localStorage;
  }
}

test("weekly schedule with out-of-range weekday terminates on a valid day (#78)", () => {
  const now = new Date(2026, 11, 12, 10, 0).getTime(); // a Saturday
  const seven: Schedule = { id: "x", name: "w", frequency: "weekly", time: "06:15", weekday: 7, paused: false };
  const next = computeNextRun(seven, now)!;
  assert.ok(next > now);
  const d = new Date(next);
  assert.equal(d.getDay(), 0); // 7 wraps into 0..6 -> Sunday
  assert.equal(d.getHours(), 6);
  const negative: Schedule = { id: "y", name: "w", frequency: "weekly", time: "06:15", weekday: -1, paused: false };
  const next2 = computeNextRun(negative, now)!;
  assert.ok(next2 > now);
  assert.equal(new Date(next2).getDay(), 6); // -1 wraps into 0..6 -> Saturday
});

test("loadSchedules drops corrupted entries instead of passing them through (#78)", () => {
  withStoredSchedules("{not json", () => {
    assert.deepEqual(loadSchedules(), []);
  });
  withStoredSchedules(JSON.stringify({ id: "x", name: "not-an-array" }), () => {
    assert.deepEqual(loadSchedules(), []);
  });
  withStoredSchedules(JSON.stringify([
    { id: "ok", name: "nightly", frequency: "daily", time: "03:00", paused: false },
    { id: "bad-weekday", name: "w", frequency: "weekly", time: "06:15", weekday: 99, paused: false },
    { id: "junk", frequency: "hourly", time: "noon" },
    "not-an-object",
    null,
  ]), () => {
    const schedules = loadSchedules();
    assert.equal(schedules.length, 2);
    assert.equal(schedules[0].id, "ok");
    assert.equal(schedules[1].id, "bad-weekday");
    assert.equal(schedules[1].weekday, 1); // 99 wraps into 0..6
  });
});

// --- computeNextRun bounds (issue #95 acceptance: bounded, never chases) ---

const sched = (over: Partial<Schedule> = {}): Schedule => ({
  id: "s", name: "n", frequency: "daily", time: "12:00", paused: false, ...over,
});

test("paused schedules and malformed times yield no next run", () => {
  assert.equal(computeNextRun(sched({ paused: true }), Date.now()), null);
  assert.equal(computeNextRun(sched({ time: "bogus" }), Date.now()), null);
  assert.equal(computeNextRun(sched({ time: "24:00" }), Date.now()), null);
  assert.equal(computeNextRun(sched({ time: "12:60" }), Date.now()), null);
});

test("a slot exactly at 'after' advances to the next day - strictly after", () => {
  const noon = new Date(2026, 11, 17, 12, 0, 0).getTime();
  assert.equal(computeNextRun(sched(), noon), new Date(2026, 11, 18, 12, 0, 0).getTime());
});

test("missed runs do not catch up: one scan per wake, next day's slot", () => {
  const afterWake = new Date(2026, 11, 17, 18, 30, 0).getTime(); // today's 12:00 passed
  assert.equal(computeNextRun(sched(), afterWake), new Date(2026, 11, 18, 12, 0, 0).getTime());
});

test("weekly with corrupted weekday still terminates on a valid target day", () => {
  const after = new Date(2026, 11, 17, 9, 0, 0).getTime();
  const w99 = computeNextRun(sched({ frequency: "weekly", time: "08:00", weekday: 99 }), after);
  assert.ok(w99 !== null && new Date(w99).getDay() === ((99 % 7 + 7) % 7));
  assert.ok(w99! > after);
  const wNeg = computeNextRun(sched({ frequency: "weekly", time: "08:00", weekday: -3 }), after);
  assert.ok(wNeg !== null && new Date(wNeg).getDay() === ((-3 % 7 + 7) % 7));
});

// ---- issue #124: snapshot scheduler hardening ----

test("isDueNow sanitizes a corrupted weekday instead of never being due (#124)", () => {
  // weekday 8 wraps to 1 (Monday) exactly like computeNextRun does.
  const sched: Schedule = { id: "x", name: "w", frequency: "weekly", time: "03:00", weekday: 8, paused: false };
  const monday = new Date(2026, 11, 14, 3, 0, 30).getTime(); // a Monday, inside the window
  assert.ok(isDueNow(sched, monday));
  const tuesday = new Date(2026, 11, 15, 3, 0, 30).getTime();
  assert.ok(!isDueNow(sched, tuesday));
});

test("computeTimelines is order-independent: newest-first input matches oldest-first (#124)", () => {
  const s1 = snap("s1", 100, ["192.168.1.1", "192.168.1.2"]);
  const s2 = snap("s2", 200, ["192.168.1.2", "192.168.1.3"]);
  const s3 = snap("s3", 300, ["192.168.1.1"]);
  const oldestFirst = computeTimelines([s1, s2, s3]);
  const newestFirst = computeTimelines([s3, s2, s1]); // demo storage unshifts newest-first
  assert.deepEqual(newestFirst, oldestFirst);
  const byIp = Object.fromEntries(newestFirst.map((t) => [t.ip, t]));
  assert.equal(byIp["192.168.1.1"].firstSeen, 100);
  assert.equal(byIp["192.168.1.1"].lastSeen, 300);
});

test("a schedule deleted while queued or done is pruned from the ledger (#124)", () => {
  const sched: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  const slot = new Date(2026, 11, 12, 3, 0).getTime();
  const ledger: ScheduleRunLedger = { done: { stale: "old" }, queued: {} };
  planScheduleTick([sched], slot + 10_000, ledger, true); // queue x
  assert.ok(ledger.queued["x"] !== undefined);
  planScheduleTick([], slot + 10_000, ledger, true); // schedule deleted
  assert.equal(ledger.queued["x"], undefined);
  assert.equal(ledger.done["stale"], undefined);
});

function withThrowingStorage(fn: () => void): void {
  (globalThis as any).localStorage = {
    getItem: (_k: string) => null,
    setItem: () => {
      throw new Error("quota exceeded");
    },
  };
  try {
    fn();
  } finally {
    delete (globalThis as any).localStorage;
  }
}

test("storage writes swallow quota errors instead of throwing (#124)", () => {
  const s: Schedule = { id: "x", name: "d", frequency: "daily", time: "03:00", paused: false };
  withThrowingStorage(() => {
    // Any throw escapes withThrowingStorage and fails this test.
    saveSchedules([s]);
    demoSaveSnapshot(snap("s", 100, ["192.168.1.1"]));
    demoSaveRetention(10);
  });
});
