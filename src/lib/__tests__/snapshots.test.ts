import { test } from "node:test";
import assert from "node:assert/strict";
import {
  computeTimelines,
  diffAgainstBaseline,
  computeNextRun,
  isDueNow,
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
