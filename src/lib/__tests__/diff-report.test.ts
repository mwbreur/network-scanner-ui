// Regression tests for scan-diff report exports (issue #171): deterministic
// comparisons, incomplete-data handling, documented timestamp/scope/status.
// Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import { computeScanDiff, type Snapshot } from "../snapshots";
import { diffReportJson, diffReportCsv, diffReportHtml, type DiffReport } from "../export";
import { sameHostInfo } from "../utils";

function snap(id: string, hosts: Record<string, import("../../types").HostInfo>, status: Snapshot["status"] = "complete"): Snapshot {
  return { id, timestamp: 1_700_000_000_000, subnet: "192.168.1", durationMs: 1200, status, hostCount: Object.keys(hosts).length, hosts };
}

function host(ports: number[] = [22], services: Record<string, string> = { "22": "OpenSSH" }) {
  return { open_ports: ports, services, tls: null } as import("../../types").HostInfo;
}

const base = snap("b", {
  "192.168.1.2": host(),
  "192.168.1.5": host([80, 443], { "80": "nginx", "443": "nginx" }),
  "192.168.1.9": host(),
});

test("complete-vs-complete diff is deterministic and sorted", () => {
  const cand = snap("c", {
    "192.168.1.2": host([22, 443], { "22": "OpenSSH", "443": "nginx" }), // modified: +443 port/service
    "192.168.1.5": host([80, 443], { "80": "nginx", "443": "nginx" }),   // unchanged
    "192.168.1.7": host(),                                               // added
  });
  const d1 = computeScanDiff(base, cand, sameHostInfo);
  const d2 = computeScanDiff(base, cand, sameHostInfo);
  assert.deepEqual(d1, d2);
  assert.deepEqual(d1.added, ["192.168.1.7"]);
  assert.deepEqual(d1.removed, ["192.168.1.9"]);
  assert.equal(d1.counts.modified, 1);
  assert.equal(d1.counts.unchanged, 1);
  assert.equal(d1.incompleteData, false);
});

test("cancelled candidate never fabricates removals", () => {
  const cand = snap("c", { "192.168.1.2": host() }, "cancelled");
  const d = computeScanDiff(base, cand, sameHostInfo);
  assert.equal(d.removed, null);
  assert.equal(d.incompleteData, true);
  assert.equal(d.counts.added, 0);
});

test("cancelled baseline marks data incomplete too", () => {
  const d = computeScanDiff(snap("b", { "192.168.1.2": host() }, "cancelled"), snap("c", { "192.168.1.2": host() }), sameHostInfo);
  assert.equal(d.incompleteData, true);
  assert.equal(d.removed, null);
});

function report(): DiffReport {
  // candidate is cancelled so meta.incompleteData and the diff agree:
  // removals must be unknown, never fabricated.
  const cand = snap("c", { "192.168.1.2": host([22, 443]) }, "cancelled");
  return {
    meta: {
      generatedAt: "2026-12-20T10:00:00.000Z",
      baseline: { label: "192.168.1", status: "complete" },
      candidate: { label: "192.168.1", status: "cancelled" },
      incompleteData: true,
    },
    diff: computeScanDiff(base, cand, sameHostInfo),
  };
}

test("JSON report is byte-stable and documents scope + incomplete status", () => {
  const r = report();
  const j1 = diffReportJson(r);
  const j2 = diffReportJson(r);
  assert.equal(j1, j2);
  const parsed = JSON.parse(j1);
  assert.equal(parsed.generatedAt, "2026-12-20T10:00:00.000Z");
  assert.equal(parsed.scope.incompleteData, true);
  assert.equal(parsed.scope.candidate.status, "cancelled");
  assert.equal(parsed.removed, null);
});

test("CSV report carries meta rows and neutralizes formula prefixes", () => {
  const csv = diffReportCsv(report());
  assert.ok(csv.startsWith("\uFEFF"));
  assert.ok(csv.includes("generated_at,2026-12-20T10:00:00.000Z"));
  assert.ok(csv.includes("incomplete_data,yes"));
  assert.ok(csv.includes("removed-unknown")); // never claims removals
  const evil = { ...report(), diff: { ...report().diff, added: ["=cmd|'/c calc'!A0"] } };
  assert.ok(diffReportCsv(evil).includes("'=cmd"));
});

test("HTML report escapes content and flags incomplete data", () => {
  const html = diffReportHtml(report());
  assert.ok(html.includes("2026-12-20T10:00:00.000Z"));
  assert.ok(html.includes("Removals unknown"));
  assert.ok(html.includes("<b>incomplete data</b>"));
  const evil = diffReportHtml({ ...report(), diff: { ...report().diff, added: ["<script>x</script>"] } });
  assert.ok(!evil.includes("<script>x</script>"));
  assert.ok(evil.includes("&lt;script&gt;"));
});