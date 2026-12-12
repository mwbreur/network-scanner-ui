// Scan completion pipeline (issue #15): turn a finished scan into a history
// entry + persisted snapshot, with cancelled-scan semantics.
//
// A cancelled (stopped) scan returns only the hosts probed before the stop.
// Its removals are suppressed and it must not replace the trusted baseline,
// so a partial scan can never look like mass device loss.

import { recordScan } from "@/lib/history";
import { saveSnapshot, type Snapshot } from "@/lib/snapshot-api";
import { sameHostInfo } from "@/lib/utils";
import type { HostInfo } from "@/types";
import type { ScanResult } from "@/types";

export interface ScanOutcome {
  added: number;
  modified: number;
  unchanged: number;
  removed: number;
}

/** Build the history summary + snapshot for one finished scan. */
export function buildScanOutcome(
  result: ScanResult,
  baseline: Record<string, HostInfo>,
  cancelled: boolean,
): { counts: ScanOutcome; snapshot: Snapshot } {
  let added = 0, modified = 0, unchanged = 0;
  for (const [ip, info] of Object.entries(result.hosts)) {
    const before = baseline[ip];
    if (!before) { added++; continue; }
    if (sameHostInfo(before, info)) unchanged++;
    else modified++;
  }
  const removed = cancelled
    ? 0
    : Object.keys(baseline).filter(ip => !(ip in result.hosts)).length;

  const snapshot: Snapshot = {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: Date.now(),
    subnet: result.subnet,
    durationMs: result.scanTime,
    status: cancelled ? "cancelled" : "complete",
    hostCount: Object.keys(result.hosts).length,
    hosts: result.hosts,
  };
  return { counts: { added, modified, unchanged, removed }, snapshot };
}

/** Persist one finished scan: local history entry + inventory snapshot. */
export function persistScanOutcome(
  result: ScanResult,
  baseline: Record<string, HostInfo>,
  cancelled: boolean,
): ScanOutcome {
  const { counts, snapshot } = buildScanOutcome(result, baseline, cancelled);
  recordScan({
    timestamp: snapshot.timestamp,
    subnet: result.subnet,
    hostCount: snapshot.hostCount,
    durationMs: result.scanTime,
    ...counts,
  });
  void saveSnapshot(snapshot).catch(e => console.error("snapshot save failed", e));
  return counts;
}
