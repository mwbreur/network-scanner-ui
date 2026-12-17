// Pure scan-completion builder (issue #95 coverage): identical logic to the
// pipeline in scan-outcome.ts but free of runtime alias/side-effect deps so it
// compiles into the node:test build and stays unit-testable outside vite/Tauri.
//
// A cancelled (stopped) scan returns only the hosts probed before the stop.
// Its removals are suppressed and it must never look like mass device loss.

import type { HostInfo } from "../types";
import type { ScanResult } from "../types";
import type { Snapshot } from "./snapshot-api"; // type-only: erased at compile time
import { sameHostInfo } from "./utils";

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