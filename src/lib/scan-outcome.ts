// Scan completion pipeline (issue #15): turn a finished scan into a history
// entry + persisted snapshot, with cancelled-scan semantics. The decision
// logic lives in scan-outcome-pure.ts so it is unit-testable outside
// vite/Tauri (issue #95); this module keeps the Tauri persistence wrapper.
//
// A cancelled (stopped) scan returns only the hosts probed before the stop.
// Its removals are suppressed and it must not replace the trusted baseline,
// so a partial scan can never look like mass device loss.

import { recordScan } from "@/lib/history";
import { saveSnapshot } from "@/lib/snapshot-api";
import type { HostInfo } from "@/types";
import type { ScanResult } from "@/types";
import { buildScanOutcome, type ScanOutcome } from "./scan-outcome-pure";

export { buildScanOutcome };
export type { ScanOutcome };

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