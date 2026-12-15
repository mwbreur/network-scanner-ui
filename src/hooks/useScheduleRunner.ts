// Opt-in scheduled scans (issue #15). Every enabled schedule fires exactly once
// per due window (issue #40): schedules that come due while another scan is
// running are queued and started in order once it finishes; a queued schedule
// whose window expires before its turn is dropped and surfaced via onSkipped
// instead of vanishing silently. Missed runs never produce catch-up bursts:
// the ledger remembers which slot already ran, and isDueNow only fires inside
// the configured minute window, so a laptop waking from sleep triggers at most
// one scan per schedule.
import { useEffect, useRef } from "react";
import { loadSchedules, planScheduleTick, type ScheduleRunLedger } from "@/lib/snapshot-api";

export interface ScheduleRunnerOptions {
  /** Called with the names of schedules whose window expired while queued. */
  onSkipped?: (names: string[]) => void;
}

export function useScheduleRunner(
  isScanning: boolean,
  startScan: () => Promise<void>,
  options?: ScheduleRunnerOptions
) {
  const scanningRef = useRef(isScanning);
  scanningRef.current = isScanning;
  const startScanRef = useRef(startScan);
  startScanRef.current = startScan;
  const onSkippedRef = useRef(options?.onSkipped);
  onSkippedRef.current = options?.onSkipped;
  // Ledger of what already ran / is waiting; survives across ticks and re-renders.
  const ledgerRef = useRef<ScheduleRunLedger>({ done: {}, queued: {} });

  useEffect(() => {
    const tick = () => {
      const schedules = loadSchedules();
      const plan = planScheduleTick(schedules, Date.now(), ledgerRef.current, scanningRef.current);
      if (plan.dropped.length > 0) {
        const names = plan.dropped
          .map((id) => schedules.find((s) => s.id === id)?.name ?? id);
        onSkippedRef.current?.(names);
      }
      if (plan.start) void startScanRef.current();
    };
    tick();
    const id = setInterval(tick, 15_000);
    return () => clearInterval(id);
  }, []);
}