// Local, opt-in schedule runner (issue #15).
//
// Polls every 15s while the app is open and fires exactly one scan per due
// schedule window. Missed runs never produce catch-up bursts: isDueNow only
// matches the *current* slot and no missed-run state is ever recorded, so a
// laptop waking from sleep simply finds the next upcoming slot.

import { useEffect, useRef } from "react";
import { isDueNow, loadSchedules } from "@/lib/snapshot-api";
import { isTauri } from "@/lib/backend";

export function useScheduleRunner(isScanning: boolean, startScan: () => void): void {
  const startRef = useRef(startScan);
  startRef.current = startScan;
  const scanningRef = useRef(isScanning);
  scanningRef.current = isScanning;

  useEffect(() => {
    if (!isTauri) return; // scheduling automation is desktop-only for now
    const lastRunRef = { current: 0 };
    const tick = () => {
      if (scanningRef.current) return;
      const now = Date.now();
      for (const sched of loadSchedules()) {
        if (!isDueNow(sched, now)) continue;
        if (now - lastRunRef.current < 60_000) continue; // one run per window
        lastRunRef.current = now;
        startRef.current();
        break;
      }
    };
    const id = setInterval(tick, 15_000);
    return () => clearInterval(id);
  }, []);
}
