// Snapshot storage API: real Tauri commands on the desktop, a localStorage
// fallback in the browser demo. Pure logic lives in ./snapshots.

import { invoke } from "@tauri-apps/api/core";
import { snapshotSummaryFromWire, snapshotFromWire, timelineFromWire } from "@/lib/wire";
import { isTauri } from "@/lib/backend";
import { demoLoadSnapshots, demoSaveSnapshot, demoDeleteSnapshot, demoLoadRetention, demoSaveRetention, computeTimelines, type Snapshot, type SnapshotSummary, type DeviceTimeline } from "@/lib/snapshots";

// Re-export the pure API surface so consumers only import this module.
export {
  diffAgainstBaseline,
  computeScanDiff,
  loadSchedules,
  saveSchedules,
  computeNextRun,
  isDueNow,
  planScheduleTick,
  slotKeyOf,
  type ScheduleRunLedger,
  type ScheduleTickPlan,
  type SnapshotStatus,
  type Schedule,
  type ScheduleFrequency,
  type DiffResult,
  type ScanDiffDetail,
  type ScanDiffChange,
} from "@/lib/snapshots";
export type { Snapshot, SnapshotSummary, DeviceTimeline };

export async function listSnapshots(): Promise<SnapshotSummary[]> {
  if (isTauri) {
    const rows = await invoke<any[]>("list_snapshots");
    return rows.map(snapshotSummaryFromWire);
  }
  return demoLoadSnapshots().map(({ id, timestamp, subnet, status, hostCount, durationMs }) => ({
    id, timestamp, subnet, status, hostCount, durationMs,
  }));
}

export async function loadSnapshot(id: string): Promise<Snapshot> {
  if (isTauri) {
    const s = await invoke<any>("load_snapshot", { id });
    return snapshotFromWire(s);
  }
  const found = demoLoadSnapshots().find((s) => s.id === id);
  if (!found) throw new Error(`Snapshot '${id}' not found`);
  return found;
}

export async function saveSnapshot(snap: Snapshot): Promise<void> {
  if (isTauri) {
    await invoke("save_snapshot", {
      snapshotJson: JSON.stringify({
        id: snap.id,
        timestamp: snap.timestamp,
        subnet: snap.subnet,
        duration_ms: snap.durationMs,
        status: snap.status,
        host_count: snap.hostCount,
        hosts: snap.hosts,
      }),
    });
    return;
  }
  demoSaveSnapshot(snap);
}

export async function deleteSnapshot(id: string): Promise<void> {
  if (isTauri) {
    await invoke("delete_snapshot", { id });
    return;
  }
  // Single-source the demo key inside snapshots.ts and reuse its guarded load,
  // instead of re-implementing storage with a duplicated literal here.
  demoDeleteSnapshot(id);
}

export async function getRetention(): Promise<number> {
  if (isTauri) return invoke<number>("get_snapshot_retention");
  return demoLoadRetention();
}

export async function setRetention(n: number): Promise<number> {
  if (isTauri) return invoke<number>("set_snapshot_retention", { retention: n });
  demoSaveRetention(n);
  return n;
}

export async function deviceTimelines(): Promise<DeviceTimeline[]> {
  if (isTauri) {
    const rows = await invoke<any[]>("snapshot_device_timelines");
    return rows.map(timelineFromWire);
  }
  const snaps = demoLoadSnapshots().sort((a, b) => a.timestamp - b.timestamp);
  return computeTimelines(snaps);
}
