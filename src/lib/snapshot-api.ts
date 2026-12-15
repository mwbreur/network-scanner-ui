// Snapshot storage API: real Tauri commands on the desktop, a localStorage
// fallback in the browser demo. Pure logic lives in ./snapshots.

import { invoke } from "@tauri-apps/api/core";
import { isTauri } from "@/lib/backend";
import { demoLoadSnapshots, demoSaveSnapshot, demoLoadRetention, demoSaveRetention, computeTimelines, type Snapshot, type SnapshotSummary, type DeviceTimeline } from "@/lib/snapshots";

// Re-export the pure API surface so consumers only import this module.
export {
  diffAgainstBaseline,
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
} from "@/lib/snapshots";
export type { Snapshot, SnapshotSummary, DeviceTimeline };

export async function listSnapshots(): Promise<SnapshotSummary[]> {
  if (isTauri) {
    const rows = await invoke<any[]>("list_snapshots");
    return rows.map((r) => ({ ...r, durationMs: r.duration_ms, hostCount: r.host_count }));
  }
  return demoLoadSnapshots().map(({ id, timestamp, subnet, status, hostCount, durationMs }) => ({
    id, timestamp, subnet, status, hostCount, durationMs,
  }));
}

export async function loadSnapshot(id: string): Promise<Snapshot> {
  if (isTauri) {
    const s = await invoke<any>("load_snapshot", { id });
    return { ...s, durationMs: s.duration_ms, hostCount: s.host_count };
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
  localStorage.setItem("nsr-snapshots", JSON.stringify(demoLoadSnapshots().filter((s) => s.id !== id)));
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
    return rows.map((r) => ({ ip: r.ip, firstSeen: r.first_seen, lastSeen: r.last_seen, appearances: r.appearances }));
  }
  const snaps = demoLoadSnapshots().sort((a, b) => a.timestamp - b.timestamp);
  return computeTimelines(snaps);
}
