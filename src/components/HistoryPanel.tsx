import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { loadHistory, clearHistory, type HistoryEntry } from "@/lib/history";
import {
  listSnapshots,
  loadSnapshot,
  deleteSnapshot,
  getRetention,
  setRetention,
  deviceTimelines,
  diffAgainstBaseline,
  computeScanDiff,
  loadSchedules,
  saveSchedules,
  type SnapshotSummary,
  type Schedule,
  type DiffResult,
  type ScanDiffDetail,
  type DeviceTimeline,
} from "@/lib/snapshot-api";
import { exportDiffReport, type DiffReport } from "@/lib/export";
import { isTauri } from "@/lib/backend";
import { sameHostInfo } from "@/lib/utils";
import { cn } from "@/lib/utils";
import { SnapshotTab } from "@/components/HistorySnapshotsTab";
import { DeviceTab } from "@/components/HistoryDevicesTab";
import { DeviceManagementTab } from "@/components/HistoryDeviceManagementTab";
import { ScheduleTab } from "@/components/HistorySchedulesTab";

interface HistoryPanelProps {
  open: boolean;
  version: number; // bump to force a reload (e.g. after a scan completes)
  onClose: () => void;
}

function timeAgo(timestamp: number): string {
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

type Tab = "scans" | "snapshots" | "devices" | "manage" | "schedules";

export function HistoryPanel({ open, version, onClose }: HistoryPanelProps) {
  const [entries, setEntries] = useState<HistoryEntry[]>([]);
  const [tab, setTab] = useState<Tab>("scans");
  const [snapshots, setSnapshots] = useState<SnapshotSummary[]>([]);
  const [timelines, setTimelines] = useState<DeviceTimeline[]>([]);
  const [retention, setRetentionState] = useState(20);
  const [baseId, setBaseId] = useState("");
  const [compId, setCompId] = useState("");
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [schedules, setSchedulesState] = useState<Schedule[]>([]);

  const refreshSnapshots = useCallback(async () => {
    try {
      const list = await listSnapshots();
      setSnapshots(list);
      setTimelines(await deviceTimelines());
      setRetentionState(await getRetention());
    } catch (e) {
      console.error("snapshot list failed", e);
    }
  }, []);

  useEffect(() => {
    if (open) {
      setEntries(loadHistory());
      setSchedulesState(loadSchedules());
      if (isTauri) void refreshSnapshots();
    }
  }, [open, version, refreshSnapshots]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const handleClear = () => {
    clearHistory();
    setEntries([]);
  };

  const runCompare = useCallback(async () => {
    if (!baseId || !compId) return;
    try {
      const [base, comp] = await Promise.all([loadSnapshot(baseId), loadSnapshot(compId)]);
      setDiff(diffAgainstBaseline(base, comp, sameHostInfo));
    } catch (e) {
      console.error("compare failed", e);
      setDiff(null);
    }
  }, [baseId, compId]);
  // Issue #171: deterministic diff report export with timestamp/scope/status.
  const handleExportDiff = useCallback(async (format: "csv" | "json" | "html") => {
    if (!baseId || !compId) return;
    try {
      const [base, comp] = await Promise.all([loadSnapshot(baseId), loadSnapshot(compId)]);
      const detail: ScanDiffDetail = computeScanDiff(base, comp, sameHostInfo);
      const report: DiffReport = {
        meta: {
          generatedAt: new Date().toISOString(),
          baseline: { label: base.subnet, status: base.status },
          candidate: { label: comp.subnet, status: comp.status },
          incompleteData: detail.incompleteData,
        },
        diff: detail,
      };
      exportDiffReport(report, format);
    } catch (e) {
      console.error("diff export failed", e);
    }
  }, [baseId, compId]);

  const handleDelete = useCallback(async (id: string) => {
    await deleteSnapshot(id);
    if (id === baseId) setBaseId("");
    if (id === compId) setCompId("");
    setDiff(null);
    void refreshSnapshots();
  }, [baseId, compId, refreshSnapshots]);

  const handleRetention = useCallback(async (value: number) => {
    const applied = await setRetention(value);
    setRetentionState(applied);
  }, []);

  const updateSchedules = useCallback((next: Schedule[]) => {
    saveSchedules(next);
    setSchedulesState(next);
  }, []);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border border-border bg-card shadow-xl"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Scan history"
      >
        <div className="flex items-center justify-between border-b border-border px-6 py-4">
          <div>
            <h2 className="text-lg font-medium">Scan history</h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {isTauri
                ? "Persistent snapshots, kept locally with bounded retention"
                : "Last entry kept locally (demo mode)"}
            </p>
          </div>
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close history">
            <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </Button>
        </div>

        {isTauri && (
          <div className="flex gap-1 border-b border-border px-6 pt-2" role="tablist">
            {(["scans", "snapshots", "devices", "manage", "schedules"] as Tab[]).map((t) => (
              <button
                key={t}
                role="tab"
                aria-selected={tab === t}
                onClick={() => setTab(t)}
                className={cn(
                  "rounded-t-md px-3 py-1.5 text-xs font-medium capitalize",
                  tab === t
                    ? "border border-b-0 border-border bg-background text-foreground"
                    : "text-muted-foreground hover:text-foreground"
                )}
              >
                {t}
              </button>
            ))}
          </div>
        )}

        <div className="max-h-[60vh] overflow-y-auto px-6 py-4">
          {isTauri && tab === "snapshots" ? (
            <SnapshotTab
              snapshots={snapshots}
              retention={retention}
              baseId={baseId}
              compId={compId}
              diff={diff}
              onBase={setBaseId}
              onComp={setCompId}
              onCompare={runCompare}
              onDelete={handleDelete}
              onRetention={handleRetention}
              onExportDiff={handleExportDiff}
            />
          ) : isTauri && tab === "devices" ? (
            <DeviceTab timelines={timelines} />
          ) : isTauri && tab === "manage" ? (
            <DeviceManagementTab version={version} />
          ) : isTauri && tab === "schedules" ? (
            <ScheduleTab schedules={schedules} onChange={updateSchedules} />
          ) : entries.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No scans recorded yet — run a scan and it will appear here.
            </p>
          ) : (
            <ul className="space-y-2">
              {entries.map((entry) => (
                <li
                  key={entry.id}
                  className="rounded-md border border-border bg-background px-3 py-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium">{entry.subnet}</span>
                    <span className="text-xs text-muted-foreground" title={new Date(entry.timestamp).toLocaleString()}>
                      {timeAgo(entry.timestamp)}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                    <span>{entry.hostCount} host{entry.hostCount === 1 ? "" : "s"}</span>
                    <span>{(entry.durationMs / 1000).toFixed(1)}s</span>
                    {entry.added > 0 && (
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-emerald-600 dark:text-emerald-400">+{entry.added}</Badge>
                    )}
                    {entry.modified > 0 && (
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-amber-600 dark:text-amber-400">~{entry.modified}</Badge>
                    )}
                    {entry.removed > 0 && (
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-destructive">−{entry.removed}</Badge>
                    )}
                    {entry.unchanged > 0 && (
                      <span className="text-[10px]">{entry.unchanged} unchanged</span>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {(!isTauri || tab === "scans") && entries.length > 0 && (
          <div className="flex items-center justify-end border-t border-border px-6 py-3">
            <Button variant="outline" onClick={handleClear}>
              Clear history
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
