// Snapshot browser + compare tab (issue #15).
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import type { SnapshotSummary, DiffResult } from "@/lib/snapshot-api";

function formatWhen(ts: number): string {
  return new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function statusBadgeClass(status: SnapshotSummary["status"]): string {
  switch (status) {
    case "complete":
      return "text-emerald-400 border-emerald-500/40";
    case "cancelled":
      return "text-amber-400 border-amber-500/40";
    default:
      return "text-red-400 border-red-500/40";
  }
}

export function SnapshotTab({
  snapshots,
  retention,
  baseId,
  compId,
  diff,
  onBase,
  onComp,
  onCompare,
  onDelete,
  onRetention,
  onExportDiff,
}: {
  snapshots: SnapshotSummary[];
  retention: number;
  baseId: string;
  compId: string;
  diff: DiffResult | null;
  onBase: (id: string) => void;
  onComp: (id: string) => void;
  onCompare: () => void;
  onDelete: (id: string) => void;
  onRetention: (n: number) => void;
  /** Issue #171: export the computed diff as HTML/CSV/JSON report. */
  onExportDiff?: (format: "csv" | "json" | "html") => void;
}) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 text-xs">
        <label className="text-muted-foreground">
          Keep last
          <input
            type="number"
            min={1}
            max={200}
            value={retention}
            onChange={(e) => onRetention(Number(e.target.value) || 1)}
            className="mx-1.5 w-16 rounded border border-border bg-background px-2 py-1 text-xs"
            aria-label="Snapshot retention limit"
          />
          snapshots (max 200)
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <select
          value={baseId}
          onChange={(e) => onBase(e.target.value)}
          className="rounded border border-border bg-background px-2 py-1.5"
          aria-label="Baseline snapshot"
        >
          <option value="">Baseline…</option>
          {snapshots.map((s) => (
            <option key={s.id} value={s.id}>
              {formatWhen(s.timestamp)} · {s.hostCount} hosts · {s.status}
            </option>
          ))}
        </select>
        <span className="text-muted-foreground">compare with</span>
        <select
          value={compId}
          onChange={(e) => onComp(e.target.value)}
          className="rounded border border-border bg-background px-2 py-1.5"
          aria-label="Comparison snapshot"
        >
          <option value="">Candidate…</option>
          {snapshots.map((s) => (
            <option key={s.id} value={s.id}>
              {formatWhen(s.timestamp)} · {s.hostCount} hosts · {s.status}
            </option>
          ))}
        </select>
        <Button variant="outline" size="sm" onClick={onCompare} disabled={!baseId || !compId}>
          Compare
        </Button>
      </div>

      {diff && (
        <div className="rounded-md border border-border bg-background px-3 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            {diff.added > 0 && <Badge variant="outline" className="text-emerald-400 border-emerald-500/40">+{diff.added} new</Badge>}
            {diff.modified > 0 && <Badge variant="outline" className="text-amber-400 border-amber-500/40">~{diff.modified} changed</Badge>}
            {diff.removalsTrustworthy ? (
              <Badge variant="outline" className="text-red-400 border-red-500/40">−{diff.removed} gone</Badge>
            ) : (
              <span className="text-muted-foreground italic">removals not counted — an incomplete scan never implies device loss</span>
            )}
            <span className="text-muted-foreground">{diff.unchanged} unchanged</span>
            {onExportDiff && (
              <div className="ml-auto flex gap-1">
                <Button variant="outline" size="sm" onClick={() => onExportDiff("html")}>HTML</Button>
                <Button variant="outline" size="sm" onClick={() => onExportDiff("csv")}>CSV</Button>
                <Button variant="outline" size="sm" onClick={() => onExportDiff("json")}>JSON</Button>
              </div>
            )}
          </div>
        </div>
      )}

      {snapshots.length === 0 ? (
        <p className="py-6 text-center text-sm text-muted-foreground">
          No snapshots yet — they are saved automatically after every scan.
        </p>
      ) : (
        <ul className="space-y-1.5">
          {snapshots.map((s) => (
            <li key={s.id} className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2">
              <div className="min-w-0 text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-mono truncate">{s.subnet}</span>
                  <Badge variant="outline" className={`px-1.5 py-0 text-[10px] ${statusBadgeClass(s.status)}`}>
                    {s.status}
                  </Badge>
                </div>
                <div className="mt-0.5 text-muted-foreground">
                  {formatWhen(s.timestamp)} · {s.hostCount} hosts · {(s.durationMs / 1000).toFixed(1)}s
                </div>
              </div>
              <Button variant="ghost" size="icon" className="h-7 w-7 shrink-0" onClick={() => onDelete(s.id)} aria-label={`Delete snapshot ${formatWhen(s.timestamp)}`}>
                <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                </svg>
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
