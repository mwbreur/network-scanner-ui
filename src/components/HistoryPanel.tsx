"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { loadHistory, clearHistory, type HistoryEntry } from "@/lib/history";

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

export function HistoryPanel({ open, version, onClose }: HistoryPanelProps) {
  const [entries, setEntries] = useState<HistoryEntry[]>([]);

  useEffect(() => {
    if (open) setEntries(loadHistory());
  }, [open, version]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleClear = () => {
    clearHistory();
    setEntries([]);
  };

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
              Last {entries.length} scan{entries.length === 1 ? "" : "s"} (kept locally)
            </p>
          </div>
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close history">
            <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </Button>
        </div>

        <div className="max-h-[60vh] overflow-y-auto px-6 py-4">
          {entries.length === 0 ? (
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

        {entries.length > 0 && (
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
