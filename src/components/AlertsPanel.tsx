// Monitoring alert timeline + rule controls (issue #11). Shows the deduplicated
// alert events with acknowledge/mute controls and per-category toggles.

"use client";

import { useEffect } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import {
  DEFAULT_ALERT_RULES,
  type AlertKind,
  type AlertRules,
  type AlertState,
} from "@/lib/alerts";

const KIND_META: Record<AlertKind, { label: string; color: string; icon: string }> = {
  "new-device":    { label: "New device",     color: "text-emerald-400", icon: "+" },
  "device-offline":{ label: "Offline",        color: "text-red-400",     icon: "!" },
  "service-change":{ label: "Service change", color: "text-amber-400",   icon: "~" },
  "tls-expiry":    { label: "TLS expiry",     color: "text-sky-400",     icon: "T" },
};

function timeAgo(timestamp: number): string {
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

interface AlertsPanelProps {
  open: boolean;
  state: AlertState;
  rules: AlertRules;
  onClose: () => void;
  onRulesChange: (rules: AlertRules) => void;
  onAcknowledge: (id?: string) => void;
  onClear: () => void;
}

export function AlertsPanel({ open, state, rules, onClose, onRulesChange, onAcknowledge, onClear }: AlertsPanelProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const events = [...state.events].reverse(); // newest first
  const unacked = events.filter(e => !e.acked).length;

  const toggleNotificationSupport = async () => {
    if (rules.notifications) {
      onRulesChange({ ...rules, notifications: false });
      return;
    }
    if (typeof Notification !== "undefined" && Notification.permission !== "granted") {
      try { await Notification.requestPermission(); } catch { /* optional */ }
    }
    onRulesChange({ ...rules, notifications: true });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={onClose}>
      <div
        className="flex max-h-[85vh] w-full max-w-lg flex-col rounded-lg border border-border bg-card shadow-xl"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Monitoring alerts"
      >
        <div className="flex items-center justify-between border-b border-border p-4">
          <div>
            <h2 className="text-lg font-medium">Monitoring alerts</h2>
            <p className="text-xs text-muted-foreground">
              {unacked > 0 ? `${unacked} unacknowledged` : "All caught up"} · deduplicated per device with cooldown
            </p>
          </div>
          <div className="flex gap-2">
            {events.length > 0 && (
              <>
                <Button variant="outline" size="sm" onClick={() => onAcknowledge()} disabled={unacked === 0}>Ack all</Button>
                <Button variant="ghost" size="sm" onClick={onClear}>Clear</Button>
              </>
            )}
            <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close">✕</Button>
          </div>
        </div>

        {/* Timeline */}
        <div className="flex-1 overflow-y-auto p-4">
          {events.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No alerts yet. They appear here when scans finish — new devices, consecutive misses, service changes or expiring certificates.
            </p>
          ) : (
            <ul className="space-y-2">
              {events.map((ev) => {
                const meta = KIND_META[ev.kind];
                return (
                  <li key={ev.id} className={cn("flex items-start gap-3 rounded-md border border-border bg-background px-3 py-2", ev.acked && "opacity-50")}>
                    <span className={cn("mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[10px] font-bold", ev.acked ? "border-border" : "border-current", meta.color)}>
                      {meta.icon}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className={cn("px-1.5 py-0 text-[10px]", meta.color)}>{meta.label}</Badge>
                        <span className="font-mono text-xs">{ev.ip}</span>
                        <span className="ml-auto shrink-0 text-[10px] text-muted-foreground">{timeAgo(ev.timestamp)}</span>
                      </div>
                      <p className="mt-0.5 break-words text-xs text-muted-foreground">{ev.message}</p>
                    </div>
                    {!ev.acked && (
                      <button className="shrink-0 text-xs text-muted-foreground hover:text-foreground" onClick={() => onAcknowledge(ev.id)} aria-label={`Acknowledge alert for ${ev.ip}`}>
                        ack
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Rule controls */}
        <div className="border-t border-border p-4">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Alert rules</h3>
          <div className="mt-2 grid grid-cols-2 gap-2 text-sm">
            {(Object.keys(KIND_META) as AlertKind[]).map((kind) => {
              const key = kind === "new-device" ? "newDevice" : kind === "device-offline" ? "offline" : kind === "service-change" ? "serviceChange" : "tlsExpiry";
              return (
                <label key={kind} className="flex cursor-pointer items-center gap-2">
                  <input type="checkbox" className="accent-primary" checked={rules[key]} onChange={(e) => onRulesChange({ ...rules, [key]: e.target.checked })} />
                  {KIND_META[kind].label}
                </label>
              );
            })}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <label className="flex items-center gap-1.5">
              Offline after
              <input
                type="number" min={1} max={20}
                value={rules.missThreshold}
                onChange={(e) => onRulesChange({ ...rules, missThreshold: Math.max(1, Number(e.target.value) || 1) })}
                className="w-14 rounded border border-border bg-background px-1.5 py-0.5 text-center font-mono"
                aria-label="Consecutive misses before offline alert"
              />
              missed scans
            </label>
            <label className="flex items-center gap-1.5">
              Cooldown
              <select
                value={rules.cooldownMs}
                onChange={(e) => onRulesChange({ ...rules, cooldownMs: Number(e.target.value) })}
                className="rounded border border-border bg-background px-1.5 py-0.5"
                aria-label="Alert cooldown"
              >
                <option value={600000}>10 min</option>
                <option value={3600000}>1 hour</option>
                <option value={86400000}>24 hours</option>
              </select>
            </label>
            <label className="flex items-center gap-1.5">
              TLS windows
              <input
                type="text"
                value={rules.tlsDayBuckets.join("/")}
                onChange={(e) => {
                  const buckets = e.target.value.split("/").map(Number).filter(n => Number.isInteger(n) && n > 0 && n <= 365);
                  if (buckets.length > 0) onRulesChange({ ...rules, tlsDayBuckets: buckets });
                }}
                className="w-20 rounded border border-border bg-background px-1.5 py-0.5 text-center font-mono"
                aria-label="TLS expiry day windows, slash-separated"
              />
              days
            </label>
            <button
              onClick={toggleNotificationSupport}
              className={cn("rounded border px-2 py-0.5", rules.notifications ? "border-primary/50 text-primary" : "border-border")}
            >
              {rules.notifications ? "Desktop notifications: on" : "Desktop notifications: off"}
            </button>
            <button onClick={() => onRulesChange({ ...DEFAULT_ALERT_RULES })} className="ml-auto underline hover:no-underline">
              Reset rules
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
