// Monitoring alert timeline + rule controls (issue #11). Shows the deduplicated
// alert events with acknowledge/mute controls and per-category toggles.


import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import {
  DEFAULT_ALERT_RULES,
  type AlertKind,
  type AlertRules,
  type AlertState,
} from "@/lib/alerts";
import { retryableDeliveries, webhookConfigured, webhookDisplayTarget, type DeliveryRecord, type RulesConfig } from "@/lib/alert-rules";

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
  /** Issue #171 surfaces. */
  ruleConfig: RulesConfig;
  deliveries: DeliveryRecord[];
  onRuleConfigChange: (cfg: RulesConfig) => void;
  onTestRule: (ruleId: string) => void;
  onTestWebhook: () => void;
  onRetryDelivery: (record: DeliveryRecord) => void;
  /** Issue #209: save/clear the webhook URL (OS credential store on desktop). */
  onSaveWebhookUrl: (url: string | null) => Promise<"keyring" | "local" | "cleared">;
}

export function AlertsPanel({ open, state, rules, onClose, onRulesChange, onAcknowledge, onClear, ruleConfig, deliveries, onRuleConfigChange, onTestRule, onTestWebhook, onRetryDelivery, onSaveWebhookUrl }: AlertsPanelProps) {
  // Issue #209: the webhook URL is write-only in the UI (like the SNMP
  // community). The draft exists only until Save; a stored URL is shown as
  // its host, never in full.
  const [webhookDraft, setWebhookDraft] = useState("");
  const [webhookNote, setWebhookNote] = useState<string | null>(null);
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
        {/* Configurable rules + delivery history (issue #171) */}
        <div className="border-t border-border p-4">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Alert rules (#171)</h3>
          <ul className="mt-2 space-y-1.5">
            {ruleConfig.rules.map((rule) => (
              <li key={rule.id} className="flex items-center gap-2 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs">
                <input
                  type="checkbox"
                  className="accent-primary"
                  checked={rule.enabled}
                  onChange={(e) => onRuleConfigChange({ ...ruleConfig, rules: ruleConfig.rules.map((r) => r.id === rule.id ? { ...r, enabled: e.target.checked } : r) })}
                  aria-label={`Enable rule ${rule.name}`}
                />
                <Badge variant="outline" className={cn("px-1.5 py-0 text-[10px]",
                  rule.severity === "critical" ? "text-red-400 border-red-500/40" : rule.severity === "warning" ? "text-amber-400 border-amber-500/40" : "text-sky-400 border-sky-500/40")}>
                  {rule.severity}
                </Badge>
                <span className="min-w-0 flex-1 truncate">{rule.name}</span>
                <button className="underline hover:no-underline text-muted-foreground" onClick={() => onTestRule(rule.id)}>
                  test
                </button>
              </li>
            ))}
          </ul>
          <label className="mt-2 flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              className="accent-primary"
              checked={ruleConfig.quietHours.enabled}
              onChange={(e) => onRuleConfigChange({ ...ruleConfig, quietHours: { ...ruleConfig.quietHours, enabled: e.target.checked } })}
            />
            Quiet hours {String(ruleConfig.quietHours.startHour).padStart(2, "0")}:00–{String(ruleConfig.quietHours.endHour).padStart(2, "0")}:00 (rules that respect them stay silent)
          </label>
          {/* Notification channels (#171): desktop/toast always available;
              webhook optional, local-first — nothing leaves the device until a
              URL is set. Credential note (#209): on desktop the URL lives in the OS
              credential store; the field is write-only (see README). */}
          <div className="mt-3 rounded-md border border-border bg-background p-2.5 text-xs">
            <h4 className="font-medium uppercase tracking-wide text-muted-foreground">Notification channels</h4>
            <p className="mt-1 text-muted-foreground">Desktop notification (app) · in-app toast (browser) — always on.</p>
            <label className="mt-2 flex items-center gap-2">
              <input
                type="checkbox"
                className="accent-primary"
                checked={ruleConfig.channels.webhookEnabled}
                onChange={(e) => onRuleConfigChange({ ...ruleConfig, channels: { ...ruleConfig.channels, webhookEnabled: e.target.checked } })}
              />
              Webhook (generic JSON POST)
            </label>
            <div className="mt-1.5 flex items-center gap-1.5">
              <input
                type="password"
                autoComplete="off"
                className="min-w-0 flex-1 rounded border border-border bg-card px-2 py-1 font-mono text-[11px]"
                placeholder={webhookConfigured(ruleConfig.channels)
                  ? `Stored for ${webhookDisplayTarget(ruleConfig.channels)} — paste a new URL to replace it`
                  : "Paste webhook URL, then Save"}
                value={webhookDraft}
                onChange={(e) => setWebhookDraft(e.target.value)}
                aria-label="Webhook URL"
              />
              <Button
                variant="outline"
                size="sm"
                disabled={webhookDraft.trim() === ""}
                onClick={() => {
                  const url = webhookDraft.trim();
                  if (!url) return;
                  void onSaveWebhookUrl(url).then((where) => {
                    setWebhookDraft("");
                    setWebhookNote(where === "keyring"
                      ? "Saved to your operating system's credential store."
                      : "Credential store unavailable here — saved in this app's local storage instead.");
                  });
                }}
              >
                Save
              </Button>
              {webhookConfigured(ruleConfig.channels) && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    void onSaveWebhookUrl(null).then(() => {
                      setWebhookDraft("");
                      setWebhookNote("Webhook URL removed.");
                    });
                  }}
                >
                  Clear
                </Button>
              )}
              <Button variant="outline" size="sm" onClick={onTestWebhook}>Test</Button>
            </div>
            <p className="mt-1 text-muted-foreground">
              {webhookNote ?? (ruleConfig.channels.webhookUrlInKeyring
                ? `Stored in your operating system's credential store (${webhookDisplayTarget(ruleConfig.channels)}); the full URL is never shown, logged, or kept in local storage.`
                : webhookConfigured(ruleConfig.channels)
                  ? "Currently in this app's local storage (browser demo or credential store unavailable); secrets are redacted in history and logs."
                  : "On desktop the URL is stored in your operating system's credential store, not in local storage. Nothing is sent anywhere until you enable the channel.")}
            </p>
          </div>
          {deliveries.length > 0 && (
            <>
              <h3 className="mt-3 text-xs font-medium uppercase tracking-wide text-muted-foreground">Delivery history</h3>
              <ul className="mt-1.5 space-y-1">
                {deliveries.map((d) => {
                  const retryable = retryableDeliveries(deliveries).some((r) => r.id === d.id);
                  return (
                    <li key={d.id} className="flex items-center gap-2 text-xs">
                      <span className={cn("font-mono", d.status === "delivered" ? "text-emerald-400" : d.status === "failed" ? "text-red-400" : "text-amber-400")}>
                        {d.status}
                      </span>
                      <span className="text-muted-foreground">{d.channel}</span>
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">{d.target}{d.error ? ` — ${d.error}` : ""}</span>
                      <span className="shrink-0 text-muted-foreground">×{d.attempts}</span>
                      {retryable && (
                        <button className="underline hover:no-underline" onClick={() => onRetryDelivery(d)}>retry</button>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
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
