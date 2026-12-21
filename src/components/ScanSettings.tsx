import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Ipv6Settings } from "@/components/Ipv6Settings";
import type { SelectedIpv6Prefix } from "@/lib/backend";
import { cn, parsePorts } from "@/lib/utils";

export const DEFAULT_PORTS = [22, 80, 443, 445, 3389, 8080];

interface ScanSettingsProps {
  open: boolean;
  initialPorts: number[] | null; // null = defaults
  initialSubnet: string | null; // null = auto-detect local /24
  initialMonitorInterval: number; // seconds between scans, 0 = off
  initialIpv6Prefixes: SelectedIpv6Prefix[]; // explicit v6 prefixes and optional interface scope
  /** Opt-in multicast discovery listeners (issue #46); off by default. */
  initialMdns: boolean;
  initialSsdp: boolean;
  /** OS-native scheduled scan state (issue #70); null while still loading. */
  schedulerStatus: import("@/lib/backend").OsSchedulerStatus | null;
  /** #125: non-null when the scheduler-status load failed (vs. still loading). */
  schedulerError?: string | null;
  /** Toggle the OS scheduler registration; called with the desired enabled state and the displayed time. */
  onSchedulerToggle: (enabled: boolean, time?: string) => void;
  /** #167: the user edited the schedule time while registered — re-register via the idempotent path. */
  onSchedulerTimeChange: (time: string) => void;
  onClose: () => void;
  onSave: (ports: number[] | null, subnet: string | null, monitorInterval: number, ipv6Prefixes: SelectedIpv6Prefix[], discovery: { mdns: boolean; ssdp: boolean }) => void;
}



export function ScanSettings({ open, initialPorts, initialSubnet, initialMonitorInterval, initialIpv6Prefixes, initialMdns, initialSsdp, schedulerStatus, schedulerError, onSchedulerToggle, onSchedulerTimeChange, onClose, onSave }: ScanSettingsProps) {
  const [portsText, setPortsText] = useState("");
  const [subnetText, setSubnetText] = useState("");
  // #167: schedule time exposed in the UI. Displayed value = user draft, else the
  // persisted config from scheduler.json, else a VISIBLE default (never a hidden constant).
  const [schedTimeDraft, setSchedTimeDraft] = useState<string | null>(null);
  const [monitorInterval, setMonitorInterval] = useState(0);
  const [ipv6Prefixes, setIpv6Prefixes] = useState<SelectedIpv6Prefix[]>([]);
  const [mdnsEnabled, setMdnsEnabled] = useState(initialMdns);
  const [ssdpEnabled, setSsdpEnabled] = useState(initialSsdp);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPortsText(initialPorts ? initialPorts.join(", ") : DEFAULT_PORTS.join(", "));
      setSubnetText(initialSubnet ?? "");
      setMonitorInterval(initialMonitorInterval);
      setIpv6Prefixes(initialIpv6Prefixes);
      setMdnsEnabled(initialMdns);
      setSsdpEnabled(initialSsdp);
      setError(null);
    }
    // Issue #77: sync ONLY on the closed→open transition. The initial* props
    // are deliberately NOT dependencies: parents commonly rebuild these
    // arrays/objects on every render, which used to re-run this effect and
    // silently discard the user's in-dialog edits mid-session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleSave = () => {
    const parsed = parsePorts(portsText);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const subnet = subnetText.trim() || null;
    onSave(parsed.ports, subnet, monitorInterval, ipv6Prefixes, { mdns: mdnsEnabled, ssdp: ssdpEnabled });
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      onClick={onClose}
    >
      <div
        className="flex max-h-[calc(100dvh_-_2rem_-_env(safe-area-inset-bottom))] w-full max-w-md flex-col rounded-lg border border-border bg-card p-6 shadow-xl"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Scan settings"
      >
        <h2 className="text-lg font-medium">Scan settings</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Applied to the next scan. Leave a field empty for defaults.
        </p>

        <div className="mt-4 min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain">
          <div>
            <label htmlFor="scan-ports" className="text-sm font-medium">
              Ports
            </label>
            <input
              id="scan-ports"
              value={portsText}
              onChange={(e) => { setPortsText(e.target.value); setError(null); }}
              placeholder="22, 80, 443, 445, 3389, 8080"
              className={cn(
                "mt-1.5 w-full rounded-md border bg-background px-3 py-2 font-mono text-sm",
                error ? "border-destructive" : "border-border focus:border-primary/50 focus:outline-none"
              )}
            />
            {error && <p className="mt-1 text-xs text-destructive">{error}</p>}
            <p className="mt-1 text-xs text-muted-foreground">
              Singles and ranges: 22, 80, 1-1024 — up to 4096 ports.
            </p>
          </div>

          <div>
            <label htmlFor="scan-subnet" className="text-sm font-medium">
              Subnet (/24 only)
            </label>
            <input
              id="scan-subnet"
              value={subnetText}
              onChange={(e) => setSubnetText(e.target.value)}
              placeholder="Auto-detect (local adapter /24)"
              className="mt-1.5 w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm focus:border-primary/50 focus:outline-none"
            />
            <p className="mt-1 text-xs text-muted-foreground">
              e.g. 192.168.1 or 10.0.5.0/24
            </p>
          </div>
          <div>
            <label htmlFor="scan-monitor" className="text-sm font-medium">
              Auto-scan interval
            </label>
            <select
              id="scan-monitor"
              value={monitorInterval}
              onChange={(e) => setMonitorInterval(Number(e.target.value))}
              className="mt-1.5 w-full rounded-md border border-border bg-background px-3 py-2 text-sm focus:border-primary/50 focus:outline-none"
            >
              <option value={0}>Off</option>
              <option value={60}>Every minute</option>
              <option value={300}>Every 5 minutes</option>
              <option value={900}>Every 15 minutes</option>
            </select>
            <p className="mt-1 text-xs text-muted-foreground">
              Re-scans automatically after each scan finishes.
            </p>
          </div>

          {/* IPv6 (issue #14): explicit prefix selection, swept after the v4 scan. */}
          <Ipv6Settings value={ipv6Prefixes} onChange={setIpv6Prefixes} />

          {/* Multicast discovery (issue #46): read-only listeners; a device that
              answers is merged as identity evidence, never claimed as "up". */}
          <div className="rounded-md border border-border p-3">
            <p className="text-sm font-medium">Multicast discovery</p>
            <div className="mt-2 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <label htmlFor="mdns-toggle" className="text-xs font-medium">mDNS listen</label>
                <p className="text-xs text-muted-foreground">
                  Passively listens to announcements on 224.0.0.251:5353 and identifies hosts by name. Read-only — nothing is sent.
                </p>
              </div>
              <input
                id="mdns-toggle"
                type="checkbox"
                checked={mdnsEnabled}
                onChange={(e) => setMdnsEnabled(e.target.checked)}
                className="h-4 w-4 shrink-0 accent-primary"
              />
            </div>
            <div className="mt-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <label htmlFor="ssdp-toggle" className="text-xs font-medium">SSDP / UPnP query</label>
                <p className="text-xs text-muted-foreground">
                  Sends one standard M-SEARCH to 239.255.255.250:1900 and collects device advertisements (routers, media servers).
                </p>
              </div>
              <input
                id="ssdp-toggle"
                type="checkbox"
                checked={ssdpEnabled}
                onChange={(e) => setSsdpEnabled(e.target.checked)}
                className="h-4 w-4 shrink-0 accent-primary"
              />
            </div>
          </div>
          {/* OS-native scheduled scans (issue #70/#74): this panel used to be
              misnested INSIDE the Cancel/Save button row (#77) — it belongs
              in the field stack, as a sibling of the other panels. */}
          <div className="rounded-md border border-border p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <label htmlFor="scheduler-toggle" className="text-sm font-medium">OS scheduled scans</label>
                <p className={`mt-0.5 text-xs ${schedulerError ? "text-destructive" : "text-muted-foreground"}`}>
                  {schedulerError
                    ? `Scheduler status unavailable — ${schedulerError}`
                    : schedulerStatus === null
                      ? "Checking scheduler…"
                      : schedulerStatus.registered
                        ? `Registered — ${schedulerStatus.platformNote}`
                        : "Not registered — enable to let the app wake itself daily and run one scan while closed."}
                </p>
              </div>
              <input
                id="scheduler-toggle"
                type="checkbox"
                checked={Boolean(schedulerStatus?.registered)}
                disabled={schedulerStatus === null}
                onChange={(e) => onSchedulerToggle(e.target.checked, schedTimeDraft ?? schedulerStatus?.time ?? "03:00")}
                className="h-4 w-4 shrink-0 accent-primary"
              />
            </div>
            <div className="mt-2 flex items-center gap-2">
              <label htmlFor="scheduler-time" className="text-xs text-muted-foreground">Daily at (local time)</label>
              <input
                id="scheduler-time"
                type="time"
                value={schedTimeDraft ?? schedulerStatus?.time ?? "03:00"}
                disabled={schedulerStatus === null}
                onChange={(e) => {
                  const v = e.target.value;
                  if (!v) return; // time inputs emit "" mid-edit — ignore partial values
                  setSchedTimeDraft(v);
                  if (schedulerStatus?.registered) onSchedulerTimeChange(v);
                }}
                className="rounded-md border border-input bg-background px-2 py-1 text-xs"
              />
            </div>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-between">
          <Button
            variant="ghost"
            onClick={() => { setPortsText(DEFAULT_PORTS.join(", ")); setSubnetText(""); setMonitorInterval(0); setIpv6Prefixes([]); setMdnsEnabled(false); setSsdpEnabled(false); setError(null); }}
          >
            Reset defaults
          </Button>
          <div className="flex gap-2">
            <Button variant="outline" onClick={onClose}>Cancel</Button>
            <Button onClick={handleSave}>Save</Button>
          </div>
        </div>
      </div>
    </div>
  );
}
