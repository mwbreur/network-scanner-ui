import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Ipv6Settings } from "@/components/Ipv6Settings";
import type { SelectedIpv6Prefix } from "@/lib/backend";
import { previewAdvancedWorkload } from "@/lib/backend";
import {
  estimateWorkload,
  needsScopeConfirmation,
  validateAdvancedBounds,
  parseExclusionLines,
  exportPortList,
  importPortList,
  TIMEOUT_PRESETS,
  PORT_PRESETS,
  UDP_SERVICES,
  type AdvancedOptions,
  type UdpServiceName,
  type WorkloadEstimate,
} from "@/lib/scan-advanced";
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
  /** Issue #168: previously saved advanced knobs; null/undefined = defaults. */
  initialAdvanced?: AdvancedOptions | null;
  /** Toggle the OS scheduler registration; called with the desired enabled state and the displayed time. */
  onSchedulerToggle: (enabled: boolean, time?: string) => void;
  /** #167: the user edited the schedule time while registered — re-register via the idempotent path. */
  onSchedulerTimeChange: (time: string) => void;
  onClose: () => void;
  onSave: (ports: number[] | null, subnet: string | null, monitorInterval: number, ipv6Prefixes: SelectedIpv6Prefix[], discovery: { mdns: boolean; ssdp: boolean }, advanced: AdvancedOptions) => void;
}



export function ScanSettings({ open, initialPorts, initialSubnet, initialMonitorInterval, initialIpv6Prefixes, initialMdns, initialSsdp, initialAdvanced, schedulerStatus, schedulerError, onSchedulerToggle, onSchedulerTimeChange, onClose, onSave }: ScanSettingsProps) {
  const [portsText, setPortsText] = useState("");
  const [subnetText, setSubnetText] = useState("");
  // #167: schedule time exposed in the UI. Displayed value = user draft, else the
  // persisted config from scheduler.json, else a VISIBLE default (never a hidden constant).
  const [schedTimeDraft, setSchedTimeDraft] = useState<string | null>(null);
  // Issue #168: Advanced section state. Empty strings mean "use backend default".
  const [advOpen, setAdvOpen] = useState(false);
  const [timeoutPreset, setTimeoutPreset] = useState("");
  const [connectMs, setConnectMs] = useState("");
  const [bannerMs, setBannerMs] = useState("");
  const [hostConc, setHostConc] = useState("");
  const [probeConc, setProbeConc] = useState("");
  const [udpSel, setUdpSel] = useState<Set<UdpServiceName>>(new Set());
  const [icmpEcho, setIcmpEcho] = useState(false);
  const [exclusionsText, setExclusionsText] = useState("");
  const [portPreset, setPortPreset] = useState("");
  const [importText, setImportText] = useState("");
  const [scopeConfirmed, setScopeConfirmed] = useState(false);
  const [preview, setPreview] = useState<WorkloadEstimate | null>(null);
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
      // Issue #168: seed advanced knobs from the previously saved options.
      const adv = initialAdvanced ?? {};
      setTimeoutPreset("");
      setConnectMs(adv.tcpConnectTimeoutMs != null ? String(adv.tcpConnectTimeoutMs) : "");
      setBannerMs(adv.bannerReadTimeoutMs != null ? String(adv.bannerReadTimeoutMs) : "");
      setHostConc(adv.hostConcurrency != null ? String(adv.hostConcurrency) : "");
      setProbeConc(adv.probeConcurrency != null ? String(adv.probeConcurrency) : "");
      setUdpSel(new Set(adv.udpServices ?? []));
      setIcmpEcho(Boolean(adv.icmpEcho));
      setExclusionsText((adv.exclusions ?? []).join("\n"));
      setPortPreset("");
      setImportText("");
      setScopeConfirmed(false);
      setPreview(null);
      setError(null);
    }
    // Issue #77: sync ONLY on the closed→open transition. The initial* props
    // are deliberately NOT dependencies: parents commonly rebuild these
    // arrays/objects on every render, which used to re-run this effect and
    // silently discard the user's in-dialog edits mid-session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  // Issue #168: live workload preview via the backend command (demo mode falls
  // back to the identical local formula inside previewAdvancedWorkload).
  useEffect(() => {
    if (!open || !advOpen) return;
    const parsed = parsePorts(portsText);
    if ("error" in parsed) return;
    let alive = true;
    void previewAdvancedWorkload(buildAdvanced(), 254, (parsed.ports ?? []).length).then((p) => {
      if (alive) setPreview(p);
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, advOpen, portsText, connectMs, bannerMs, hostConc, probeConc, udpSel, icmpEcho, exclusionsText]);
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
    // Issue #168: advanced knobs travel with the scan options and are
    // re-validated by the Rust backend on every scan.
    const advanced = buildAdvanced();
    const bounds = validateAdvancedBounds(advanced);
    if ("error" in bounds) {
      setError(bounds.error);
      return;
    }
    const exclusionCheck = parseExclusionLines(advanced.exclusions ?? []);
    if ("error" in exclusionCheck) {
      setError(exclusionCheck.error);
      return;
    }
    // Explicit scope confirmation for larger ranges (issue #168 safety).
    const estimate = estimateWorkload(254, (parsed.ports ?? []).length, advanced);
    if (needsScopeConfirmation(estimate) && !scopeConfirmed) {
      setError(`Scope confirmation required: this scan would send ~${estimate.tcpProbes + estimate.udpProbes} probes across ${estimate.hostCount} hosts. Tick "Confirm scan scope" in the Advanced section.`);
      return;
    }
    onSave(parsed.ports ?? [], subnet, monitorInterval, ipv6Prefixes, { mdns: mdnsEnabled, ssdp: ssdpEnabled }, advanced);
    onClose();
  };

  // Issue #168 helpers: collect the Advanced draft into the wire shape.
  const buildAdvanced = (): AdvancedOptions => ({
    tcpConnectTimeoutMs: connectMs.trim() === "" ? null : Number(connectMs),
    bannerReadTimeoutMs: bannerMs.trim() === "" ? null : Number(bannerMs),
    hostConcurrency: hostConc.trim() === "" ? null : Number(hostConc),
    probeConcurrency: probeConc.trim() === "" ? null : Number(probeConc),
    udpServices: [...udpSel],
    icmpEcho,
    exclusions: exclusionsText.split("\n").map((s) => s.trim()).filter(Boolean),
  });

  const applyTimeoutPreset = (name: string) => {
    setTimeoutPreset(name);
    const preset = TIMEOUT_PRESETS.find((p) => p.name === name);
    if (preset) {
      setConnectMs(String(preset.connectMs));
      setBannerMs(String(preset.bannerMs));
    }
  };

  const applyPortPreset = (name: string) => {
    setPortPreset(name);
    const ports = PORT_PRESETS[name];
    if (ports) setPortsText(ports.join(", "));
  };

  const exportPorts = () => {
    const parsed = parsePorts(portsText);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const text = exportPortList(parsed.ports ?? []);
    setImportText(text);
    void navigator.clipboard?.writeText(text).catch(() => {});
  };

  const importPorts = () => {
    const result = importPortList(importText);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    setPortsText(result.ports.join(", "));
    setPortPreset("");
    setError(null);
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
          {/* Issue #168: everything beyond the basic ports/subnet dialog,
              grouped under one Advanced section; basic mode stays simple. */}
          <details className="rounded-md border border-border p-3" open={advOpen} onToggle={(e) => setAdvOpen((e.target as HTMLDetailsElement).open)}>
            <summary className="cursor-pointer select-none text-sm font-medium">Advanced scan settings</summary>
            <div className="mt-3 space-y-3">
              <div>
                <label htmlFor="adv-timeout-preset" className="text-xs font-medium">Timeout preset</label>
                <select id="adv-timeout-preset" value={timeoutPreset} onChange={(e) => applyTimeoutPreset(e.target.value)} className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm">
                  <option value="">Custom</option>
                  {TIMEOUT_PRESETS.map((p) => (
                    <option key={p.name} value={p.name}>{p.name} ({p.connectMs}/{p.bannerMs} ms)</option>
                  ))}
                </select>
                <div className="mt-2 grid grid-cols-2 gap-2">
                  <div>
                    <label htmlFor="adv-connect" className="text-xs text-muted-foreground">Connect timeout (ms)</label>
                    <input id="adv-connect" value={connectMs} onChange={(e) => setConnectMs(e.target.value)} placeholder="default" className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
                  </div>
                  <div>
                    <label htmlFor="adv-banner" className="text-xs text-muted-foreground">Banner read (ms)</label>
                    <input id="adv-banner" value={bannerMs} onChange={(e) => setBannerMs(e.target.value)} placeholder="= connect" className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
                  </div>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label htmlFor="adv-hosts" className="text-xs text-muted-foreground">Host concurrency (1–64)</label>
                  <input id="adv-hosts" value={hostConc} onChange={(e) => setHostConc(e.target.value)} placeholder="default" className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
                </div>
                <div>
                  <label htmlFor="adv-probes" className="text-xs text-muted-foreground">Probe concurrency (1–32)</label>
                  <input id="adv-probes" value={probeConc} onChange={(e) => setProbeConc(e.target.value)} placeholder="default" className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
                </div>
              </div>
              <div>
                <p className="text-xs font-medium">UDP service probes</p>
                <p className="text-xs text-muted-foreground">
                  A response proves open; only an ICMP refusal proves closed — silence stays filtered/unknown and is never reported as closed.
                </p>
                <div className="mt-1.5 flex flex-wrap gap-3">
                  {UDP_SERVICES.map((svc) => (
                    <label key={svc.id} className="flex items-center gap-1.5 text-xs">
                      <input
                        type="checkbox"
                        checked={udpSel.has(svc.id)}
                        onChange={(e) => setUdpSel((prev) => {
                          const next = new Set(prev);
                          if (e.target.checked) next.add(svc.id);
                          else next.delete(svc.id);
                          return next;
                        })}
                        className="h-3.5 w-3.5 accent-primary"
                      />
                      {svc.label}
                    </label>
                  ))}
                </div>
              </div>
              <label className="flex items-center gap-1.5 text-xs">
                <input type="checkbox" checked={icmpEcho} onChange={(e) => setIcmpEcho(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                ICMP echo for hosts without TCP evidence (permission issues reported as diagnostics, never "closed")
              </label>
              <div>
                <label htmlFor="adv-exclusions" className="text-xs font-medium">Exclusions (one per line: IP or start-end)</label>
                <textarea id="adv-exclusions" value={exclusionsText} onChange={(e) => setExclusionsText(e.target.value)} rows={2} placeholder={"192.168.1.5\n192.168.1.10-192.168.1.20"} className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
              </div>
              <div>
                <label htmlFor="adv-port-preset" className="text-xs font-medium">Port preset</label>
                <select id="adv-port-preset" value={portPreset} onChange={(e) => applyPortPreset(e.target.value)} className="mt-1 w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm">
                  <option value="">Keep current list</option>
                  {Object.keys(PORT_PRESETS).map((name) => (
                    <option key={name} value={name}>{name}</option>
                  ))}
                </select>
                <div className="mt-2 flex gap-2">
                  <Button variant="outline" onClick={exportPorts}>Export ports</Button>
                  <Button variant="outline" onClick={importPorts}>Import ports</Button>
                </div>
                <textarea value={importText} onChange={(e) => setImportText(e.target.value)} rows={1} placeholder="Paste exported JSON or a comma list, then Import" className="mt-2 w-full rounded-md border border-border bg-background px-2 py-1.5 font-mono text-xs" />
              </div>
              {preview && (
                <p className="text-xs text-muted-foreground">
                  Preview: {preview.tcpProbes} TCP + {preview.udpProbes} UDP probes · worst case ≈ {(preview.estimatedMs / 1000).toFixed(1)} s
                </p>
              )}
              <label className="flex items-center gap-1.5 text-xs">
                <input id="adv-scope-confirm" type="checkbox" checked={scopeConfirmed} onChange={(e) => setScopeConfirmed(e.target.checked)} className="h-3.5 w-3.5 accent-primary" />
                Confirm scan scope — targets stay limited to explicitly configured, authorised ranges
              </label>
            </div>
          </details>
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
            onClick={() => { setPortsText(DEFAULT_PORTS.join(", ")); setSubnetText(""); setMonitorInterval(0); setIpv6Prefixes([]); setMdnsEnabled(false); setSsdpEnabled(false); setTimeoutPreset(""); setConnectMs(""); setBannerMs(""); setHostConc(""); setProbeConc(""); setUdpSel(new Set()); setIcmpEcho(false); setExclusionsText(""); setPortPreset(""); setImportText(""); setScopeConfirmed(false); setPreview(null); setError(null); }}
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
