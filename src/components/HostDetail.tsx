"use client";

import { useEffect, useRef, useState } from "react";
import { wakeOnLan, openHttp } from "@/lib/backend";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { ScrollArea } from "@/components/ui/ScrollArea";
import { cn } from "@/lib/utils";
import type { HostState, DiscoverySource } from "@/types";
import { getPortServiceName, truncateBanner } from "@/lib/utils";
import { HostTls } from "@/components/HostTls";
import { HostFingerprint } from "@/components/HostFingerprint";
import { SnmpPanel } from "@/components/SnmpPanel";
import {
  resolveDeviceIdentity,
  loadDeviceRegistry,
  loadDeviceAnnotations,
  saveDeviceAnnotation,
} from "@/lib/device-identity";

interface HostDetailProps {
  host: HostState | null;
  /** Protocol that claimed this host's identity via multicast discovery (#46). */
  discoveredVia?: DiscoverySource;
}

function WakeOnLanButton({ mac }: { mac: string }) {
  const [state, setState] = useState<"idle" | "sending" | "sent" | "error">("idle");

  const send = async () => {
    setState("sending");
    try {
      await wakeOnLan(mac);
      setState("sent");
    } catch {
      setState("error");
    }
  };

  return (
    <Button
      variant="outline"
      size="sm"
      onClick={send}
      disabled={state === "sending"}
      title={`Send Wake-on-LAN magic packet to ${mac}`}
      className={cn(
        "gap-1.5",
        state === "sent" && "border-emerald-500/40 text-emerald-500",
        state === "error" && "border-destructive/40 text-destructive"
      )}
    >
      <svg className="h-3.5 w-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 5.636a9 9 0 11-12.728 0M12 3v9" />
      </svg>
      {state === "sending" && "Sending…"}
      {state === "sent" && "Packet sent"}
      {state === "error" && "Failed — retry"}
      {state === "idle" && "Wake"}
    </Button>
  );
}

// Stable device identity panel (issue #48): shows the merge key and its
// confidence, the addresses this device has been seen at, and lets the user
// attach an alias/type. The editor persists under the stable identity key,
// so it follows the device even when its IP changes via DHCP.
const inputClass = "rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground";

/** #125: clipboard copy with failure handling and transient feedback.
 * #167: generalized to any text (banner OR the host IP). */
function CopyButton({ text, className, mode, label = "Copy to clipboard" }: { text: string; className: string; mode: "icon" | "text"; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | null>(null);
  useEffect(() => () => {
    if (timer.current !== null) window.clearTimeout(timer.current);
  }, []);
  const copy = () => {
    void navigator.clipboard
      .writeText(text)
      .then(() => setState("copied"))
      .catch(() => setState("failed"));
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      timer.current = null;
      setState("idle");
    }, 1500);
  };
  const title = state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label;
  if (mode === "text") {
    return (
      <button className={className} onClick={copy}>
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : "Copy"}
      </button>
    );
  }
  return (
    <button className={className} onClick={copy} title={title} aria-label={title}>
      {state === "copied" ? (
        <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20 6L9 17l-5-5" />
        </svg>
      ) : (
        <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
        </svg>
      )}
    </button>
  );
}

function DeviceIdentitySection({ host }: { host: HostState }) {
  const identity = resolveDeviceIdentity(host.info, host.ip);
  const record = loadDeviceRegistry()[identity.key];
  const existing = loadDeviceAnnotations()[identity.key];
  const [displayName, setDisplayName] = useState(existing?.displayName ?? "");
  const [deviceType, setDeviceType] = useState(existing?.deviceType ?? "");
  const [flash, setFlash] = useState(false);
  // #125: track the flash timer so rapid re-saves don't stack timeouts and
  // unmount never leaves a dangling timer firing setState.
  const flashTimer = useRef<number | null>(null);
  useEffect(() => () => {
    if (flashTimer.current !== null) window.clearTimeout(flashTimer.current);
  }, []);

  const save = () => {
    saveDeviceAnnotation(identity.key, { displayName, deviceType });
    setFlash(true);
    if (flashTimer.current !== null) window.clearTimeout(flashTimer.current);
    flashTimer.current = window.setTimeout(() => {
      flashTimer.current = null;
      setFlash(false);
    }, 1500);
  };

  const confidenceLabel =
    identity.confidence === "high" ? "High confidence" :
    identity.confidence === "medium" ? "Medium confidence" : "Low confidence";

  return (
    <div className="rounded-md border border-border p-3 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-sm font-medium">Device Identity</h4>
        <Badge variant="outline" className="text-xs">{confidenceLabel}</Badge>
      </div>
      <p className="font-mono text-xs text-muted-foreground break-all">{identity.key}</p>
      {record && record.ips.length > 1 && (
        <p className="text-xs text-muted-foreground">Seen at: {record.ips.join(", ")}</p>
      )}
      {identity.evidence.map((e) => (
        <p key={e} className="text-xs text-muted-foreground">&bull; {e}</p>
      ))}
      {(existing?.displayName || existing?.deviceType) && (
        <p className="text-xs">
          {existing.displayName && <span className="font-medium">{existing.displayName}</span>}
          {existing.deviceType && <span className="text-muted-foreground"> &middot; {existing.deviceType}</span>}
        </p>
      )}
      <div className="flex items-center gap-2">
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)}
          placeholder="Alias (e.g. living-room TV)" className={`${inputClass} flex-1`} />
        <input value={deviceType} onChange={(e) => setDeviceType(e.target.value)}
          placeholder="Type (e.g. printer)" className={`${inputClass} flex-1`} />
        <Button variant="outline" size="sm" onClick={save}>
          {flash ? "Saved" : "Save"}
        </Button>
      </div>
    </div>
  );
}

export function HostDetail({ host, discoveredVia }: HostDetailProps) {
  if (!host) {
    return (
      <Card className="flex-1 flex flex-col min-h-0">
        <CardContent className="flex-1 flex items-center justify-center p-8">
          <div className="text-center">
            <svg className="mx-auto h-12 w-12 text-muted-foreground/50" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
            </svg>
            <h3 className="mt-4 text-lg font-medium">Select a host</h3>
            <p className="mt-2 text-sm text-muted-foreground">
              Click on a host in the list to view detailed port and service information
            </p>
          </div>
        </CardContent>
      </Card>
    );
  }
  
  const { ip, info, status, lastSeen, previousInfo } = host;
  const ports = info.open_ports;
  const services = info.services;
  
  return (
    <Card className="flex-1 flex flex-col min-h-0">
      <CardHeader className="pb-4 shrink-0">
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <span className="font-mono text-xl">{ip}</span>
              <CopyButton
                text={ip}
                className="shrink-0 text-muted-foreground hover:text-foreground transition-colors"
                mode="icon"
                label="Copy IP"
              />
              {info.hostname && (
                <span className="truncate text-sm font-normal text-muted-foreground" title={info.hostname}>
                  {info.hostname}
                </span>
              )}
              <Badge variant={getStatusBadgeVariant(status)} className={cn("text-xs", getStatusColor(status))}>
                {status.charAt(0).toUpperCase() + status.slice(1)}
              </Badge>
              {discoveredVia && (
                <Badge variant="info" className="text-xs font-normal">
                  via {discoveredVia.toUpperCase()}
                </Badge>
              )}
            </CardTitle>
            {info.mac && (
              <p className="mt-1 font-mono text-xs text-muted-foreground">MAC: {info.mac}</p>
            )}
            {(info.vendor || info.latency_ms != null) && (
              <p className="mt-1 text-xs text-muted-foreground">
                {info.vendor && <span>Vendor: {info.vendor}</span>}
                {info.vendor && info.latency_ms != null && " · "}
                {info.latency_ms != null && <span>Latency: {info.latency_ms} ms</span>}
              </p>
            )}
            <p className="mt-1 text-sm text-muted-foreground">
              Last seen: {new Date(lastSeen).toLocaleString()}
              {previousInfo && (
                <>
                  {' | '}
                  Previous scan: {Object.keys(previousInfo.services).length} ports
                </>
              )}
            </p>
          </div>
          <div className="flex items-center gap-2">
            {info.mac && <WakeOnLanButton mac={info.mac} />}
            <Badge variant="outline" className="font-mono">
              {ports.length} Open Port{ports.length !== 1 ? 's' : ''}
            </Badge>
          </div>
        </div>
      </CardHeader>
      
      <CardContent className="flex-1 min-h-0 p-0 flex flex-col">
        <ScrollArea className="flex-1 min-h-0 p-4">
          <div className="space-y-6">
            <HostTls host={host} />
            <HostFingerprint host={host} />
            <SnmpPanel host={host} />
            <DeviceIdentitySection key={resolveDeviceIdentity(host.info, host.ip).key} host={host} />
            {ports.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <svg className="mx-auto h-8 w-8 mb-2 opacity-50" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                </svg>
                <p>No open ports detected</p>
              </div>
            ) : (
              <div className="space-y-4">
                {ports.map((port) => {
                  const banner = services[port.toString()] || 'No banner captured';
                  const serviceName = getPortServiceName(port);
                  
                  return (
                    <div
                      key={port}
                      className={cn(
                        "rounded-lg border p-4 transition-all",
                        "bg-card border-border",
                        "hover:bg-card\/75"
                      )}
                    >
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex items-center gap-3 flex-1 min-w-0">
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/10">
                            <Badge variant="secondary" className="font-mono text-sm">
                              {port}
                            </Badge>
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="font-medium">{serviceName}</span>
                              <Badge variant="outline" className="text-xs">
                                TCP
                              </Badge>
                            </div>
                            <p className="mt-1 text-sm text-muted-foreground font-mono">
                              {truncateBanner(banner, 100)}
                            </p>
                          </div>
                        </div>
                        <CopyButton
                          text={banner}
                          className="shrink-0 text-muted-foreground hover:text-foreground transition-colors"
                          mode="icon"
                        />
                        {(port === 80 || port === 443) && (
                          <button
                            className="shrink-0 text-muted-foreground hover:text-foreground transition-colors"
                            title={`Open http://${ip}:${port} in the browser`}
                            aria-label="Open in browser"
                            onClick={() => void openHttp(ip, port)}
                          >
                            <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 5h6v6M19 5l-8 8M19 19H5V5" />
                            </svg>
                          </button>
                        )}
                      </div>
                      
                      {banner !== 'No banner captured' && banner !== 'Connected (No structural banner returned)' && banner !== 'Connected (Probe response timeout)' && (
                        <div className="mt-3 rounded bg-secondary/50 p-3 border border-border">
                          <div className="flex items-center justify-between mb-2">
                            <span className="text-xs font-medium text-muted-foreground">Raw Banner</span>
                            <CopyButton
                              text={banner}
                              className="text-xs text-primary hover:underline"
                              mode="text"
                            />
                          </div>
                          {/* #field-report: no nested scroll box — a long port list must
                              scroll as ONE pane; per-banner mini-scrollers trapped the
                              wheel and hid the bottom of the list. */}
                          <pre className="text-xs font-mono text-muted-foreground whitespace-pre-wrap break-words">
                            {banner}
                          </pre>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            
            {previousInfo && (
              <div className="pt-4 border-t border-border">
                <h4 className="text-sm font-medium text-muted-foreground mb-3">Changes from previous scan</h4>
                <div className="space-y-2 text-sm">
                  {ports.filter(p => !previousInfo.open_ports.includes(p)).map(port => (
                    <div key={port} className="flex items-center gap-2 text-emerald-400">
                      <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" /></svg>
                      <span>Port {port} opened ({getPortServiceName(port)})</span>
                    </div>
                  ))}
                  {previousInfo.open_ports.filter(p => !ports.includes(p)).map(port => (
                    <div key={port} className="flex items-center gap-2 text-red-400">
                      <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" /></svg>
                      <span>Port {port} closed ({getPortServiceName(port)})</span>
                    </div>
                  ))}
                  {ports.filter(p => previousInfo.open_ports.includes(p) && services[p.toString()] !== previousInfo.services[p.toString()]).map(port => (
                    <div key={port} className="flex items-center gap-2 text-amber-400">
                      <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" /></svg>
                      <span>Banner changed on port {port}</span>
                    </div>
                  ))}
                  {ports.length === previousInfo.open_ports.length && 
                   ports.every(p => previousInfo.open_ports.includes(p)) &&
                   ports.every(p => services[p.toString()] === previousInfo.services[p.toString()]) && (
                    <p className="text-muted-foreground">No changes detected</p>
                  )}
                </div>
              </div>
            )}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}

function getStatusBadgeVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'added': return 'default';
    case 'modified': return 'secondary';
    case 'unchanged': return 'outline';
    case 'removed': return 'destructive';
    default: return 'outline';
  }
}

function getStatusColor(status: string): string {
  switch (status) {
    case 'added': return 'text-emerald-400';
    case 'modified': return 'text-amber-400';
    case 'unchanged': return 'text-muted-foreground';
    case 'removed': return 'text-red-400';
    default: return 'text-muted-foreground';
  }
}