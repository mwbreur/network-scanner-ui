// Advanced scan configuration helpers (issue #168).
// Pure, UI-side mirrors of the Rust validation in src-tauri/src/advanced.rs.
// The backend re-validates everything on every scan; these checks only give
// fast, actionable feedback and power the workload preview / scope confirm.

export const MIN_TIMEOUT_MS = 50;
export const MAX_TIMEOUT_MS = 10_000;
export const MAX_HOST_CONCURRENCY = 64;
export const MAX_PROBE_CONCURRENCY = 32;
export const MAX_EXCLUSIONS = 64;
export const MAX_UDP_ENRICHMENT = 16;

/** Probe count above which the scan scope must be explicitly confirmed. */
export const SCOPE_CONFIRM_THRESHOLD = 512;

export type UdpServiceName = "dns" | "ntp" | "ssdp" | "mdns";

export const UDP_SERVICES: Array<{ id: UdpServiceName; label: string; port: number }> = [
  { id: "dns", label: "DNS (53)", port: 53 },
  { id: "ntp", label: "NTP (123)", port: 123 },
  { id: "ssdp", label: "SSDP (1900)", port: 1900 },
  { id: "mdns", label: "mDNS (5353)", port: 5353 },
];

/** Named timeout presets, mirrored from Rust TIMEOUT_PRESETS. */
export const TIMEOUT_PRESETS: Array<{ name: string; connectMs: number; bannerMs: number }> = [
  { name: "Fast LAN", connectMs: 100, bannerMs: 250 },
  { name: "Balanced", connectMs: 750, bannerMs: 2_000 },
  { name: "Slow WAN", connectMs: 3_000, bannerMs: 5_000 },
];

/** Named port presets, mirrored from Rust PORT_PRESETS. Custom is free-form. */
export const PORT_PRESETS: Record<string, number[]> = {
  common: [22, 80, 443, 445, 3389, 8080],
  web: [80, 443, 8080, 8443],
  windows: [135, 139, 445, 3389, 5985],
  "linux-server": [22, 80, 443, 8080, 9090],
  infrastructure: [53, 123, 161, 443, 514, 9100],
};

export interface AdvancedOptions {
  tcpConnectTimeoutMs?: number | null;
  bannerReadTimeoutMs?: number | null;
  hostConcurrency?: number | null;
  probeConcurrency?: number | null;
  udpServices?: UdpServiceName[];
  icmpEcho?: boolean;
  exclusions?: string[];
}

/** UI-side bounds check mirroring validate_advanced in Rust. */
export function validateAdvancedBounds(opts: AdvancedOptions): { error: string } | { ok: true } {
  if (opts.tcpConnectTimeoutMs != null && (opts.tcpConnectTimeoutMs < MIN_TIMEOUT_MS || opts.tcpConnectTimeoutMs > MAX_TIMEOUT_MS)) {
    return { error: `TCP connect timeout must be ${MIN_TIMEOUT_MS}-${MAX_TIMEOUT_MS} ms` };
  }
  if (opts.bannerReadTimeoutMs != null && (opts.bannerReadTimeoutMs < MIN_TIMEOUT_MS || opts.bannerReadTimeoutMs > MAX_TIMEOUT_MS)) {
    return { error: `Banner read timeout must be ${MIN_TIMEOUT_MS}-${MAX_TIMEOUT_MS} ms` };
  }
  if (opts.hostConcurrency != null && (opts.hostConcurrency < 1 || opts.hostConcurrency > MAX_HOST_CONCURRENCY)) {
    return { error: `Host concurrency must be 1-${MAX_HOST_CONCURRENCY}` };
  }
  if (opts.probeConcurrency != null && (opts.probeConcurrency < 1 || opts.probeConcurrency > MAX_PROBE_CONCURRENCY)) {
    return { error: `Probe concurrency must be 1-${MAX_PROBE_CONCURRENCY}` };
  }
  const parsed = parseExclusionLines(opts.exclusions ?? []);
  if ("error" in parsed) return parsed;
  return { ok: true };
}

/** Parse exclusion lines (single IP or inclusive start-end range), mirroring Rust. */
export function parseExclusionLines(lines: string[]): { error: string } | { ranges: Array<[number, number]> } {
  const trimmed = lines.map((l) => l.trim()).filter(Boolean);
  if (trimmed.length > MAX_EXCLUSIONS) return { error: `Too many exclusions (max ${MAX_EXCLUSIONS})` };
  const ranges: Array<[number, number]> = [];
  for (const line of trimmed) {
    const [startRaw, endRaw] = line.split("-").map((s) => s.trim());
    const start = parseIpv4(startRaw);
    const end = parseIpv4(endRaw ?? startRaw);
    if (start == null || end == null) return { error: `'${line}' is not a valid IPv4 or start-end range` };
    if (start > end) return { error: `Exclusion '${line}' has start after end` };
    ranges.push([start, end]);
  }
  return { ranges };
}

/** Strict dotted-quad parse; rejects leading zeros like the Rust canonical parser. */
function parseIpv4(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p))) return null;
  const octets = parts.map(Number);
  if (octets.some((o) => o > 255)) return null;
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

export interface WorkloadEstimate {
  hostCount: number;
  tcpProbes: number;
  udpProbes: number;
  estimatedMs: number;
}

/** Mirror of Rust workload_preview: bounded worst-case estimate. */
export function estimateWorkload(hostCount: number, portCount: number, opts: AdvancedOptions): WorkloadEstimate {
  const probeConc = Math.min(Math.max(opts.probeConcurrency ?? 8, 1), MAX_PROBE_CONCURRENCY);
  const hostConc = Math.min(Math.max(opts.hostConcurrency ?? 16, 1), MAX_HOST_CONCURRENCY);
  const connect = opts.tcpConnectTimeoutMs ?? 150;
  const banner = opts.bannerReadTimeoutMs ?? connect;
  const batches = portCount === 0 ? 0 : Math.ceil(portCount / probeConc);
  const perHostMs = batches * (connect + banner);
  const tcpMs = Math.ceil(hostCount / hostConc) * perHostMs;
  const udpCount = opts.udpServices?.length ?? 0;
  const udpMs = udpCount === 0 ? 0 : Math.ceil(hostCount / MAX_UDP_ENRICHMENT) * banner;
  return {
    hostCount,
    tcpProbes: hostCount * portCount,
    udpProbes: hostCount * udpCount,
    estimatedMs: tcpMs + udpMs,
  };
}

/** Larger scopes need an explicit confirmation before the scan starts. */
export function needsScopeConfirmation(estimate: WorkloadEstimate): boolean {
  return estimate.tcpProbes + estimate.udpProbes > SCOPE_CONFIRM_THRESHOLD;
}

/** Serialize a port list for export (JSON, re-importable via parsePorts). */
export function exportPortList(ports: number[]): string {
  return JSON.stringify({ ports });
}

/** Import a port list from exported JSON or a plain comma/range list. */
export function importPortList(raw: string): { error: string } | { ports: number[] } {
  const text = raw.trim();
  if (!text) return { error: "Nothing to import" };
  try {
    const parsed = JSON.parse(text) as { ports?: unknown };
    if (Array.isArray(parsed.ports) && parsed.ports.every((p) => Number.isInteger(p) && p >= 1 && p <= 65535)) {
      return { ports: parsed.ports as number[] };
    }
  } catch {
    // fall through to plain-list parsing
  }
  const ports = text.split(/[,\s]+/).filter(Boolean).map(Number);
  if (ports.length === 0 || ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
    return { error: "Import must be exported JSON or a comma-separated port list" };
  }
  return { ports };
}