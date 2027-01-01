// Backend abstraction: real Tauri IPC on the desktop, a simulated scan engine
// in the browser (GitHub Pages demo). The UI never talks to @tauri-apps directly.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { toPreflight, toWire, validateProfile, type PreflightSummary, type ScanProfile } from "@/lib/profiles";
import { ipv6PrefixFromWire } from "@/lib/wire";
import type { Ipv6CoverageReport } from "@/lib/ipv6";
import { listen as tauriListen } from "@tauri-apps/api/event";
import { resolveDemoTargets, DEMO_LOCAL_LAST_OCTET } from "@/lib/demo-targets";
import type { HostInfo, MulticastDiscoveryResult, ScanProgress, ScanResult } from "@/types";

export const isTauri = "__TAURI_INTERNALS__" in window;

const DEMO_KEY = "nsr-demo-state";

// A plausible little home network. Banners mimic what the Rust scanner's
// parse_banner_details would produce for these ports (22/80/443/445/3389/8080).
// OUI prefixes mirror the backend's built-in vendor table (first three bytes of a MAC).
const OUI_VENDORS: Record<string, string> = {
  "00:03:93": "Apple",
  "00:E0:4C": "Realtek Semiconductor",
  "00:0C:29": "VMware",
  "08:00:27": "Oracle VirtualBox",
  "00:15:5D": "Microsoft",
};

const MOCK_DEVICES: Array<{ ip: string; ports: Array<[number, string]>; oui?: string }> = [
  { ip: "192.168.1.1", oui: "00:E0:4C", ports: [[80, "HTTP/1.1 302 Found — nginx (router admin)"], [443, "HTTP/1.1 200 OK — nginx"]] },
  { ip: "192.168.1.2", oui: "00:0C:29", ports: [[22, "SSH-2.0-OpenSSH_9.6p1 Debian 3"], [443, "HTTP/1.1 200 OK — nginx"] ] },
  { ip: "192.168.1.10", oui: "00:15:5D", ports: [[445, "SMB 3.1.1 — Windows 11 Pro workstation"], [3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.11", oui: "00:15:5D", ports: [[445, "SMB 3.1.1 — Windows 10 Pro"], [3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.20", oui: "00:E0:4C", ports: [[80, "HTTP/1.1 200 OK — HP LaserJet admin page"], [443, "HTTP/1.1 200 OK — HP LaserJet"]] },
  { ip: "192.168.1.21", oui: "00:E0:4C", ports: [[80, "HTTP/1.1 200 OK — Epson Web Config"]] },
  { ip: "192.168.1.30", oui: "00:E0:4C", ports: [[445, "SMB 2.1 — Synology DiskStation NAS"], [80, "HTTP/1.1 301 — DiskStation Manager"], [8080, "HTTP/1.1 200 — Synology Audio Station"]] },
  { ip: "192.168.1.31", ports: [[22, "SSH-2.0-OpenSSH_8.4p1 Raspbian"], [8080, "HTTP/1.1 200 — Pi-hole admin"]] },
  { ip: "192.168.1.40", ports: [[80, "HTTP/1.1 200 OK — LG webOS TV"], [443, "HTTP/1.1 200 OK — LG webOS TV"]] },
  { ip: "192.168.1.41", ports: [[80, "HTTP/1.1 200 OK — Hikvision IP camera"], [8080, "HTTP/1.1 200 — Hikvision IP camera"]] },
  { ip: "192.168.1.42", ports: [[80, "HTTP/1.1 200 OK — Shelly Plus 1PM smart plug"]] },
  { ip: "192.168.1.53", ports: [[443, "HTTP/1.1 200 OK — Proxmox VE"], [80, "HTTP/1.1 301 — Proxmox VE"]] },
  { ip: "192.168.1.60", oui: "00:0C:29", ports: [[22, "SSH-2.0-OpenSSH_9.2p1 Ubuntu"], [80, "HTTP/1.1 200 OK — nginx"], [443, "HTTP/1.1 200 OK — nginx"]] },
  { ip: "192.168.1.99", oui: "08:00:27", ports: [[3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.100", oui: "00:15:5D", ports: [[22, "SSH-2.0-OpenSSH_9.2p1"], [445, "SMB 3.1.1 — Windows Server 2022"]] },
  { ip: "192.168.1.137", ports: [[80, "HTTP/1.1 200 OK — Home Assistant"]] },
  { ip: "192.168.1.200", ports: [[22, "SSH-2.0-OpenSSH_7.4"], [8080, "HTTP/1.1 200 — OctoPrint"]] },
  { ip: "192.168.1.25", oui: "00:03:93", ports: [[22, "SSH-2.0-OpenSSH_9.6p1 macOS"], [443, "HTTP/1.1 200 OK — nginx"]] },
  { ip: "192.168.1.250", ports: [[80, "HTTP/1.1 302 — UniFi Network Controller"], [443, "HTTP/1.1 200 OK — UniFi"], [8080, "HTTP/1.1 200 — UniFi"]] },
  { ip: "192.168.1.77", ports: [[22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu 3"], [80, "HTTP/1.1 200 OK — nginx"], [443, "HTTP/1.1 200 OK — nginx"], [445, "SMB 3.1.1 — Windows Server"], [3306, "MySQL 8.0 protocol handshake"], [3389, "Microsoft Terminal Services (RDP)"], [5432, "PostgreSQL 16"], [8080, "HTTP/1.1 200 — Tomcat"], [8443, "HTTP/1.1 200 — Grafana"], [9000, "HTTP/1.1 200 — Portainer"]] },
];

// ARP-only devices: alive at layer 2 (they answered the ARP sweep) but with no
// open ports — e.g. an IoT sensor or a smart speaker. The desktop backend discovers
// these from /proc/net/arp; demo mode mirrors that by injecting them after the scan loop.
const MOCK_ARP_DEVICES: Array<{ ip: string; oui?: string }> = [
  { ip: "192.168.1.15", oui: "00:E0:4C" }, // IoT sensor — no open ports
  { ip: "192.168.1.17", oui: "00:03:93" }, // smart speaker — no open ports
];

export interface SelectedIpv6Prefix {
  prefix: string;
  interface?: string;
}

export interface ScanOptions {
  ports?: number[];
  subnet?: string;
  /** Profile-style CIDR targets; take precedence over `subnet` in the backend. */
  targets?: string[];
  /** Profile scan timeout in milliseconds (backend enforces 50–10000). */
  timeoutMs?: number;
  /** Maximum concurrent host probes (backend enforces 1–64). */
  concurrency?: number;
  /** Issue #168: advanced knobs; every field re-validated in Rust. */
  advanced?: import("./scan-advanced").AdvancedOptions;
  /** Explicit IPv6 prefixes to sweep after the IPv4 scan (issue #14). */
  ipv6Prefixes?: SelectedIpv6Prefix[];
  /** Explicit imported IPv6 addresses for candidate enrichment (#172). */
  ipv6Addresses?: string[];
  /** Opt-in read-only mDNS listen merged into the next scan (issue #46). */
  mdns?: boolean;
  /** Opt-in read-only SSDP M-SEARCH merged into the next scan (issue #46). */
  ssdp?: boolean;
}

// Demo-mode device intelligence so the browser build shows the same fields as
// the desktop app. Hostnames mimic plausible PTR records; MACs are synthetic.
const DEMO_HOSTNAMES: Record<string, string> = {
  "192.168.1.1": "router.lan",
  "192.168.1.2": "webserver.lan",
  "192.168.1.10": "win-workstation.lan",
  "192.168.1.11": "win-office.lan",
  "192.168.1.20": "printer-hp.lan",
  "192.168.1.21": "printer-epson.lan",
  "192.168.1.30": "diskstation.lan",
  "192.168.1.31": "pi-hole.lan",
  "192.168.1.40": "lg-tv.lan",
  "192.168.1.41": "camera-hikvision.lan",
  "192.168.1.42": "shelly-plug.lan",
  "192.168.1.53": "pve.lan",
  "192.168.1.60": "nginx-host.lan",
  "192.168.1.99": "win-vm.lan",
  "192.168.1.100": "srv-2022.lan",
  "192.168.1.137": "home-assistant.lan",
  "192.168.1.200": "octoprint.lan",
  "192.168.1.25": "macbook.lan",
  "192.168.1.15": "iot-sensor.lan",
  "192.168.1.17": "smart-speaker.lan",
  "192.168.1.250": "unifi.lan",
};

function demoMac(lastOctet: number, oui?: string): string {
  const hex = (n: number) => n.toString(16).padStart(2, "0");
  if (oui) {
    // Synthetic MAC carrying the device's OUI prefix so vendor attribution
    // matches what the desktop backend would derive from the same address.
    return `${oui}:${hex((lastOctet * 7) % 256)}:${hex(lastOctet)}:${hex((lastOctet * 13) % 256)}`;
  }
  return `02:${hex((lastOctet * 7) % 256)}:${hex(lastOctet)}:4e:${hex((lastOctet * 13) % 256)}:${hex(lastOctet + 1)}`;
}

// Synthetic TLS cert details for hosts that serve HTTPS, so the demo shows the
// same panel as the desktop app. Deterministic per host: expiry is derived from
// the last octet so it stays stable between renders.
function demoTls(prefix: string, lastOctet: number): import("@/types").TlsInfo {
  const days = (lastOctet * 37) % 400 - 20; // some expiring soon, some fresh
  const now = Math.floor(Date.now() / 1000);
  const notAfter = now + days * 86400;
  return {
    subject: `CN=${prefix}.${lastOctet}`,
    not_before: now - 200 * 86400,
    not_after: notAfter,
    days_remaining: Math.floor((notAfter - now) / 86400),
  };
}

let stopRequested = false;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function mockScan(
  onProgress: (p: ScanProgress) => void,
  options?: ScanOptions
): Promise<ScanResult> {
  stopRequested = false;
  // Demo devices are synthetic, but honour the requested scope so the UI never
  // implies results came from a different subnet than the one asked for.
  // Profile CIDR targets behave the same here as on the desktop backend (#44).
  const { prefixes, localIp, subnetLabel } = resolveDemoTargets(options?.subnet, options?.targets);
  const portFilter = options?.ports && options.ports.length > 0 ? new Set(options.ports) : null;
  const startTime = Date.now();
  const hosts: Record<string, HostInfo> = {};
  const total = prefixes.length * 253;
  let current = 0;

  for (const prefix of prefixes) {
    for (let i = 1; i <= 254 && !stopRequested; i++) {
      if (i === DEMO_LOCAL_LAST_OCTET) continue;
      await sleep(15 + Math.random() * 55);
      current++;
      const ip = `${prefix}.${i}`;
      const device = MOCK_DEVICES.find((d) => Number(d.ip.split(".")[3]) === i);
      if (device) {
        const ports = portFilter
          ? device.ports.filter(([port]) => portFilter.has(port))
          : device.ports;
        if (ports.length > 0) {
          const hasHttps = ports.some(([port]) => port === 443 || port === 8443);
          const mac = demoMac(i, device.oui);
          hosts[ip] = {
            open_ports: ports.map(([port]) => port),
            services: Object.fromEntries(ports.map(([port, banner]) => [String(port), banner])),
            hostname: device ? DEMO_HOSTNAMES[device.ip] ?? null : null,
            mac,
            vendor: device.oui ? OUI_VENDORS[device.oui] ?? null : null,
            latency_ms: (i * 7) % 18 + 1, // deterministic per host, plausible LAN range
            tls: hasHttps ? demoTls(prefix, i) : null,
          };
        }
      }
      onProgress({ current, total, currentIp: ip, isScanning: !stopRequested, startTime });
    }
  }

  // ARP-only devices (no open ports) — same as the desktop backend's layer-2
  // discovery, injected per scanned prefix.
  for (const prefix of prefixes) {
    for (const device of MOCK_ARP_DEVICES) {
      const lastOctet = parseInt(device.ip.split(".")[3], 10);
      const ip = `${prefix}.${lastOctet}`;
      if (lastOctet === DEMO_LOCAL_LAST_OCTET || hosts[ip]) continue;
      const mac = demoMac(lastOctet, device.oui);
      hosts[ip] = {
        open_ports: [],
        services: {},
        hostname: DEMO_HOSTNAMES[device.ip] ?? null,
        mac,
        vendor: device.oui ? OUI_VENDORS[device.oui] ?? null : null,
        latency_ms: null,
        tls: null,
      };
    }
  }

  // Mirror the desktop behaviour: partial results are persisted too.
  localStorage.setItem(DEMO_KEY, JSON.stringify(hosts));

  return {
    hosts,
    scanTime: Date.now() - startTime,
    totalScanned: current,
    subnet: subnetLabel,
    localIp,
  };
}

export async function getSavedState(): Promise<Record<string, HostInfo>> {
  if (isTauri) return tauriInvoke<Record<string, HostInfo>>("get_saved_state");
  try {
    return JSON.parse(localStorage.getItem(DEMO_KEY) ?? "{}") as Record<string, HostInfo>;
  } catch {
    return {};
  }
}

export async function startScan(
  onProgress: (p: ScanProgress) => void,
  options?: ScanOptions
): Promise<ScanResult> {
  if (isTauri) {
    const unlisten = await tauriListen<ScanProgress>("scan-progress", (event) =>
      onProgress(event.payload)
    );
    try {
      return await tauriInvoke<ScanResult>("start_scan", {
        ports: options?.ports ?? null,
        subnet: options?.subnet ?? null,
        targets: options?.targets ?? null,
        timeoutMs: options?.timeoutMs ?? null,
        concurrency: options?.concurrency ?? null,
        advanced: options?.advanced ?? null,
      });
    } finally {
      unlisten();
    }
  }
  return mockScan(onProgress, options);
}

// ---- Advanced scan preview (issue #168) ----
import { estimateWorkload, type AdvancedOptions, type WorkloadEstimate } from "./scan-advanced";

/** Backend-authoritative workload preview; the local mirror covers demo mode. */
export async function previewAdvancedWorkload(
  advanced: AdvancedOptions | null,
  hostCount: number,
 portCount: number
): Promise<WorkloadEstimate> {
  if (isTauri) {
    try {
      return await tauriInvoke<WorkloadEstimate>("preview_advanced_workload", {
        advanced,
        hostCount,
        portCount,
      });
    } catch {
      // Preview is best-effort; fall back to the identical local formula.
    }
  }
  return estimateWorkload(hostCount, portCount, advanced ?? {});
}

// ---- IPv6 (issue #14) ----

export interface DiscoveredIpv6Prefix {
  prefix: string;
  sampleFirst: string;
  sampleLast: string;
  scope: "global" | "ula" | "link-local" | "other";
  interface?: string;
  totalAddrs: number;
}

const DEMO_V6_PREFIXES: DiscoveredIpv6Prefix[] = [
  { prefix: "fe80::/64", sampleFirst: "fe80::", sampleLast: "fe80::1ff", scope: "link-local", interface: "eth0", totalAddrs: 512 },
  { prefix: "fd29:ab3c:9e11::/64", sampleFirst: "fd29:ab3c:9e11::", sampleLast: "fd29:ab3c:9e11::1ff", scope: "ula", totalAddrs: 512 },
];

const DEMO_V6_HOSTS: Array<[string, number[]]> = [
  ["fe80::a2c3:45d6:78e9:f10%eth0", [443]],
  ["fd29:ab3c:9e11::12", [22, 443]],
  ["fd29:ab3c:9e11::64", [80]],
];

/** IPv6 prefixes present on local interfaces (desktop) or a plausible demo set. */
export async function discoverIpv6Prefixes(): Promise<DiscoveredIpv6Prefix[]> {
  if (isTauri) {
    const rows = await tauriInvoke<any[]>("discover_ipv6_prefixes");
    return rows.map(ipv6PrefixFromWire);
  }
  return DEMO_V6_PREFIXES;
}

/**
 * Scan one explicit IPv6 prefix (issue #56): passes the profile's timeout and
 * concurrency to the backend, emits live progress while the sweep runs, and
 * surfaces backend-reported cancellation so partial results are classified as
 * cancelled rather than complete. Returns a ScanResult-shaped object with only
 * the v6 hosts populated; IPv4 scans are completely unaffected.
 */
export interface Ipv6ScanBackendResult {
  hosts: Record<string, HostInfo>;
  scanTime: number;
  totalScanned: number;
  subnet: string;
  cancelled: boolean;
}

export async function scanIpv6Prefix(
  prefix: string,
  onProgress: (p: ScanProgress) => void,
  ports?: number[],
  interfaceName?: string,
  timeoutMs?: number,
  concurrency?: number,
): Promise<Ipv6ScanBackendResult & { hosts: Record<string, HostInfo> }> {
  const started = Date.now();
  if (isTauri) {
    // The backend streams scan-progress events during the sweep; forward them
    // so the UI stays alive instead of going idle mid-scan.
    const listen = await tauriListen("scan-progress", (event) => {
      const p = event.payload as ScanProgress;
      // Only proxy events belonging to this run (same epoch or later).
      if (p.startTime >= started - 1000) onProgress(p);
    });
    try {
      const rows = await tauriInvoke<Ipv6ScanBackendResult>("scan_ipv6_prefix", {
        prefix,
        ports: ports ?? null,
        interfaceName: interfaceName ?? null,
        timeoutMs: timeoutMs ?? null,
        concurrency: concurrency ?? null,
      });
      return {
        hosts: rows.hosts,
        scanTime: rows.scanTime,
        totalScanned: rows.totalScanned,
        subnet: rows.subnet,
        cancelled: rows.cancelled,
      };
    } finally {
      await listen();
    }
  }
  // Demo mode: simulate a short sweep over the fake v6 hosts.
  const wanted = (ports && ports.length > 0 ? ports : [22, 80, 443]);
  const hosts: Record<string, HostInfo> = {};
  let i = 0;
  for (const [ip, openPorts] of DEMO_V6_HOSTS) {
    i++;
    const services: Record<string, string> = {};
    for (const p of openPorts.filter((p) => wanted.includes(p))) {
      services[String(p)] = p === 443 ? "HTTP/1.1 200 OK — demo v6 service" : "SSH-2.0-OpenSSH_9.6 (demo)";
    }
    hosts[ip] = { open_ports: openPorts.filter((p) => wanted.includes(p)), services, hostname: null, mac: null, tls: null, latency_ms: 2, vendor: null };
    onProgress({ current: i, total: DEMO_V6_HOSTS.length, currentIp: ip, isScanning: true, startTime: started, endTime: undefined });
  }
  onProgress({ current: DEMO_V6_HOSTS.length, total: DEMO_V6_HOSTS.length, currentIp: prefix, isScanning: false, startTime: started, endTime: Date.now() });
  // Demo mode never cancels mid-sweep (Stop is not wired to it), so report complete.
  return { hosts, scanTime: Date.now() - started, totalScanned: Object.keys(hosts).length, subnet: prefix, cancelled: false };
}

// ---- Device fingerprinting (issue #12) ----

export interface FingerprintEvidence {
  source: string;
  detail: string;
  weight: number;
}

export interface FingerprintReport {
  ip: string;
  role: string;
  confidence: number;
  evidence: FingerprintEvidence[];
  snmpDescription?: string | null;
}

/**
 * Fingerprint one host from the saved inventory. `useSnmp` opts into a single
 * read-only SNMP v2c GET (rate limited backend-side). Browser demo mode
 * derives a passive heuristic report so the UI path stays exercisable.
 */
export async function fingerprintHost(ip: string, useSnmp: boolean): Promise<FingerprintReport> {
  if (isTauri) {
    const r = await tauriInvoke<any>("fingerprint_host_cmd", { ip, useSnmp });
    return {
      ip: r.ip,
      role: r.role,
      confidence: r.confidence,
      evidence: r.evidence ?? [],
      snmpDescription: r.snmpDescription ?? null,
    };
  }
  // Demo: passive-only heuristic mirroring the backend's conservative scoring.
  const saved = await getSavedState();
  const info = saved[ip];
  const ports = new Set(info?.open_ports ?? []);
  let role = "unknown";
  let weight = 0;
  if (ports.has(9100) || ports.has(515)) { role = "printer"; weight = 0.5; }
  else if (ports.has(2049)) { role = "nas"; weight = 0.5; }
  else if (ports.has(554)) { role = "camera"; weight = 0.5; }
  else if (ports.has(53) || ports.has(67)) { role = "gateway"; weight = 0.6; }
  else if (ports.has(22) && (ports.has(80) || ports.has(443))) { role = "server"; weight = 0.2; }
  const confidence = weight > 0 ? Math.round((weight / (weight + 0.5)) * 100) / 100 : 0;
  return {
    ip,
    role,
    confidence,
    evidence: role !== "unknown"
      ? [{ source: "ports", detail: `demo heuristic: open ports suggest ${role}`, weight }]
      : [],
    snmpDescription: null,
  };
}

/** Exact scope + probe count for a profile, validated backend-side. */
export async function preflightScan(profile: ScanProfile): Promise<PreflightSummary> {
  if (isTauri) {
    // #167 black-screen root cause: Rust PreflightSummary serializes as
    // snake_case (no rename_all), while the UI reads camelCase — fields land
    // undefined and the confirm dialog throws mid-render (React unmounts →
    // black screen). Map tolerantly so the dialog always gets numbers.
    const wire = await tauriInvoke<Record<string, unknown>>("preflight_scan_profile", {
      profileJson: JSON.stringify(toWire(profile)),
    });
    return toPreflight(wire);
  }
  // Demo mode: approximate the summary locally from the same validation rules.
  const check = validateProfile(profile);
  if ("error" in check) throw new Error(check.error);
  let targetCount = 0;
  for (const t of check.profile.targets) targetCount += 2 ** (32 - Number(t.split("/")[1]));
  return {
    profileName: check.profile.name,
    targetCount,
    portCount: check.profile.ports.length,
    probeCount: targetCount * check.profile.ports.length,
    allTargetsLocal: true,
    localIp: "192.168.1.50",
  };
}

/** #167 field ask: hand http://host:port to the OS default browser
 * (demo mode falls back to a plain tab). */
export async function openHttp(host: string, port: number): Promise<void> {
  if (!isTauri) {
    window.open(`http://${host}:${port}`, "_blank", "noopener");
    return;
  }
  await tauriInvoke("open_http", { host, port });
}

export async function wakeOnLan(mac: string): Promise<void> {
  if (isTauri) {
    await tauriInvoke("wake_on_lan", { mac });
    return;
  }
  // Demo mode: pretend the magic packet went out.
  await sleep(500);
}

export async function stopScan(): Promise<void> {
  if (isTauri) {
    await tauriInvoke("stop_scan");
    return;
  }
  stopRequested = true;
}

// ---- OS scheduled scans (issue #70) ----

export interface SchedulerConfig {
  /** Local "HH:MM" at which the companion scan fires daily. */
  time: string;
  subnet?: string | null;
  ports?: number[] | null;
  timeoutMs?: number | null;
  concurrency?: number | null;
}

export interface OsSchedulerStatus {
  registered: boolean;
  /** Persisted schedule time ("HH:MM" local) when a config exists on disk. */
  time?: string | null;
  nextRunUnix: number | null;
  lastResultUnix: number | null;
  lastHostCount: number | null;
  platformNote: string;
}

/** Status probe for the toggle UI — reads local state files only, no spawning. */
export async function schedulerStatus(): Promise<OsSchedulerStatus> {
  if (!isTauri) {
    return {
      registered: false,
      time: null,
      nextRunUnix: null,
      lastResultUnix: null,
      lastHostCount: null,
      platformNote: "Desktop app required — scheduled scans need launchd/Task Scheduler/systemd.",
    };
  }
  return tauriInvoke<OsSchedulerStatus>("scheduler_status");
}

/** Register (or refresh) the OS-native schedule. Idempotent: re-enabling the
 * same config keeps the existing entry untouched. Failure rolls back so the
 * status never lies about a registration that did not happen. */
export async function enableScheduler(config: SchedulerConfig): Promise<OsSchedulerStatus> {
  if (!isTauri) throw new Error("Scheduled scans need the desktop app");
  // Backend field names are snake_case inside the JSON config.
  const payload = {
    time: config.time,
    subnet: config.subnet ?? null,
    ports: config.ports ?? null,
    timeout_ms: config.timeoutMs ?? null,
    concurrency: config.concurrency ?? null,
  };
  return tauriInvoke<OsSchedulerStatus>("enable_scheduler", { configJson: JSON.stringify(payload) });
}

/** Unregister from the platform and drop local registration state. */
export async function disableScheduler(): Promise<OsSchedulerStatus> {
  if (!isTauri) throw new Error("Scheduled scans need the desktop app");
  return tauriInvoke<OsSchedulerStatus>("disable_scheduler");
}

// ---- Multicast discovery (issue #46) ----

/**
 * Opt-in read-only mDNS/SSDP listen. On the desktop this runs one query and
 * listens to whatever the LAN volunteers; in demo mode it returns a small set
 * of plausible answers so the browser build shows the same merge behaviour.
 */
export async function discoverMulticast(
  mdnsEnabled: boolean,
  ssdpEnabled: boolean,
  timeoutMs?: number
): Promise<MulticastDiscoveryResult> {
  if (isTauri) {
    return tauriInvoke<MulticastDiscoveryResult>("discover_multicast", {
      mdnsEnabled,
      ssdpEnabled,
      timeoutMs: timeoutMs ?? null,
    });
  }
  // Demo mode: static samples that mirror the demo host map above.
  const devices: MulticastDiscoveryResult["devices"] = [];
  if (mdnsEnabled) {
    devices.push(
      { ip: "192.168.1.10", hostname: "win-workstation", mac: null, vendor: null, source: "mdns", detail: null },
      { ip: "192.168.1.20", hostname: "printer-hp", mac: null, vendor: null, source: "mdns", detail: null }
    );
  }
  if (ssdpEnabled) {
    devices.push(
      { ip: "192.168.1.1", hostname: null, mac: null, vendor: null, source: "ssdp", detail: "Linux/4.9 UPnP/1.0 DemoRouter/1.0" },
      { ip: "192.168.1.30", hostname: null, mac: null, vendor: null, source: "ssdp", detail: "http://192.168.1.30:49152/description.xml" }
    );
  }
  return { devices, durationMs: timeoutMs ?? 2500 };
}

/** Coverage-carrying result of one candidate-enriched IPv6 sweep (issue #172). */
/** Coverage-carrying result of one candidate-enriched IPv6 sweep (issue #172). */
export interface Ipv6CandidateScanBackendResult {
  hosts: Record<string, HostInfo>;
  scanTime: number;
  totalScanned: number;
  subnet: string;
  cancelled: boolean;
  coverage: Ipv6CoverageReport;
  diagnostics: string[];
}

/**
 * Issue #172: candidate-enriched IPv6 discovery — targets from the OS
 * neighbour cache, interface tables and imported explicit lists. Distinct from
 * scanIpv6Prefix (capped enumeration) and additive to it; coverage reporting
 * states plainly that the sample is not exhaustive.
 */
export async function scanIpv6Candidates(
  prefix: string,
  onProgress: (p: ScanProgress) => void,
  ports?: number[],
  interfaceName?: string,
  timeoutMs?: number,
  concurrency?: number,
  extraAddresses?: string[],
): Promise<Ipv6CandidateScanBackendResult> {
  const started = Date.now();
  if (isTauri) {
    const listen = await tauriListen("scan-progress", (event) => {
      const p = event.payload as ScanProgress;
      if (p.startTime >= started - 1000) onProgress(p);
    });
    try {
      const rows = await tauriInvoke<Ipv6CandidateScanBackendResult>("scan_ipv6_candidates", {
        prefix,
        ports: ports ?? null,
        interfaceName: interfaceName ?? null,
        timeoutMs: timeoutMs ?? null,
        concurrency: concurrency ?? null,
        extraAddresses: extraAddresses ?? null,
      });
      return {
        hosts: rows.hosts,
        scanTime: rows.scanTime,
        totalScanned: rows.totalScanned,
        subnet: rows.subnet,
        cancelled: rows.cancelled,
        coverage: rows.coverage,
        diagnostics: rows.diagnostics ?? [],
      };
    } finally {
      await listen();
    }
  }
  // Demo mode: simulate a candidate sweep over the fake v6 hosts.
  const wanted = ports && ports.length > 0 ? ports : [22, 80, 443];
  const hosts: Record<string, HostInfo> = {};
  let i = 0;
  for (const [ip, openPorts] of DEMO_V6_HOSTS) {
    i++;
    const services: Record<string, string> = {};
    for (const p of openPorts.filter((p) => wanted.includes(p))) {
      services[String(p)] = p === 443 ? "HTTP/1.1 200 OK — demo v6 candidate" : "SSH-2.0-OpenSSH_9.6 (demo)";
    }
    hosts[ip] = { open_ports: openPorts.filter((p) => wanted.includes(p)), services, hostname: null, mac: null, tls: null, latency_ms: 2, vendor: null };
    onProgress({ current: i, total: DEMO_V6_HOSTS.length, currentIp: ip, isScanning: true, startTime: started, endTime: undefined });
  }
  onProgress({ current: DEMO_V6_HOSTS.length, total: DEMO_V6_HOSTS.length, currentIp: prefix, isScanning: false, startTime: started, endTime: Date.now() });
  return {
    hosts,
    scanTime: Date.now() - started,
    totalScanned: Object.keys(hosts).length,
    subnet: prefix,
    cancelled: false,
    coverage: {
      prefix,
      prefixLen: 64,
      totalAddrs: "18446744073709551616",
      sourceCounts: { "demo-candidates": DEMO_V6_HOSTS.length },
      candidates: DEMO_V6_HOSTS.length,
      probed: Object.keys(hosts).length,
      note: `Demo sample of ${DEMO_V6_HOSTS.length} candidates in ${prefix}; NOT an exhaustive inventory.`,
    },
    diagnostics: [],
  };
}

/** Issue #171: deliver one alert to a configured webhook (JSON POST from Rust).
 * Secrets in the URL are redacted server-side; demo mode returns a simulated
 * failure so UI flows stay exercisable offline. */
export async function notifyWebhook(url: string, payload: unknown): Promise<{ ok: boolean; status: number }> {
  if (!isTauri) return { ok: false, status: 0 };
  return tauriInvoke("notify_webhook", { url, payload: JSON.stringify(payload) });
}

/** Issue #209: store (or, with null, delete) the webhook URL in the OS
 * credential store, mirroring the SNMP community (#199). Resolves true when
 * a URL is now stored; rejects when the store is unavailable or the URL is
 * invalid, so the caller can keep the local-storage fallback deliberately.
 * The browser demo has no credential store and always rejects. */
export async function saveWebhookUrlSecret(url: string | null): Promise<boolean> {
  if (!isTauri) throw new Error("OS credential store requires the desktop app");
  return tauriInvoke<boolean>("webhook_url_save", { url });
}

/** Issue #209: deliver to the webhook URL held in the OS credential store.
 * The URL itself never crosses IPC back into the renderer. */
export async function notifyWebhookStored(payload: unknown): Promise<{ ok: boolean; status: number }> {
  if (!isTauri) return { ok: false, status: 0 };
  return tauriInvoke("notify_webhook_stored", { payload: JSON.stringify(payload) });
}
