export interface TlsInfo {
  subject: string;
  not_before: number; // unix seconds
  not_after: number;  // unix seconds
  days_remaining: number;
}

export interface HostInfo {
  open_ports: number[];
  services: Record<string, string>;
  hostname?: string | null;
  mac?: string | null;
  tls?: TlsInfo | null;
  /** Minimum TCP connect latency observed across probed ports (ms). */
  latency_ms?: number | null;
  /** Vendor attributed from the MAC OUI prefix; null when unknown. */
  vendor?: string | null;
}

/** Which multicast protocol reported a host's identity (issue #46). */
export type DiscoverySource = 'mdns' | 'ssdp';

export interface DiscoveredDevice {
  ip: string;
  hostname?: string | null;
  mac?: string | null;
  vendor?: string | null;
  /** Provenance of the identity claim. */
  source: DiscoverySource;
  /** SSDP hint (SERVER/LOCATION header), when one was advertised. */
  detail?: string | null;
}

export interface MulticastDiscoveryResult {
  devices: DiscoveredDevice[];
  durationMs: number;
}

export interface HostState {
  ip: string;
  info: HostInfo;
  status: 'added' | 'modified' | 'unchanged' | 'removed';
  lastSeen: number;
  previousInfo?: HostInfo;
}

export interface ScanProgress {
  current: number;
  total: number;
  currentIp: string;
  isScanning: boolean;
  startTime: number;
  endTime?: number;
}

// The Rust backend returns `hosts` as a map keyed by IP (serde HashMap),
// not an array. Field names are camelCased on the wire via #[serde(rename_all)].
export interface ScanResult {
  hosts: Record<string, HostInfo>;
  scanTime: number;
  totalScanned: number;
  subnet: string;
  localIp: string;
  /** Issue #168: UDP probe results keyed by IP. open = response, closed =
   * ICMP refusal only, filteredUnknown = silence (never proof of closure). */
  udpResults?: Record<string, Array<{ service: string; state: "open" | "closed" | "filteredUnknown"; detail: string }>>;
  /** Issue #168: hosts that answered an ICMP echo when the toggle was on. */
  icmpAliveHosts?: string[];
}

export interface PortInfo {
  port: number;
  service: string;
  banner: string;
  status: 'open' | 'closed' | 'filtered';
}

export type ScanStatus = 'idle' | 'scanning' | 'completed' | 'error';

export interface AppState {
  scanStatus: ScanStatus;
  scanProgress: ScanProgress | null;
  scanResult: ScanResult | null;
  error: string | null;
  selectedHost: HostState | null;
  theme: 'dark' | 'light';
}