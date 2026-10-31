export interface HostInfo {
  open_ports: number[];
  services: Record<string, string>;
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

export interface ScanResult {
  hosts: HostState[];
  scanTime: number;
  totalScanned: number;
  subnet: string;
  localIp: string;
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