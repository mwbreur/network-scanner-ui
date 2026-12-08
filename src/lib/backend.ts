// Backend abstraction: real Tauri IPC on the desktop, a simulated scan engine
// in the browser (GitHub Pages demo). The UI never talks to @tauri-apps directly.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";
import type { HostInfo, ScanProgress, ScanResult } from "@/types";

export const isTauri = "__TAURI_INTERNALS__" in window;

const DEMO_KEY = "nsr-demo-state";
const DEMO_LOCAL_LAST_OCTET = 50;

// A plausible little home network. Banners mimic what the Rust scanner's
// parse_banner_details would produce for these ports (22/80/443/445/3389/8080).
const MOCK_DEVICES: Array<{ ip: string; ports: Array<[number, string]> }> = [
  { ip: "192.168.1.1", ports: [[80, "HTTP/1.1 302 Found — nginx (router admin)"], [443, "HTTP/1.1 200 OK — nginx"]] },
  { ip: "192.168.1.2", ports: [[22, "SSH-2.0-OpenSSH_9.6p1 Debian 3"], [443, "HTTP/1.1 200 OK — nginx"] ] },
  { ip: "192.168.1.10", ports: [[445, "SMB 3.1.1 — Windows 11 Pro workstation"], [3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.11", ports: [[445, "SMB 3.1.1 — Windows 10 Pro"], [3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.20", ports: [[80, "HTTP/1.1 200 OK — HP LaserJet admin page"], [443, "HTTP/1.1 200 OK — HP LaserJet"]] },
  { ip: "192.168.1.21", ports: [[80, "HTTP/1.1 200 OK — Epson Web Config"]] },
  { ip: "192.168.1.30", ports: [[445, "SMB 2.1 — Synology DiskStation NAS"], [80, "HTTP/1.1 301 — DiskStation Manager"], [8080, "HTTP/1.1 200 — Synology Audio Station"]] },
  { ip: "192.168.1.31", ports: [[22, "SSH-2.0-OpenSSH_8.4p1 Raspbian"], [8080, "HTTP/1.1 200 — Pi-hole admin"]] },
  { ip: "192.168.1.40", ports: [[80, "HTTP/1.1 200 OK — LG webOS TV"], [443, "HTTP/1.1 200 OK — LG webOS TV"]] },
  { ip: "192.168.1.41", ports: [[80, "HTTP/1.1 200 OK — Hikvision IP camera"], [8080, "HTTP/1.1 200 — Hikvision IP camera"]] },
  { ip: "192.168.1.42", ports: [[80, "HTTP/1.1 200 OK — Shelly Plus 1PM smart plug"]] },
  { ip: "192.168.1.53", ports: [[443, "HTTP/1.1 200 OK — Proxmox VE"], [80, "HTTP/1.1 301 — Proxmox VE"]] },
  { ip: "192.168.1.60", ports: [[22, "SSH-2.0-OpenSSH_9.2p1 Ubuntu"], [80, "HTTP/1.1 200 OK — nginx"], [443, "HTTP/1.1 200 OK — nginx"]] },
  { ip: "192.168.1.99", ports: [[3389, "Microsoft Terminal Services (RDP)"]] },
  { ip: "192.168.1.100", ports: [[22, "SSH-2.0-OpenSSH_9.2p1"], [445, "SMB 3.1.1 — Windows Server 2022"]] },
  { ip: "192.168.1.137", ports: [[80, "HTTP/1.1 200 OK — Home Assistant"]] },
  { ip: "192.168.1.200", ports: [[22, "SSH-2.0-OpenSSH_7.4"], [8080, "HTTP/1.1 200 — OctoPrint"]] },
  { ip: "192.168.1.250", ports: [[80, "HTTP/1.1 302 — UniFi Network Controller"], [443, "HTTP/1.1 200 OK — UniFi"], [8080, "HTTP/1.1 200 — UniFi"]] },
];

let stopRequested = false;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function mockScan(onProgress: (p: ScanProgress) => void): Promise<ScanResult> {
  stopRequested = false;
  const startTime = Date.now();
  const hosts: Record<string, HostInfo> = {};
  const total = 253;
  let current = 0;

  for (let i = 1; i <= 254 && !stopRequested; i++) {
    if (i === DEMO_LOCAL_LAST_OCTET) continue;
    await sleep(15 + Math.random() * 55);
    current++;
    const ip = `192.168.1.${i}`;
    const device = MOCK_DEVICES.find((d) => d.ip === ip);
    if (device) {
      hosts[ip] = {
        open_ports: device.ports.map(([port]) => port),
        services: Object.fromEntries(device.ports.map(([port, banner]) => [String(port), banner])),
      };
    }
    onProgress({ current, total, currentIp: ip, isScanning: !stopRequested, startTime });
  }

  // Mirror the desktop behaviour: partial results are persisted too.
  localStorage.setItem(DEMO_KEY, JSON.stringify(hosts));

  return {
    hosts,
    scanTime: Date.now() - startTime,
    totalScanned: current,
    subnet: "192.168.1.0/24",
    localIp: `192.168.1.${DEMO_LOCAL_LAST_OCTET}`,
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
  onProgress: (p: ScanProgress) => void
): Promise<ScanResult> {
  if (isTauri) {
    const unlisten = await tauriListen<ScanProgress>("scan-progress", (event) =>
      onProgress(event.payload)
    );
    try {
      return await tauriInvoke<ScanResult>("start_scan");
    } finally {
      unlisten();
    }
  }
  return mockScan(onProgress);
}

export async function stopScan(): Promise<void> {
  if (isTauri) {
    await tauriInvoke("stop_scan");
    return;
  }
  stopRequested = true;
}
