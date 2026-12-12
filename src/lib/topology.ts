// Deterministic layer-3 topology model (issue #10). Pure functions only, so
// the graph builder and role inference are unit-tested; the SVG rendering in
// TopologyView just consumes this layout.
//
// The graph is an inventory graph, not a physical one: scanner -> hosts,
// grouped by subnet. Roles are inferred from ports/hostname hints and clearly
// labeled as inferred in the UI (no SNMP/LLDP verification claimed).

import type { HostInfo, HostState } from "@/types";

export type DeviceRole = "gateway" | "router" | "printer" | "nas" | "camera" | "hypervisor" | "server" | "workstation" | "device";

export interface TopologyNode {
  ip: string;
  role: DeviceRole;
  /** Inferred, not verified — the UI labels it as such. */
  roleInferred: boolean;
  hostname: string | null;
  openPorts: number[];
  status: HostState["status"];
  x: number;
  y: number;
}

export interface TopologySubnet {
  /** Display label: the /24 (v4) or "IPv6" bucket. */
  label: string;
  /** Numeric sort key so layout is stable across runs. */
  sortKey: number;
  nodes: TopologyNode[];
  width: number;
  height: number;
  x: number;
  y: number;
}

export interface TopologyLayout {
  subnets: TopologySubnet[];
  scanner: { ip: string; x: number; y: number } | null;
  width: number;
  height: number;
}

const NODE_SPACING = 96;
const ROW_GAP = 72;
const MAX_NODES_PER_ROW = 8;
const GROUP_GAP_X = 56;
const GROUP_GAP_Y = 48;
const PADDING = 40;

/** /24 CIDR for an IPv4 address, or null for non-v4 inputs. */
export function subnetOf(ip: string): string | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\./);
  if (!m) return null;
  return `${m[1]}.${m[2]}.${m[3]}.0/24`;
}

/** Numeric sort key for a subnet label ("192.168.1.0/24" -> comparable int). */
export function subnetSortKey(cidr: string): number {
  const parts = cidr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.0/);
  if (!parts) return 0;
  // Unsigned composition (bitwise << would yield signed 32-bit results).
  return Number(parts[1]) * 16777216 + Number(parts[2]) * 65536 + Number(parts[3]) * 256;
}

/**
 * Infer a homelab role from open ports + hostname hints. Conservative: only
 * asserts a role when evidence supports it, otherwise "device".
 */
export function inferRole(info: HostInfo, ip: string): DeviceRole {
  const ports = new Set(info.open_ports ?? []);
  const name = (info.hostname ?? "").toLowerCase();

  if (ports.has(9100) || ports.has(515) || /print/.test(name)) return "printer";
  if (ports.has(2049) || (ports.has(445) && ports.has(139))) return "nas";
  if (ports.has(554) || /cam|nvr|dvr/.test(name)) return "camera";
  if (ports.has(902) || ports.has(903) || /esx|proxmox|pve/.test(name)) return "hypervisor";
  if (ports.has(53) || ports.has(67) || ip.endsWith(".1") || ip.endsWith(".254")) return "gateway";
  if (ports.has(22) && (ports.has(80) || ports.has(443))) return "server";
  if (ports.has(3389) || ports.has(5985)) return "workstation";
  return "device";
}

/** Deterministic inventory graph: hosts grouped by subnet, sorted by IP. */
export function buildTopology(
  hosts: HostState[],
  scannerIp?: string | null,
): TopologyLayout {
  // Bucket by subnet; IPv6 (and anything non-v4) shares one bucket.
  const buckets = new Map<string, HostState[]>();
  for (const h of hosts) {
    const cidr = subnetOf(h.ip);
    const key = cidr ?? "IPv6";
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key)!.push(h);
  }

  const subnets: TopologySubnet[] = [...buckets.entries()]
    .sort((a, b) => {
      const ka = a[0] === "IPv6" ? Number.MAX_SAFE_INTEGER : subnetSortKey(a[0]);
      const kb = b[0] === "IPv6" ? Number.MAX_SAFE_INTEGER : subnetSortKey(b[0]);
      return ka - kb;
    })
    .map(([label, members]) => {
      const sorted = [...members].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
      return { label, sortKey: label === "IPv6" ? Number.MAX_SAFE_INTEGER : subnetSortKey(label), members: sorted };
    })
    .map(({ label, sortKey, members }) => {
      const rows = Math.ceil(members.length / MAX_NODES_PER_ROW);
      const nodes: TopologyNode[] = members.map((h, i) => ({
        ip: h.ip,
        role: inferRole(h.info, h.ip),
        roleInferred: true,
        hostname: h.info.hostname ?? null,
        openPorts: h.info.open_ports ?? [],
        status: h.status,
        x: (i % MAX_NODES_PER_ROW) * NODE_SPACING + PADDING,
        y: Math.floor(i / MAX_NODES_PER_ROW) * ROW_GAP + PADDING,
      }));
      const subnet: TopologySubnet = {
        label,
        sortKey,
        nodes,
        width: Math.min(members.length, MAX_NODES_PER_ROW) * NODE_SPACING + PADDING,
        height: rows * ROW_GAP + PADDING,
        x: 0,
        y: 0,
      };
      return { subnet, members };
    })
    .map(({ subnet }) => subnet);

  // Arrange group boxes left-to-right in rows, wrapping like text.
  let cursorX = PADDING;
  let cursorY = PADDING;
  let rowMaxHeight = 0;
  for (const s of subnets) {
    if (cursorX > PADDING && cursorX + s.width > 4 * (MAX_NODES_PER_ROW * NODE_SPACING)) {
      cursorX = PADDING;
      cursorY += rowMaxHeight + GROUP_GAP_Y;
      rowMaxHeight = 0;
    }
    s.x = cursorX;
    s.y = cursorY;
    cursorX += s.width + GROUP_GAP_X;
    rowMaxHeight = Math.max(rowMaxHeight, s.height);
  }

  const contentWidth = Math.max(800, cursorX);
  const contentHeight = Math.max(400, cursorY + rowMaxHeight + PADDING);
  const scanner = scannerIp
    ? { ip: scannerIp, x: contentWidth / 2, y: Math.max(PADDING, cursorY + rowMaxHeight + GROUP_GAP_Y) }
    : null;

  return { subnets, scanner, width: contentWidth, height: contentHeight };
}

export interface TopologyFilters {
  /** Case-insensitive match against ip / hostname / vendor. */
  query?: string;
  /** Restrict to these statuses (empty = all). */
  statuses?: HostState["status"][];
}

/** Pure filter used by the graph, the list fallback and the host count badge. */
export function filterHosts(hosts: HostState[], filters: TopologyFilters): HostState[] {
  const q = (filters.query ?? "").trim().toLowerCase();
  return hosts.filter(h => {
    if (filters.statuses && filters.statuses.length > 0 && !filters.statuses.includes(h.status)) return false;
    if (!q) return true;
    return (
      h.ip.toLowerCase().includes(q) ||
      (h.info.hostname ?? "").toLowerCase().includes(q) ||
      (h.info.vendor ?? "").toLowerCase().includes(q)
    );
  });
}
