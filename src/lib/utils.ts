import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  return `${Math.floor(ms / 60000)}m ${Math.floor((ms % 60000) / 1000)}s`;
}

export function formatTimestamp(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatDate(timestamp: number): string {
  return new Date(timestamp).toLocaleDateString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function getStatusColor(status: string): string {
  switch (status) {
    case 'added': return 'text-emerald-400';
    case 'modified': return 'text-amber-400';
    case 'unchanged': return 'text-muted-foreground';
    case 'removed': return 'text-red-400';
    default: return 'text-muted-foreground';
  }
}

export function getStatusBadgeVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'added': return 'default';
    case 'modified': return 'secondary';
    case 'unchanged': return 'outline';
    case 'removed': return 'destructive';
    default: return 'outline';
  }
}

export function getPortServiceName(port: number): string {
  const services: Record<number, string> = {
    22: 'SSH',
    80: 'HTTP',
    443: 'HTTPS',
    445: 'SMB',
    3389: 'RDP',
    8080: 'HTTP-Proxy',
  };
  return services[port] || `Port ${port}`;
}

export function truncateBanner(banner: string, maxLength: number = 80): string {
  const max = Math.max(0, Math.floor(maxLength));
  if (banner.length <= max) return banner;
  // The ellipsis must not overflow a tiny budget: below 3 chars there is no room
  // for "...", so fall back to a plain hard slice of exactly `max` characters.
  if (max < 3) return banner.slice(0, max);
  return banner.slice(0, max - 3) + '...';
}

export function parseSubnet(ip: string): string {
  const parts = ip.split('.');
  if (parts.length !== 4) return '';
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

/**
 * Compare inventory-relevant fields while deliberately ignoring latency,
 * which naturally varies between scans.
 */
export function sameHostInfo(before: import("@/types").HostInfo, after: import("@/types").HostInfo): boolean {
  const samePorts =
    before.open_ports.length === after.open_ports.length &&
    before.open_ports.every((port) => after.open_ports.includes(port));
  const beforeServices = Object.entries(before.services).sort(([a], [b]) => a.localeCompare(b));
  const afterServices = Object.entries(after.services).sort(([a], [b]) => a.localeCompare(b));
  const sameServices =
    beforeServices.length === afterServices.length &&
    beforeServices.every(([port, banner], index) =>
      afterServices[index]?.[0] === port && afterServices[index]?.[1] === banner
    );
  const beforeTls = before.tls;
  const afterTls = after.tls;
  const sameTls = beforeTls == null
    ? afterTls == null
    : afterTls != null &&
      beforeTls.subject === afterTls.subject &&
      beforeTls.not_before === afterTls.not_before &&
      beforeTls.not_after === afterTls.not_after;

  return samePorts &&
    sameServices &&
    (before.hostname ?? null) === (after.hostname ?? null) &&
    (before.mac ?? null) === (after.mac ?? null) &&
    (before.vendor ?? null) === (after.vendor ?? null) &&
    sameTls;
}
