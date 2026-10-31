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
  if (banner.length <= maxLength) return banner;
  return banner.substring(0, maxLength - 3) + '...';
}

export function parseSubnet(ip: string): string {
  const parts = ip.split('.');
  if (parts.length !== 4) return '';
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}