"use client";

import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { Separator } from "@/components/ui/Separator";
import type { ScanStatus } from "@/types";

interface HeaderProps {
  scanStatus: ScanStatus;
  subnet: string;
  localIp: string;
  onScan: () => void;
  onStop: () => void;
  onOpenSettings: () => void;
  onOpenProfiles: () => void;
  onOpenHistory: () => void;
  onOpenAlerts: () => void;
  unackedAlerts?: number;
  onExport: (format: "csv" | "json" | "html") => void;
  monitorInterval?: number; // seconds between scans, 0 = off
  isDark: boolean;
  isDemo?: boolean;
  onThemeToggle: () => void;
  totalHosts: number;
  scannedHosts: number;
}

export function Header({
  scanStatus,
  subnet,
  localIp,
  onScan,
  onStop,
  onOpenSettings,
  onOpenProfiles,
  onOpenHistory,
  onOpenAlerts,
  unackedAlerts = 0,
  onExport,
  monitorInterval = 0,
  isDark,
  isDemo = false,
  onThemeToggle,
  totalHosts,
  scannedHosts,
}: HeaderProps) {
  const isScanning = scanStatus === 'scanning';
  
  return (
    <header className="sticky top-0 z-40 w-full border-b border-border bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60">
      <div className="container mx-auto px-4 py-3">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary">
              <svg className="h-5 w-5 text-primary-foreground" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
              </svg>
            </div>
            <div>
              <h1 className="text-xl font-medium tracking-tight font-sans font-[510] tracking-[-0.024em]">
                Network Scanner
              </h1>
              <p className="text-xs text-muted-foreground">
                Michiel's network scanner. 2026 (copyright)
              </p>
              {isDemo && (
                <p className="mt-0.5 inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                  <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  Demo mode — simulated network, no real scanning in browser
                </p>
              )}
            </div>
          </div>
          
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:gap-4">
            <div className="flex items-center gap-4 text-sm">
              <div className="flex items-center gap-1.5">
                <Badge variant="outline" className="gap-1 px-2 py-0.5">
                  <span className="relative flex h-1.5 w-1.5">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500"></span>
                  </span>
                  <span>{scannedHosts}/{totalHosts}</span>
                </Badge>
              </div>
              {monitorInterval > 0 && (
                <Badge variant="outline" className="gap-1 px-2 py-0.5 text-amber-600 dark:text-amber-400" title={`Auto-scan every ${Math.round(monitorInterval / 60)} minute${monitorInterval >= 120 ? "s" : ""}`}>
                  <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  {monitorInterval >= 60 ? `${Math.round(monitorInterval / 60)}m` : `${monitorInterval}s`}
                </Badge>
              )}
              <Separator orientation="vertical" className="h-4" />
              <span className="text-muted-foreground">Subnet: </span>
              <code className="font-mono text-xs px-2 py-1 rounded bg-secondary">{subnet}</code>
              <Separator orientation="vertical" className="h-4" />
              <span className="text-muted-foreground">Local IP: </span>
              <code className="font-mono text-xs px-2 py-1 rounded bg-secondary">{localIp}</code>
            </div>
            
            <div className="flex items-center gap-2">
              <Button
                variant="ghost"
                size="icon"
                onClick={onOpenHistory}
                aria-label="Scan history"
                title="Scan history"
              >
                <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
              </Button>

              {/* Alerts (issue #11): bell with unacknowledged-count badge. */}
              <Button
                variant="ghost"
                size="icon"
                onClick={onOpenAlerts}
                className="relative"
                aria-label={`Monitoring alerts${unackedAlerts > 0 ? `, ${unackedAlerts} unacknowledged` : ""}`}
                title="Monitoring alerts"
              >
                <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
                </svg>
                {unackedAlerts > 0 && (
                  <span className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                    {unackedAlerts > 99 ? "99+" : unackedAlerts}
                  </span>
                )}
              </Button>

              <Button
                variant="ghost"
                size="icon"
                onClick={onOpenSettings}
                aria-label="Scan settings"
                title="Scan settings (ports, subnet)"
              >
                <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                </svg>
              </Button>

              <Button
                variant="ghost"
                size="icon"
                onClick={onOpenProfiles}
                aria-label="Scan profiles"
                title="Scan profiles (saved scopes and presets)"
              >
                <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h10" />
                </svg>
              </Button>

              <details className="relative">
                <summary
                  className="flex h-9 cursor-pointer list-none items-center gap-1.5 rounded-md px-3 text-sm font-medium hover:bg-accent [&::-webkit-details-marker]:hidden"
                  aria-label="Export scan results"
                  title="Export scan results"
                >
                  <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
                  </svg>
                  Export
                </summary>
                <div className="absolute right-0 z-50 mt-1 w-36 rounded-md border border-border bg-card p-1 shadow-lg">
                  <button
                    className="w-full rounded px-3 py-1.5 text-left text-sm hover:bg-accent"
                    onClick={() => onExport("csv")}
                  >
                    CSV
                  </button>
                  <button
                    className="w-full rounded px-3 py-1.5 text-left text-sm hover:bg-accent"
                    onClick={() => onExport("json")}
                  >
                    JSON
                  </button>
                  <button
                    className="w-full rounded px-3 py-1.5 text-left text-sm hover:bg-accent"
                    onClick={() => onExport("html")}
                  >
                    HTML report
                  </button>
                </div>
              </details>

              <Button
                variant="ghost"
                size="icon"
                onClick={onThemeToggle}
                aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
              >
                {isDark ? (
                  <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
                  </svg>
                ) : (
                  <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
                  </svg>
                )}
              </Button>
              
              {isScanning ? (
                <Button variant="destructive" onClick={onStop} className="gap-2">
                  <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
                  </svg>
                  Stop Scan
                </Button>
              ) : (
                <Button onClick={onScan} className="gap-2">
                  <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                  </svg>
                  Start Scan
                </Button>
              )}
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}