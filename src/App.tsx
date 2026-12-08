"use client";

import { useState, useEffect, useCallback, useRef } from "react";
import { getSavedState, startScan as runScan, stopScan as runStopScan, isTauri } from "@/lib/backend";
import type { ScanOptions } from "@/lib/backend";
import { exportHosts } from "@/lib/export";
import { ScanSettings } from "@/components/ScanSettings";
import { Header } from "@/components/Header";
import { HostList } from "@/components/HostList";
import { HostDetail } from "@/components/HostDetail";
import { ScanProgressBar } from "@/components/ScanProgressBar";
import { cn, parseSubnet } from "@/lib/utils";
import { usePanelWidth } from "@/lib/usePanelWidth";
import type { HostState, AppState, HostInfo } from "@/types";

function App() {
  // Draggable divider between the host list and detail panels; width persists.
  const panel = usePanelWidth("nsr-panel-width");

  // Scan options (custom ports / subnet) persist across sessions too.
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [scanOptions, setScanOptions] = useState<ScanOptions>(() => {
    try {
      return JSON.parse(localStorage.getItem("nsr-scan-options") ?? "{}");
    } catch {
      return {};
    }
  });
  const scanOptionsRef = useRef(scanOptions);
  scanOptionsRef.current = scanOptions;

  const updateScanOptions = useCallback((ports: number[] | null, subnet: string | null) => {
    const next: ScanOptions = { ports: ports ?? undefined, subnet: subnet ?? undefined };
    setScanOptions(next);
    localStorage.setItem("nsr-scan-options", JSON.stringify(next));
  }, []);

  const [state, setState] = useState<AppState>({
    scanStatus: 'idle',
    scanProgress: null,
    scanResult: null,
    error: null,
    selectedHost: null,
    theme: 'dark',
  });

  // Previous scan results, used to classify hosts as added/modified/unchanged/removed.
  const previousHostsRef = useRef<Record<string, HostInfo>>({});

  // Initialize theme
  useEffect(() => {
    const savedTheme = localStorage.getItem('theme') as 'dark' | 'light' | null;
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const initialTheme = savedTheme || (prefersDark ? 'dark' : 'light');
    setState(prev => ({ ...prev, theme: initialTheme }));
    document.documentElement.classList.toggle('dark', initialTheme === 'dark');
  }, []);

  // Load the last persisted scan on startup so the list is never empty on launch.
  useEffect(() => {
    const loadSavedState = async () => {
      try {
        const saved = await getSavedState();
        if (saved && Object.keys(saved).length > 0) {
          previousHostsRef.current = saved;
          setState(prev => ({
            ...prev,
            scanResult: {
              hosts: saved,
              scanTime: 0,
              totalScanned: 0,
              subnet: parseSubnet(Object.keys(saved)[0] || '0.0.0.0'),
              localIp: 'Loaded from cache',
            },
          }));
        }
      } catch (error) {
        console.error('Failed to load saved state:', error);
      }
    };
    loadSavedState();
  }, []);

    const toggleTheme = useCallback(() => {
    setState(prev => {
      const newTheme = prev.theme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('theme', newTheme);
      document.documentElement.classList.toggle('dark', newTheme === 'dark');
      return { ...prev, theme: newTheme };
    });
  }, []);

  const startScan = useCallback(async () => {
    setState(prev => ({
      ...prev,
      scanStatus: 'scanning',
      scanProgress: {
        current: 0,
        total: 254,
        currentIp: '',
        isScanning: true,
        startTime: Date.now(),
      },
      error: null,
      selectedHost: null,
    }));

    try {
      // Progress arrives via Tauri events on the desktop, or from the
      // simulated engine in browser demo mode — same callback either way.
      const result = await runScan(
        (progress) => {
          setState(prev => ({
            ...prev,
            scanProgress: progress,
          }));
        },
        scanOptionsRef.current
      );

      // This scan becomes the baseline for the next one.
      previousHostsRef.current = result.hosts;

      setState(prev => ({
        ...prev,
        scanStatus: 'completed',
        scanResult: result,
        scanProgress: prev.scanProgress ? {
          ...prev.scanProgress,
          current: prev.scanProgress.total,
          isScanning: false,
          endTime: Date.now(),
        } : null,
      }));
    } catch (error) {
      setState(prev => ({
        ...prev,
        scanStatus: 'error',
        error: error instanceof Error ? String(error) : 'Scan failed',
        scanProgress: prev.scanProgress ? {
          ...prev.scanProgress,
          isScanning: false,
          endTime: Date.now(),
        } : null,
      }));
    }
  }, []);

  const stopScan = useCallback(async () => {
    try {
      await runStopScan();
      setState(prev => ({
        ...prev,
        scanStatus: 'idle',
        scanProgress: prev.scanProgress ? {
          ...prev.scanProgress,
          isScanning: false,
          endTime: Date.now(),
        } : null,
      }));
    } catch (error) {
      console.error('Failed to stop scan:', error);
    }
  }, []);

  const handleSelectHost = useCallback((host: HostState) => {
    setState(prev => ({
      ...prev,
      selectedHost: prev.selectedHost?.ip === host.ip ? null : host,
    }));
  }, []);

  const { scanStatus, scanProgress, scanResult, error, selectedHost, theme } = state;
  const totalHosts = scanProgress?.total || scanResult?.totalScanned || 0;
  const scannedHosts = scanProgress?.current || 0;
  const subnet = scanResult?.subnet || 'Detecting...';
  const localIp = scanResult?.localIp || 'Detecting...';

  // Classify every discovered host against the previous scan so the UI can show
  // what changed. Hosts present before but missing now are reported as removed.
  const hosts: HostState[] = (() => {
    if (!scanResult) return [];
    const previous = previousHostsRef.current;
    const lastSeen = Date.now();

    const classify = (ip: string, info: HostInfo): HostState => {
      const before = previous[ip];
      let status: HostState['status'] = 'added';
      if (before) {
        const samePorts =
          before.open_ports.length === info.open_ports.length &&
          before.open_ports.every(p => info.open_ports.includes(p));
        const sameBanners = Object.entries(info.services).every(
          ([port, banner]) => before.services[port] === banner
        );
        status = samePorts && sameBanners ? 'unchanged' : 'modified';
      }
      return { ip, info, status, lastSeen, previousInfo: before };
    };

    const current = Object.entries(scanResult.hosts).map(([ip, info]) => classify(ip, info));

    const removed: HostState[] = Object.keys(previous)
      .filter(ip => !(ip in scanResult.hosts))
      .map(ip => ({
        ip,
        info: previous[ip],
        status: 'removed' as const,
        lastSeen,
        previousInfo: previous[ip],
      }));

    return [...current, ...removed];
  })();

  // Keep the selected host in sync once results replace the pre-scan snapshot.
  useEffect(() => {
    if (!selectedHost || !scanResult) return;
    const stillPresent = hosts.some(h => h.ip === selectedHost.ip);
    if (!stillPresent) {
      setState(prev => ({ ...prev, selectedHost: null }));
    }
  }, [scanResult, hosts, selectedHost]);

  return (
    <div className={cn("flex h-screen w-full flex-col", theme === 'dark' ? 'dark' : '')}>
      <Header
        scanStatus={scanStatus}
        subnet={subnet}
        localIp={localIp}
        onScan={startScan}
        onStop={stopScan}
        onOpenSettings={() => setSettingsOpen(true)}
        onExport={(format) => { if (hosts.length > 0) exportHosts(hosts, format); }}
        isDark={theme === 'dark'}
        isDemo={!isTauri}
        onThemeToggle={toggleTheme}
        totalHosts={totalHosts}
        scannedHosts={scannedHosts}
      />
      
      <div className="flex-1 flex overflow-hidden">
              <div style={{ width: panel.width }} className="flex-shrink-0 border-r border-border flex flex-col min-w-0">
                <HostList
                  hosts={hosts}
                  selectedHost={selectedHost}
                  onSelectHost={handleSelectHost}
                  scanStatus={scanStatus}
                />
              </div>
        
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize host list"
          tabIndex={0}
          title="Drag to resize · double-click to reset · arrow keys work when focused"
          onPointerDown={panel.startDrag}
          onDoubleClick={panel.reset}
          onKeyDown={panel.onKeyDown}
          className="relative z-10 w-1.5 flex-shrink-0 cursor-col-resize hover:bg-primary/30 focus:bg-primary/40 focus:outline-none active:bg-primary/50"
        />
        
        <div className="flex-1 flex flex-col min-w-0">
          <HostDetail host={selectedHost} />
        </div>
      </div>
      
      {error && (
        <div className="fixed bottom-20 left-4 right-4 z-50 md:left-auto md:right-4 md:w-96">
          <div className="rounded-lg border border-destructive bg-destructive/10 p-4 text-destructive-foreground shadow-lg animate-slide-up">
            <div className="flex items-center gap-2">
              <svg className="h-5 w-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              <span className="text-sm font-medium">Scan Error</span>
            </div>
            <p className="mt-1 text-sm">{error}</p>
          </div>
        </div>
      )}
      
      <ScanProgressBar progress={scanProgress} status={scanStatus} />

      <ScanSettings
        open={settingsOpen}
        initialPorts={scanOptions.ports ?? null}
        initialSubnet={scanOptions.subnet ?? null}
        onClose={() => setSettingsOpen(false)}
        onSave={updateScanOptions}
      />
    </div>
  );
}

export default App;