import { useState, useEffect, useCallback, useRef, lazy, Suspense } from "react";
import { getSavedState, startScan as runScan, stopScan as runStopScan, preflightScan, scanIpv6Prefix, scanIpv6Candidates, isTauri } from "@/lib/backend";
import { ProfilePanel } from "@/components/ProfilePanel";
import type { ScanProfile } from "@/lib/profiles";
import type { ScanOptions, SelectedIpv6Prefix } from "@/lib/backend";
import { exportHosts } from "@/lib/export";
import { ScanSettings } from "@/components/ScanSettings";
import { HistoryPanel } from "@/components/HistoryPanel";
import { AlertsPanel } from "@/components/AlertsPanel";
import { ToastStack } from "@/components/ToastStack";
import { useAlerts } from "@/hooks/useAlerts";
import { Header } from "@/components/Header";
import { HostList } from "@/components/HostList";
import { DeviceTable } from "@/components/DeviceTable";
import { HostDetail } from "@/components/HostDetail";

// Topology view (issue #10) is lazy so large inventories never slow the main UI.
const TopologyView = lazy(() => import("@/components/TopologyView"));
import { ScanProgressBar } from "@/components/ScanProgressBar";
import { cn, parseSubnet, sameHostInfo } from "@/lib/utils";
import { usePanelWidth } from "@/lib/usePanelWidth";
import { persistScanOutcome } from "@/lib/scan-outcome";
import { enrichEvidence } from "@/lib/device-management";
// Issue #117: pure stop-policy predicates shared with the regression tests.
import { planRemainingPrefixes, stageAllowed, continuePrefixLoop } from "@/lib/scan-stop";
import {
  buildInventory,
  reconcileRegistry,
  loadDeviceRegistry,
  saveDeviceRegistry,
  resolveDeviceIdentity,
} from "@/lib/device-identity";
import { formatIpv6Coverage, mergeHostMaps } from "@/lib/ipv6";
import { useScheduleRunner } from "@/hooks/useScheduleRunner";
import { schedulerStatus as fetchSchedulerStatus, enableScheduler, disableScheduler, discoverMulticast, type OsSchedulerStatus } from "@/lib/backend";
import { mergeDiscoveredDevices } from "@/lib/discovery-merge";
import type { HostState, AppState, HostInfo, DiscoverySource } from "@/types";

function App() {
  // Draggable divider between the host list and detail panels; width persists.
  const panel = usePanelWidth("nsr-panel-width");

  // Scan options (custom ports / subnet) persist across sessions too.
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [scanOptions, setScanOptions] = useState<ScanOptions>(() => {
    try {
      const parsed = JSON.parse(localStorage.getItem("nsr-scan-options") ?? "{}");
      // Migrate selections saved by older versions (string[] -> scoped objects).
      if (Array.isArray(parsed.ipv6Prefixes)) {
        parsed.ipv6Prefixes = parsed.ipv6Prefixes.map((item: unknown) =>
          typeof item === "string" ? { prefix: item } : item
        );
      }
      return parsed;
    } catch {
      return {};
    }
  });
  const scanOptionsRef = useRef(scanOptions);
  scanOptionsRef.current = scanOptions;
  // Provenance of each host's identity claim from multicast discovery (#46):
  // ip -> source. Not persisted — it describes the last scan only.
  const [discoverySources, setDiscoverySources] = useState<Record<string, DiscoverySource>>({});

  const updateScanOptions = useCallback((ports: number[] | null, subnet: string | null, monitorInterval?: number, ipv6Prefixes?: SelectedIpv6Prefix[], discovery?: { mdns: boolean; ssdp: boolean }) => {
    const next: ScanOptions = {
      ports: ports ?? undefined,
      subnet: subnet ?? undefined,
      // Keep the previous v6 selection when the caller omits the field.
      ipv6Prefixes: ipv6Prefixes ?? scanOptionsRef.current.ipv6Prefixes,
      // Multicast discovery (issue #46): off unless explicitly enabled.
      mdns: discovery?.mdns ?? scanOptionsRef.current.mdns,
      ssdp: discovery?.ssdp ?? scanOptionsRef.current.ssdp,
    };
    setScanOptions(next);
    localStorage.setItem("nsr-scan-options", JSON.stringify(next));
    if (monitorInterval !== undefined) {
      setMonitorInterval(monitorInterval);
      localStorage.setItem("nsr-monitor-interval", String(monitorInterval));
    }
  }, []);

  // OS-native scheduled scan registration state (issue #70); null = loading.
  const [osScheduler, setOsScheduler] = useState<OsSchedulerStatus | null>(null);
  // #125: a failed scheduler-status load must be distinguishable from "still loading".
  const [schedulerError, setSchedulerError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    // #125: surface a failure instead of leaving "Checking scheduler…" forever.
    void fetchSchedulerStatus()
      .then((s) => { if (!cancelled) setOsScheduler(s); })
      .catch((err) => {
        console.error("scheduler status failed", err);
        if (!cancelled) setSchedulerError(String(err));
      });
    return () => { cancelled = true; };
  }, []);

  const handleSchedulerToggle = useCallback(async (enabled: boolean, time?: string) => {
    try {
      const status = enabled
        ? await enableScheduler({
            // #167: the time displayed in ScanSettings' schedule panel; no hidden constant.
            time: time ?? "03:00",
            subnet: scanOptionsRef.current.subnet ?? null,
            ports: scanOptionsRef.current.ports ?? null,
          })
        : await disableScheduler();
      setOsScheduler(status);
    } catch (err) {
      console.error("scheduler toggle failed:", err);
    }
  }, []);

  // #167: editing the time while registered re-registers through the same
  // idempotent path — enable_scheduler keeps the OS entry untouched when the
  // time is unchanged and replaces it when it drifted, so scheduler.json is
  // always in sync with what the panel shows.
  const handleSchedulerTimeChange = useCallback(async (time: string) => {
    try {
      setOsScheduler(await enableScheduler({
        time,
        subnet: scanOptionsRef.current.subnet ?? null,
        ports: scanOptionsRef.current.ports ?? null,
      }));
    } catch (err) {
      console.error("scheduler time change failed:", err);
    }
  }, []);

  // Auto-scan interval in seconds (0 = off). Persisted across sessions.
  const [monitorInterval, setMonitorInterval] = useState<number>(() => {
    try {
      return Number(localStorage.getItem("nsr-monitor-interval") ?? 0) || 0;
    } catch {
      return 0;
    }
  });
  const [profilesOpen, setProfilesOpen] = useState(false);
  // Right-pane mode: host details or the interactive topology graph (issue #10).
  const [rightView, setRightView] = useState<'details' | 'topology'>('details');
  // Inventory left-panel mode (issue #170): cards stay the default; the admin
  // table is opt-in and the choice persists across sessions.
  const [inventoryMode, setInventoryMode] = useState<'cards' | 'table'>(() => {
    try { return localStorage.getItem('nsr-inventory-mode') === 'table' ? 'table' : 'cards'; } catch { return 'cards'; }
  });
  // Pre-flight confirmation for a profile scan: exact scope before anything is sent.
  const [pendingProfile, setPendingProfile] = useState<{ profile: ScanProfile; summary: import("@/lib/profiles").PreflightSummary | null; error: string | null } | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyVersion, setHistoryVersion] = useState(0);
  // Monitoring alerts (issue #11): rules + timeline live in a dedicated hook.
  const alerts = useAlerts();
  // Summary of the last completed scan, shown as a transient toast.
  const [scanSummary, setScanSummary] = useState<{ added: number; modified: number; unchanged: number; removed: number } | null>(null);
  // Issue #172: coverage lines from candidate-enriched IPv6 discovery (last scan only).
  const [v6CoverageLines, setV6CoverageLines] = useState<string[]>([]);
  // True when the most recent scan ended via Stop/cancel (#79d): rendering
  // must not report unprobed hosts as removed for a scan without coverage.
  const [scanWasCancelled, setScanWasCancelled] = useState(false);
  // Notice when a scheduled scan was skipped because its window expired while
  // another scan was still running (issue #40) — deferred runs stay visible.
  const [scheduleNotice, setScheduleNotice] = useState<string | null>(null);

  const [state, setState] = useState<AppState>({
    scanStatus: 'idle',
    scanProgress: null,
    scanResult: null,
    error: null,
    selectedHost: null,
    theme: 'dark',
  });

  // Hosts currently displayed (from the last completed scan) — used as the diff baseline for the next scan.
  const previousHostsRef = useRef<Record<string, HostInfo>>({});
  // Set when the user presses Stop; consumed by the completion handler to
  // classify the partial result as a cancelled scan (issue #15). Reset at
  // every launch so a rejected stop cannot leak into the next scan (#79b).
  const cancelledScanRef = useRef(false);
  // Monotonic scan generation (#79a/#79c): every launch claims a number;
  // completion/error handlers whose generation went stale (stopped or
  // superseded) return without touching UI state or persistence.
  const scanGenRef = useRef(0);
  // Live scan-status mirror so re-entrancy guards never read stale closures.
  const scanStatusRef = useRef(state.scanStatus);
  scanStatusRef.current = state.scanStatus;
  // Kept separate from previousHostsRef so classification survives the success handler.
  // State, not a ref: mutating a ref during async completions never re-renders,
  // so baseline-classified hosts could show stale status until an unrelated
  // state change (#113). setState on each assignment drives the re-render.
  const [baselineMap, setBaselineMap] = useState<Record<string, HostInfo>>({});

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
        // #125: don't let a slow cache load overwrite a scan that already started.
        if (scanGenRef.current !== 0) return;
        if (saved && Object.keys(saved).length > 0) {
          previousHostsRef.current = saved;
          setBaselineMap(saved);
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

  // Show the exact scope of a profile scan and only start after confirmation.
  const confirmProfileScan = useCallback(async (profile: ScanProfile) => {
    setProfilesOpen(false);
    setPendingProfile({ profile, summary: null, error: null });
    try {
      const summary = await preflightScan(profile);
      setPendingProfile({ profile, summary, error: null });
    } catch (e) {
      setPendingProfile({ profile, summary: null, error: String(e) });
    }
  }, []);

  const startScan = useCallback(async () => {
    // Issue #79(c): re-entrancy guard — double-clicks, monitor timers and
    // scheduled runners must never overlap two scans corrupting each other.
    if (scanStatusRef.current === 'scanning') return;
    const generation = ++scanGenRef.current;
    // Issue #79(b): a fresh launch clears any leaked cancellation flag so a
    // previously rejected Stop cannot misclassify this scan as cancelled.
    cancelledScanRef.current = false;
    setScanWasCancelled(false);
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
    setScanSummary(null);
    setV6CoverageLines([]);

    try {
      // Progress arrives via Tauri events on the desktop, or from the
      // simulated engine in browser demo mode — same callback either way.
      const result = await runScan(
        (progress) => {
          // #125: skip superseded scans and late events from a stopped scan.
          if (generation !== scanGenRef.current || cancelledScanRef.current) return;
          setState(prev => ({
            ...prev,
            scanProgress: progress,
          }));
        },
        scanOptionsRef.current
      );

      // Issue #79(a): if this scan was stopped or superseded while running,
      // its late completion must not overwrite live state or persistence.
      if (generation !== scanGenRef.current) return;

      // IPv6 (issue #14): sweep each explicitly selected v6 prefix and merge the
      // hosts into the same result. Failures are per-prefix and non-fatal.
      const v6Prefixes = scanOptionsRef.current.ipv6Prefixes ?? [];
      // Issue #117: a cancel token set during IPv4 zeroes the remaining-prefix
      // plan before ANY prefix launches.
      const plannedPrefixes = planRemainingPrefixes(v6Prefixes, cancelledScanRef.current);
      // Issue #172 coverage lines gathered across all selected prefixes.
      const v6CoverageLines: string[] = [];
      if (v6Prefixes.length > 0) {
          for (const selectedPrefix of plannedPrefixes) {
          if (!continuePrefixLoop(cancelledScanRef.current)) break; // stop observed mid-loop
          try {
            const profile = scanOptionsRef.current;
            const v6 = await scanIpv6Prefix(
              selectedPrefix.prefix,
              // #125: skip superseded scans and late events from a stopped scan.
              (progress) => {
                if (generation !== scanGenRef.current || cancelledScanRef.current) return;
                setState((prev) => ({ ...prev, scanProgress: progress }));
              },
              profile.ports,
              selectedPrefix.interface,
              profile.timeoutMs,
              profile.concurrency
            );
            result.hosts = mergeHostMaps(result.hosts, v6.hosts);
            if (v6.cancelled) cancelledScanRef.current = true;
            // Issue #172: candidate-enriched discovery ADDS real hosts the capped
            // sample misses (neighbour cache, interface tables, imported lists).
            if (!cancelledScanRef.current) {
              try {
                const cand = await scanIpv6Candidates(
                  selectedPrefix.prefix,
                  (progress) => {
                    if (generation !== scanGenRef.current || cancelledScanRef.current) return;
                    setState((prev) => ({ ...prev, scanProgress: progress }));
                  },
                  profile.ports,
                  selectedPrefix.interface,
                  profile.timeoutMs,
                  profile.concurrency,
                  scanOptionsRef.current.ipv6Addresses
                );
                result.hosts = mergeHostMaps(result.hosts, cand.hosts);
                v6CoverageLines.push(...formatIpv6Coverage(cand.coverage));
                for (const d of cand.diagnostics) console.warn(`IPv6 candidate source: ${d}`);
                if (cand.cancelled) cancelledScanRef.current = true;
              } catch (e) {
                console.warn(`IPv6 candidate discovery failed (${selectedPrefix.prefix}):`, e);
              }
            }
          } catch (e) {
            console.warn(`IPv6 prefix scan failed (${selectedPrefix.prefix}${selectedPrefix.interface ? `%${selectedPrefix.interface}` : ""}):`, e);
          }
        }
        result.totalScanned = Object.keys(result.hosts).length;
      }
      setV6CoverageLines(v6CoverageLines);

      // A scan stopped via Stop returns only the hosts found so far; persistScanOutcome
      // marks it "cancelled" and keeps the old baseline (no mass-removal false positives).
      // Multicast discovery (issue #46): opt-in read-only mDNS/SSDP listen, merged as
      // presence-only identity claims. Failures are non-fatal — TCP scan stands alone.
      const { mdns: useMdns, ssdp: useSsdp } = scanOptionsRef.current;
      // Issue #117: once cancellation fired, discovery is skipped entirely —
      // Stop must not let post-scan stages probe the network afterwards.
      if ((useMdns || useSsdp) && stageAllowed(cancelledScanRef.current)) {
        try {
          const discovery = await discoverMulticast(Boolean(useMdns), Boolean(useSsdp));
          result.hosts = mergeDiscoveredDevices(discovery.devices, result.hosts);
          setDiscoverySources(Object.fromEntries(discovery.devices.map((d) => [d.ip, d.source])));
        } catch (err) {
          console.warn("Multicast discovery failed:", err);
          setDiscoverySources({});
        }
      } else {
        setDiscoverySources({});
      }
      if (generation !== scanGenRef.current) return; // stopped mid-sweep — drop the partial result
      const cancelled = cancelledScanRef.current;
      cancelledScanRef.current = false;
      const baseline = previousHostsRef.current;
      setBaselineMap(baseline);
      if (!cancelled) previousHostsRef.current = result.hosts;

      const counts = persistScanOutcome(result, baseline, cancelled);
      // Device identity registry (issue #48): MAC-keyed merges and per-device
      // IP history, persisted so a DHCP address change stays traceable across
      // rescans and app restarts. Best-effort: storage may be unavailable.
      const identityNow = Date.now();
      let registry = reconcileRegistry(loadDeviceRegistry(), buildInventory(result.hosts, identityNow), identityNow);
      // Issue #54: hostname/vendor/open ports/service banners SUPPORT existing
      // attributions with fresh evidence lines (never new merge keys).
      for (const [ip, info] of Object.entries(result.hosts)) {
        const identity = resolveDeviceIdentity(info, ip);
        registry = enrichEvidence(registry, identity.key, info);
      }
      saveDeviceRegistry(registry);
      setHistoryVersion(v => v + 1);
      setScanSummary(counts);

      // Monitoring alerts (issue #11): compare against the trusted baseline.
      // Cancelled scans only produce new-device alerts and never touch misses.
      alerts.evaluate(baseline, result.hosts, cancelled);

      setScanWasCancelled(cancelled);
      setState(prev => ({
        ...prev,
        // Issue #79(a): a cancelled/stopped scan settles as idle — it never
        // masquerades as a completed inventory over the user's Stop.
        scanStatus: cancelled ? 'idle' : 'completed',
        scanResult: result,
        scanProgress: prev.scanProgress ? {
          ...prev.scanProgress,
          current: prev.scanProgress.total,
          isScanning: false,
          endTime: Date.now(),
        } : null,
      }));
    } catch (error) {
      if (generation !== scanGenRef.current) return; // stale failure — ignore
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

  // Confirmed profile scan: persist the scope as the active options, then run.
  const launchProfileScan = useCallback((profile: ScanProfile) => {
    setPendingProfile(null);
    // Profile scans keep any user-selected IPv6 prefixes (issue #14).
    const options: ScanOptions = { ports: profile.ports, targets: profile.targets, timeoutMs: profile.timeoutMs ?? undefined, concurrency: profile.concurrency ?? undefined, ipv6Prefixes: scanOptionsRef.current.ipv6Prefixes, ipv6Addresses: profile.ipv6Addresses };
    scanOptionsRef.current = options;
    setScanOptions(options);
    localStorage.setItem("nsr-scan-options", JSON.stringify(options));
    void startScan();
  }, [startScan]);

  // Bulk rescan from the device table (#170): targeted /32 scans of the
  // selected hosts through the same guarded launch path.
  const bulkRescan = useCallback((ips: string[]) => {
    if (ips.length === 0 || scanStatusRef.current === 'scanning') return;
    const options: ScanOptions = { targets: ips.map((ip) => `${ip}/32`), ipv6Prefixes: scanOptionsRef.current.ipv6Prefixes };
    scanOptionsRef.current = options;
    setScanOptions(options);
    try { localStorage.setItem("nsr-scan-options", JSON.stringify(options)); } catch { /* best-effort */ }
    void startScan();
  }, [startScan]);

  // Auto-dismiss the scan-summary toast after a few seconds.
  useEffect(() => {
    if (!scanSummary) return;
    const id = setTimeout(() => setScanSummary(null), 6000);
    return () => clearTimeout(id);
  }, [scanSummary]);

  // Auto-dismiss the schedule-skipped notice after a few seconds.
  useEffect(() => {
    if (!scheduleNotice) return;
    const id = setTimeout(() => setScheduleNotice(null), 6000);
    return () => clearTimeout(id);
  }, [scheduleNotice]);

  // Surface scheduled runs skipped while the scanner was busy (issue #40).
  const handleScheduleSkipped = useCallback((names: string[]) => {
    console.warn(`Scheduled scans skipped (window passed while scanning): ${names.join(", ")}`);
    setScheduleNotice(
      `Scheduled scan${names.length > 1 ? "s" : ""} skipped: ${names.join(", ")} — ` +
      "the time window passed while another scan was still running."
    );
  }, []);

  // Auto-scan on an interval when monitoring is enabled. The timer re-arms after
  // every scan completes (scanStatus change), so scans are spaced by the interval.
  useEffect(() => {
    if (!monitorInterval || monitorInterval <= 0) return;
    const id = setTimeout(() => {
      if (scanStatusRef.current !== 'scanning') startScan();
    }, monitorInterval * 1000);
    return () => clearTimeout(id);
  }, [monitorInterval, state.scanStatus, startScan]);

  // Local opt-in scheduled scans (issue #15/#40); logic lives in the hook.
  useScheduleRunner(state.scanStatus === 'scanning', startScan, { onSkipped: handleScheduleSkipped });

  const stopScan = useCallback(async () => {
    // The backend returns the partial host map when stopped; flag it so the
    // completion handler records the scan as "cancelled" instead of letting
    // it masquerade as a complete inventory. Flagged BEFORE the call because
    // the scan promise may settle first; cleared again if the stop itself
    // fails, so the flag cannot leak into the next scan (#79b).
    cancelledScanRef.current = true;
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
      cancelledScanRef.current = false;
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
    const previous = baselineMap;
    const lastSeen = Date.now();

    const classify = (ip: string, info: HostInfo): HostState => {
      const before = previous[ip];
      let status: HostState['status'] = 'added';
      if (before) {
        status = sameHostInfo(before, info) ? 'unchanged' : 'modified';
      }
      return { ip, info, status, lastSeen, previousInfo: before };
    };

    const current = Object.entries(scanResult.hosts).map(([ip, info]) => classify(ip, info));

    // Issue #79(d): a cancelled scan probed only part of the subnet — hosts
    // missing from its partial result were never evaluated, so calling them
    // "removed" is the mass false-positive the comments claim to prevent.
    // Only a scan that actually completed may mark removals.
    const removed: HostState[] = scanWasCancelled
      ? []
      : Object.keys(previous)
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
        onOpenProfiles={() => setProfilesOpen(true)}
        onExport={(format) => { if (hosts.length > 0) exportHosts(hosts, format); }}
        isDark={theme === 'dark'}
        isDemo={!isTauri}
        onThemeToggle={toggleTheme}
        totalHosts={totalHosts}
        scannedHosts={scannedHosts}
        monitorInterval={monitorInterval}
        onOpenHistory={() => setHistoryOpen(true)}
        onOpenAlerts={() => alerts.setAlertsOpen(true)}
        unackedAlerts={alerts.unackedCount}
      />
      
      <div className="flex-1 flex overflow-hidden">
          <div style={{ width: panel.width }} className="flex-shrink-0 border-r border-border flex flex-col min-w-0 min-h-0">
            <div className="flex items-center gap-1 border-b border-border px-2 py-1" role="group" aria-label="Inventory view mode">
              {(['cards', 'table'] as const).map((mode) => (
                <button key={mode} aria-pressed={inventoryMode === mode}
                  onClick={() => {
                    setInventoryMode(mode);
                    try { localStorage.setItem('nsr-inventory-mode', mode); } catch { /* best-effort */ }
                  }}
                  className={cn("rounded-md px-2 py-0.5 text-xs capitalize",
                    inventoryMode === mode ? "bg-accent font-medium" : "text-muted-foreground hover:text-foreground")}>
                  {mode === 'cards' ? 'Cards' : 'Table'}
                </button>
              ))}
            </div>
            {inventoryMode === 'table' ? (
              <DeviceTable hosts={hosts} selectedHostIp={selectedHost?.ip ?? null} onSelectHost={handleSelectHost} onRescan={bulkRescan} />
            ) : (
            <HostList
              hosts={hosts}
              selectedHost={selectedHost}
              onSelectHost={handleSelectHost}
              scanStatus={scanStatus}
            />
            )}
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
        
        <div className="flex-1 flex flex-col min-w-0 min-h-0">
          <div className="flex items-center gap-1 border-b border-border px-3 py-1.5" role="tablist" aria-label="Detail panel view">
            {(['details', 'topology'] as const).map(v => (
              <button
                key={v}
                id={`tab-${v}`}
                role="tab"
                aria-selected={rightView === v}
                aria-controls={`panel-${v}`}
                onClick={() => setRightView(v)}
                className={cn("rounded-md px-3 py-1 text-sm capitalize",
                  rightView === v ? "bg-accent font-medium" : "text-muted-foreground hover:text-foreground")}
              >
                {v === 'details' ? 'Host details' : 'Topology'}
              </button>
            ))}
          </div>
          {rightView === 'details' ? (
            <div role="tabpanel" id="panel-details" aria-labelledby="tab-details" className="flex-1 flex flex-col min-w-0 min-h-0">
              <HostDetail host={selectedHost} discoveredVia={discoverySources[selectedHost?.ip ?? ""]} />
            </div>
          ) : (
            <div role="tabpanel" id="panel-topology" aria-labelledby="tab-topology" className="flex-1 flex flex-col min-w-0 min-h-0">
              <Suspense fallback={<div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">Loading topology…</div>}>
                <TopologyView
                  hosts={hosts}
                  localIp={scanResult?.localIp || null}
                  selectedIp={selectedHost?.ip ?? null}
                  onSelectHost={handleSelectHost}
                />
              </Suspense>
            </div>
          )}
        </div>
      </div>
      
      {scanSummary && (
        <div role="status" aria-live="polite" className="fixed bottom-20 left-4 z-50 w-80 max-w-[calc(100vw-2rem)]">
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 shadow-lg animate-slide-up dark:bg-emerald-500/15">
            <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
              <svg className="h-5 w-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span className="text-sm font-medium">Scan complete</span>
              <button
                onClick={() => setScanSummary(null)}
                aria-label="Dismiss summary"
                className="ml-auto rounded p-0.5 text-emerald-600/70 hover:bg-emerald-500/20 hover:text-emerald-600 dark:text-emerald-400/70 dark:hover:text-emerald-300"
              >
                <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <p className="mt-1.5 text-sm text-foreground">
              <span className="font-medium text-emerald-600 dark:text-emerald-400">+{scanSummary.added}</span> added ·{' '}
              <span className="font-medium text-amber-600 dark:text-amber-400">{scanSummary.modified}</span> modified ·{' '}
              <span className="font-medium text-muted-foreground">{scanSummary.unchanged}</span> unchanged ·{' '}
              <span className="font-medium text-destructive">−{scanSummary.removed}</span> removed
            </p>
            {v6CoverageLines.length > 0 && (
              <div className="mt-2 space-y-1 text-xs text-muted-foreground">
                {v6CoverageLines.map((line) => (<p key={line}>{line}</p>))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Issue #40: skipped scheduled runs are surfaced, never silent. */}
      {scheduleNotice && (
        <div role="status" aria-live="polite" className="fixed bottom-40 left-4 z-50 w-80 max-w-[calc(100vw-2rem)]">
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 shadow-lg animate-slide-up dark:bg-amber-500/15">
            <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400">
              <svg className="h-5 w-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              <span className="text-sm font-medium">Scheduled scan skipped</span>
              <button
                onClick={() => setScheduleNotice(null)}
                aria-label="Dismiss notice"
                className="ml-auto rounded p-0.5 text-amber-600/70 hover:bg-amber-500/20 hover:text-amber-600 dark:text-amber-400/70 dark:hover:text-amber-300"
              >
                <svg className="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <p className="mt-1.5 text-sm text-foreground">{scheduleNotice}</p>
          </div>
        </div>
      )}

      {error && (
        <div role="alert" aria-live="assertive" className="fixed bottom-20 left-4 right-4 z-50 md:left-auto md:right-4 md:w-96">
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
        initialMonitorInterval={monitorInterval}
        initialIpv6Prefixes={scanOptions.ipv6Prefixes ?? []}
        initialMdns={Boolean(scanOptions.mdns)}
        initialSsdp={Boolean(scanOptions.ssdp)}
        schedulerStatus={osScheduler}
        schedulerError={schedulerError}
        onSchedulerToggle={handleSchedulerToggle}
        onSchedulerTimeChange={handleSchedulerTimeChange}
        onClose={() => setSettingsOpen(false)}
        onSave={updateScanOptions}
      />

      <HistoryPanel
        open={historyOpen}
        version={historyVersion}
        onClose={() => setHistoryOpen(false)}
      />

      <AlertsPanel
        open={alerts.alertsOpen}
        state={alerts.alertState}
        rules={alerts.alertRules}
        onClose={() => alerts.setAlertsOpen(false)}
        onRulesChange={alerts.updateRules}
        onAcknowledge={alerts.acknowledge}
        onClear={alerts.clear}
        ruleConfig={alerts.ruleConfig}
        deliveries={alerts.deliveries}
        onRuleConfigChange={alerts.updateRuleConfig}
        onTestRule={(id) => {
          const rule = alerts.ruleConfig.rules.find((r) => r.id === id);
          if (rule) void alerts.testRule(rule);
        }}
        onTestWebhook={() => void alerts.testWebhook()}
        onSaveWebhookUrl={alerts.setWebhookUrl}
        onRetryDelivery={(record) => void alerts.retryDelivery(record)}
      />

      <ToastStack />

      <ProfilePanel
        open={profilesOpen}
        defaultSubnet={subnet && subnet !== 'Detecting...' ? subnet : ''}
        onClose={() => setProfilesOpen(false)}
        onPickProfile={(profile) => void confirmProfileScan(profile)}
      />

      {/* Pre-flight confirmation: exact scope before anything hits the wire. */}
      {pendingProfile && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="w-full max-w-md rounded-lg border border-border bg-card p-6 shadow-xl" role="dialog" aria-label="Confirm scan scope">
            <h2 className="mb-2 text-lg font-semibold">Scan “{pendingProfile.profile.name}”?</h2>
            {pendingProfile.error && <p className="text-sm text-red-400">{pendingProfile.error}</p>}
            {!pendingProfile.error && !pendingProfile.summary && <p className="text-sm text-muted-foreground">Validating scope…</p>}
            {pendingProfile.summary && (
              <div className="space-y-2 text-sm">
                <p className="font-mono text-muted-foreground">{pendingProfile.profile.targets.join(", ")}</p>
                <p>{pendingProfile.summary.targetCount} hosts · {pendingProfile.summary.portCount} ports · <strong>{pendingProfile.summary.probeCount.toLocaleString()} probes</strong></p>
                {!pendingProfile.summary.allTargetsLocal && (
                  <p className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-amber-400">
                    Heads up: some targets are not on your directly connected network.
                  </p>
                )}
              </div>
            )}
            <div className="mt-4 flex justify-end gap-2">
              <button className="rounded px-3 py-1.5 text-sm hover:bg-accent" onClick={() => setPendingProfile(null)}>Cancel</button>
              <button className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                disabled={!pendingProfile.summary}
                onClick={() => launchProfileScan(pendingProfile.profile)}>
                Start scan
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;