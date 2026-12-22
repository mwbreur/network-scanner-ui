// Administration-grade device table (issue #170): dense sortable rows with
// configurable columns, cross-field search, AND/OR saved views persisted to
// localStorage + exportable configs, bulk selection actions (tag / type /
// export / rescan) and keyboard navigation. Card mode remains untouched.
import { useEffect, useMemo, useRef, useState } from "react";
import { cn } from "@/lib/utils";
import { exportHosts } from "@/lib/export";
import {
  loadDeviceAnnotations, saveDeviceAnnotation, resolveDeviceIdentity,
} from "@/lib/device-identity";
import type { HostState } from "@/types";
import {
  ALL_COLUMNS, COLUMN_LABELS, PREDICATE_IDS,
  applyInventoryFilters, sortHosts,  makeView,
  exportViewsJson, parseImportedViews, selectHostsById, bulkRescanTargets,
  loadSavedViews, saveSavedViews, loadTablePrefs, saveTablePrefs,
  DEFAULT_COLUMNS,
  type ColumnId, type Density, type PredicateId, type SavedView, type SortDir, type ViewMode,
} from "@/lib/inventory-filters";

const PREDICATE_LABELS: Record<PredicateId, string> = {
  "new-devices": "New devices",
  offline: "Offline",
  windows: "Windows hosts",
  printers: "Printers",
  cameras: "Cameras",
  "exposed-mgmt-ports": "Exposed mgmt ports",
  "expiring-tls": "Expiring TLS",
};

const ROW_HEIGHTS: Record<Density, number> = { compact: 28, cozy: 40 };
// Windowing kicks in above this row count so large inventories stay smooth.
const WINDOW_THRESHOLD = 150;

interface DeviceTableProps {
  hosts: HostState[];
  selectedHostIp: string | null;
  onSelectHost: (host: HostState) => void;
  onRescan: (ips: string[]) => void;
}

export function DeviceTable({ hosts, selectedHostIp, onSelectHost, onRescan }: DeviceTableProps) {
  const [query, setQuery] = useState("");
  const [views, setViews] = useState<SavedView[]>(() => loadSavedViews());
  const [activeViewIds, setActiveViewIds] = useState<Set<string>>(new Set());
  const [prefs, setPrefs] = useState(() => loadTablePrefs());
  const [sort, setSort] = useState<{ column: ColumnId; dir: SortDir }>({ column: "ip", dir: "asc" });
  const [selection, setSelection] = useState<Set<string>>(new Set());
  const [focusedIndex, setFocusedIndex] = useState(0);
  const [scrollTop, setScrollTop] = useState(0);
  // Open panels inside the toolbar.
  const [viewsPanelOpen, setViewsPanelOpen] = useState(false);
  const [columnsPanelOpen, setColumnsPanelOpen] = useState(false);
  const [savePanelOpen, setSavePanelOpen] = useState(false);
  const [newViewName, setNewViewName] = useState("");
  const [newViewMode, setNewViewMode] = useState<ViewMode>("or");
  const [newViewPredicates, setNewViewPredicates] = useState<Set<PredicateId>>(new Set());
  const [tagInputOpen, setTagInputOpen] = useState(false);
  const [tagValue, setTagValue] = useState("");
  const [typeInputOpen, setTypeInputOpen] = useState(false);
  const [typeValue, setTypeValue] = useState("");
  const [rescanConfirm, setRescanConfirm] = useState(false);

  const viewportRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const activeViews = useMemo(
    () => views.filter((v) => activeViewIds.has(v.id)),
    [views, activeViewIds],
  );
  const filtered = useMemo(() => applyInventoryFilters(hosts, query, activeViews), [hosts, query, activeViews]);
  const rows = useMemo(() => sortHosts(filtered, sort.column, sort.dir), [filtered, sort]);

  const rowHeight = ROW_HEIGHTS[prefs.density];
  const windowed = rows.length > WINDOW_THRESHOLD;
  const visibleCount = Math.ceil(400 / rowHeight) + 10;
  const startIdx = windowed ? Math.max(0, Math.floor(scrollTop / rowHeight) - 3) : 0;
  const endIdx = windowed ? Math.min(rows.length, startIdx + visibleCount) : rows.length;
  const visibleRows = rows.slice(startIdx, endIdx);

  // Keyboard focus follows focusedIndex when the window shifts.
  useEffect(() => {
    if (!viewportRef.current) return;
    const el = viewportRef.current.querySelector<HTMLElement>(`[data-row-index="${focusedIndex}"]`);
    if (el) el.focus();
  }, [focusedIndex, startIdx]);

  const toggleView = (id: string) => {
    setActiveViewIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const persistViews = (next: SavedView[]) => {
    setViews(next);
    saveSavedViews(next);
  };

  const updatePrefs = (patch: Partial<typeof prefs>) => {
    const next = { ...prefs, ...patch };
    setPrefs(next);
    saveTablePrefs(next);
  };

  const toggleSort = (column: ColumnId) => {
    setSort((prev) => prev.column === column
      ? { column, dir: prev.dir === "asc" ? "desc" : "asc" }
      : { column, dir: "asc" });
  };

  const moveColumn = (column: ColumnId, delta: number) => {
    const cols = [...prefs.columns];
    const from = cols.indexOf(column);
    const to = from + delta;
    if (from < 0 || to < 0 || to >= cols.length) return;
    [cols[from], cols[to]] = [cols[to], cols[from]];
    updatePrefs({ columns: cols });
  };

  const toggleSelection = (ip: string) => {
    setSelection((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip); else next.add(ip);
      return next;
    });
  };

  const selectedHosts = useMemo(() => selectHostsById(hosts, [...selection]), [hosts, selection]);

  // Bulk annotation: append a tag / set deviceType on every selected device's
  // stable identity via the existing annotation store.
  const annotateBulk = (field: "tags" | "deviceType", value: string) => {
    const trimmed = value.trim();
    if (!trimmed || selectedHosts.length === 0) return;
    const annotations = loadDeviceAnnotations();
    for (const host of selectedHosts) {
      const key = resolveDeviceIdentity(host.info, host.ip).key;
      const current = annotations[key] ?? {};
      if (field === "tags") {
        const tags = [...new Set([...(current.tags ?? []), trimmed])];
        saveDeviceAnnotation(key, { ...current, tags });
      } else {
        saveDeviceAnnotation(key, { ...current, deviceType: trimmed });
      }
    }
  };

  const exportSelected = (format: "csv" | "json" | "html") => {
    if (selectedHosts.length === 0) return;
    exportHosts(selectedHosts, format);
  };

  const rescanTargets = bulkRescanTargets(hosts, [...selection]);

  const rowKey = (h: HostState) => h.ip;

  const cellValue = (h: HostState, column: ColumnId): React.ReactNode => {
    switch (column) {
      case "status": return h.status;
      case "ip": return h.ip;
      case "hostname": return h.info.hostname ?? "—";
      case "vendor": return h.info.vendor ?? "—";
      case "mac": return h.info.mac ?? "—";
      case "ports": return h.info.open_ports.length === 0 ? "—" : h.info.open_ports.join(", ");
      case "tls": return h.info.tls ? `${h.info.tls.days_remaining}d` : "—";
      case "latency": return h.info.latency_ms != null ? `${h.info.latency_ms} ms` : "—";
      case "lastSeen": return new Date(h.lastSeen).toLocaleString();
    }
  };

  const onRowKeyDown = (e: React.KeyboardEvent, index: number, host: HostState) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = index + (e.key === "ArrowDown" ? 1 : -1);
      if (next < 0 || next >= rows.length) return;
      setFocusedIndex(next);
      // Scroll the newly focused row into view when windowing hides it.
      const el = viewportRef.current?.querySelector<HTMLElement>(`[data-row-index="${next}"]`);
      if (!el && viewportRef.current) {
        viewportRef.current.scrollTop = Math.max(0, (next - 1) * rowHeight - viewportRef.current.clientHeight / 2);
      }
    } else if (e.key === " ") {
      e.preventDefault();
      toggleSelection(host.ip);
    } else if (e.key === "Enter") {
      e.preventDefault();
      onSelectHost(host);
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Toolbar: search, views, columns, density. */}
      <div className="border-b border-border px-2 py-1.5 space-y-1.5">
        <div className="flex items-center gap-2">
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search IP, hostname, MAC, vendor, ports…"
            aria-label="Search devices"
            className="flex-1 min-w-0 rounded border border-border bg-card px-2 py-1 text-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
          <button
            onClick={() => setViewsPanelOpen((v) => !v)}
            aria-expanded={viewsPanelOpen}
            className={cn("rounded border border-border px-2 py-1 text-xs", viewsPanelOpen && "bg-accent")}
          >
            Views ({activeViewIds.size})
          </button>
          <button
            onClick={() => setColumnsPanelOpen((v) => !v)}
            aria-expanded={columnsPanelOpen}
            className="rounded border border-border px-2 py-1 text-xs"
          >
            Columns
          </button>
          <button
            onClick={() => updatePrefs({ density: prefs.density === "compact" ? "cozy" : "compact" })}
            aria-label={`Row density: ${prefs.density}`}
            className="rounded border border-border px-2 py-1 text-xs"
          >
            {prefs.density === "compact" ? "Compact" : "Cozy"}
          </button>
        </div>

        {viewsPanelOpen && (
          <div className="rounded border border-border bg-card p-2 space-y-2 text-sm">
            <div className="flex flex-wrap gap-1.5">
              {views.length === 0 && <span className="text-muted-foreground">No saved views yet.</span>}
              {views.map((v) => (
                <button
                  key={v.id}
                  onClick={() => toggleView(v.id)}
                  aria-pressed={activeViewIds.has(v.id)}
                  title={`${v.mode.toUpperCase()} of: ${v.predicates.map((p) => PREDICATE_LABELS[p]).join(", ") || "none"}`}
                  className={cn("rounded border border-border px-2 py-0.5 text-xs",
                    activeViewIds.has(v.id) ? "bg-primary/15 border-primary/40" : "")}
                >
                  {v.name} <span className="text-muted-foreground">({v.mode})</span>
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => setSavePanelOpen((v) => !v)} aria-expanded={savePanelOpen}
                className="rounded border border-border px-2 py-0.5 text-xs">Save current filter…</button>
              <button
                onClick={() => {
                  const blob = new Blob([exportViewsJson(views)], { type: "application/json" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url; a.download = "nsr-views.json"; a.click();
                  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                }}
                disabled={views.length === 0}
                className="rounded border border-border px-2 py-0.5 text-xs disabled:opacity-50">Export views</button>
              <button onClick={() => fileInputRef.current?.click()}
                className="rounded border border-border px-2 py-0.5 text-xs">Import views</button>
              <input ref={fileInputRef} type="file" accept=".json,application/json" className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    const text = await file.text();
                    const report = parseImportedViews(text, views);
                    persistViews(report.views);
                  } catch {
                    // Bad file: keep existing views untouched.
                  }
                  e.target.value = "";
                }} />
            </div>
            {savePanelOpen && (
              <div className="space-y-1.5 border-t border-border pt-1.5">
                <input value={newViewName} onChange={(e) => setNewViewName(e.target.value)}
                  placeholder="View name" aria-label="New view name"
                  className="w-full rounded border border-border bg-card px-2 py-1 text-xs" />
                <div className="flex flex-wrap gap-1">
                  {PREDICATE_IDS.map((id) => (
                    <button key={id} aria-pressed={newViewPredicates.has(id)}
                      onClick={() => setNewViewPredicates((prev) => {
                        const next = new Set(prev);
                        if (next.has(id)) next.delete(id); else next.add(id);
                        return next;
                      })}
                      className={cn("rounded border border-border px-1.5 py-0.5 text-xs",
                        newViewPredicates.has(id) ? "bg-accent" : "")}>
                      {PREDICATE_LABELS[id]}
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-2">
                  <select value={newViewMode} onChange={(e) => setNewViewMode(e.target.value as ViewMode)}
                    aria-label="View match mode" className="rounded border border-border bg-card px-1 py-0.5 text-xs">
                    <option value="or">Match any (OR)</option>
                    <option value="and">Match all (AND)</option>
                  </select>
                  <button
                    disabled={!newViewName.trim() || newViewPredicates.size === 0}
                    onClick={() => {
                      const view = makeView(newViewName, newViewMode, [...newViewPredicates]);
                      persistViews([...views, view].slice(0, 50));
                      setActiveViewIds((prev) => new Set([...prev, view.id]));
                      setNewViewName(""); setNewViewPredicates(new Set()); setSavePanelOpen(false);
                    }}
                    className="rounded bg-primary px-2 py-0.5 text-xs text-primary-foreground disabled:opacity-50">Save view</button>
                  <button onClick={() => setSavePanelOpen(false)} className="text-xs text-muted-foreground">Cancel</button>
                </div>
              </div>
            )}
          </div>
        )}

        {columnsPanelOpen && (
          <div className="rounded border border-border bg-card p-2 text-sm space-y-1">
            <p className="text-xs text-muted-foreground">Visible columns, in order:</p>
            {prefs.columns.map((col) => (
              <div key={col} className="flex items-center gap-2">
                <button onClick={() => updatePrefs({ columns: prefs.columns.filter((c) => c !== col) })}
                  aria-label={`Hide column ${COLUMN_LABELS[col]}`} className="text-xs text-muted-foreground hover:text-foreground">✕</button>
                <span className="flex-1">{COLUMN_LABELS[col]}</span>
                <button onClick={() => moveColumn(col, -1)} aria-label={`Move ${COLUMN_LABELS[col]} up`} className="text-xs">↑</button>
                <button onClick={() => moveColumn(col, 1)} aria-label={`Move ${COLUMN_LABELS[col]} down`} className="text-xs">↓</button>
              </div>
            ))}
            {ALL_COLUMNS.filter((c) => !prefs.columns.includes(c)).length > 0 && (
              <div className="flex flex-wrap gap-1 pt-1 border-t border-border">
                {ALL_COLUMNS.filter((c) => !prefs.columns.includes(c)).map((col) => (
                  <button key={col} onClick={() => updatePrefs({ columns: [...prefs.columns, col] })}
                    className="rounded border border-border px-1.5 py-0.5 text-xs">+ {COLUMN_LABELS[col]}</button>
                ))}
              </div>
            )}
            {prefs.columns.length === 0 && (
              <button onClick={() => updatePrefs({ columns: [...DEFAULT_COLUMNS] })} className="text-xs text-primary">Reset to defaults</button>
            )}
          </div>
        )}
      </div>

      {/* Bulk action bar when anything is selected. */}
      {selection.size > 0 && (
        <div role="status" aria-live="polite" className="flex items-center gap-2 border-b border-border bg-primary/5 px-2 py-1 text-xs">
          <span>{selection.size} selected</span>
          <button onClick={() => setSelection(new Set(rows.map(rowKey)))}>Select all ({rows.length})</button>
          <button onClick={() => setSelection(new Set())}>Clear</button>
          <button onClick={() => setTagInputOpen((v) => !v)} aria-expanded={tagInputOpen}>Tag…</button>
          <button onClick={() => setTypeInputOpen((v) => !v)} aria-expanded={typeInputOpen}>Assign type…</button>
          <button onClick={() => exportSelected("csv")}>Export CSV</button>
          <button onClick={() => exportSelected("json")}>JSON</button>
          <button onClick={() => setRescanConfirm(true)}>Rescan…</button>
        </div>
      )}
      {tagInputOpen && (
        <div className="flex items-center gap-2 border-b border-border px-2 py-1 text-xs">
          <input value={tagValue} onChange={(e) => setTagValue(e.target.value)} placeholder="Tag to add"
            aria-label="Bulk tag" className="flex-1 rounded border border-border bg-card px-2 py-1" />
          <button disabled={!tagValue.trim()} onClick={() => { annotateBulk("tags", tagValue); setTagValue(""); setTagInputOpen(false); }}
            className="rounded bg-primary px-2 py-1 text-primary-foreground disabled:opacity-50">Apply</button>
        </div>
      )}
      {typeInputOpen && (
        <div className="flex items-center gap-2 border-b border-border px-2 py-1 text-xs">
          <input value={typeValue} onChange={(e) => setTypeValue(e.target.value)} placeholder="Device type (e.g. server, camera)"
            aria-label="Bulk device type" className="flex-1 rounded border border-border bg-card px-2 py-1" />
          <button disabled={!typeValue.trim()} onClick={() => { annotateBulk("deviceType", typeValue); setTypeValue(""); setTypeInputOpen(false); }}
            className="rounded bg-primary px-2 py-1 text-primary-foreground disabled:opacity-50">Apply</button>
        </div>
      )}

      {/* Rows (windowed for large inventories). */}
      <div ref={viewportRef} onScroll={(e) => setScrollTop((e.target as HTMLDivElement).scrollTop)}
        className="flex-1 min-h-0 overflow-y-auto" role="table" aria-label="Device inventory table">
        <div role="row" className="sticky top-0 z-10 flex bg-card border-b border-border text-xs font-medium text-muted-foreground">
          <span className="w-8 shrink-0 px-2 py-1">
            <input type="checkbox" aria-label="Select all rows" checked={selection.size > 0 && selection.size === rows.length}
              onChange={(e) => setSelection(e.target.checked ? new Set(rows.map(rowKey)) : new Set())} />
          </span>
          {prefs.columns.map((col) => (
            <button key={col} onClick={() => toggleSort(col)} aria-sort={sort.column === col ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
              className={cn("flex-1 min-w-0 truncate px-2 py-1 text-left hover:text-foreground", sort.column === col && "text-foreground")}>
              {COLUMN_LABELS[col]}{sort.column === col ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
            </button>
          ))}
        </div>
        {windowed && startIdx > 0 && <div style={{ height: startIdx * rowHeight }} aria-hidden="true" />}
        {rows.length === 0 && (
          <p className="p-4 text-sm text-muted-foreground">No devices match the current filters.</p>
        )}
        {visibleRows.map((host, i) => {
          const index = startIdx + i;
          const isSelected = selection.has(host.ip);
          return (
            <div key={host.ip} role="row" data-row-index={index} tabIndex={0}
              aria-selected={isSelected}
              onKeyDown={(e) => onRowKeyDown(e, index, host)}
              onClick={() => onSelectHost(host)}
              style={{ height: rowHeight }}
              className={cn("flex items-center border-b border-border/50 text-xs cursor-pointer",
                selectedHostIp === host.ip && "bg-primary/10",
                isSelected && "bg-accent/40",
                "hover:bg-card/75 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-inset")}>
              <span className="w-8 shrink-0 px-2">
                <input type="checkbox" checked={isSelected} aria-label={`Select ${host.ip}`}
                  onClick={(e) => e.stopPropagation()} onChange={() => toggleSelection(host.ip)} />
              </span>
              {prefs.columns.map((col) => (
                <span key={col} className={cn("flex-1 min-w-0 truncate px-2", col === "ip" && "font-mono")}>
                  {cellValue(host, col)}
                </span>
              ))}
            </div>
          );
        })}
        {windowed && endIdx < rows.length && <div style={{ height: (rows.length - endIdx) * rowHeight }} aria-hidden="true" />}
      </div>

      {/* Rescan confirmation — network activity, so confirm before launching. */}
      {rescanConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div role="dialog" aria-label="Confirm bulk rescan" className="w-full max-w-md rounded-lg border border-border bg-card p-6 shadow-xl">
            <h2 className="mb-2 text-lg font-semibold">Rescan {rescanTargets.length} device{rescanTargets.length === 1 ? "" : "s"}?</h2>
            <p className="text-sm text-muted-foreground">A targeted scan will probe only the selected hosts. Other devices keep their last-known state.</p>
            <div className="mt-4 flex justify-end gap-2">
              <button onClick={() => setRescanConfirm(false)} className="rounded px-3 py-1.5 text-sm hover:bg-accent">Cancel</button>
              <button disabled={rescanTargets.length === 0}
                onClick={() => { onRescan(rescanTargets); setRescanConfirm(false); }}
                className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50">Start rescan</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}