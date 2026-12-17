// Interactive layer-3 inventory topology (issue #10). Lazy-loaded from App so
// large inventories never slow the primary scan UI. Renders the deterministic
// layout from lib/topology as SVG with zoom/pan; nodes are keyboard-focusable
// and a plain grouped list provides a non-graph fallback.

"use client";

import { useMemo, useRef, useState, useCallback } from "react";
import { buildTopology, filterHosts, type DeviceRole } from "@/lib/topology";
import { isClickGesture } from "@/lib/gesture";
import { cn } from "@/lib/utils";
import type { HostState } from "@/types";

const ROLE_COLORS: Record<DeviceRole, string> = {
  gateway: "#34d399",
  router: "#34d399",
  nas: "#60a5fa",
  printer: "#f472b6",
  camera: "#c084fc",
  hypervisor: "#fb923c",
  server: "#facc15",
  workstation: "#94a3b8",
  device: "#64748b",
};

const STATUS_RING: Record<HostState["status"], string> = {
  added: "#10b981",
  modified: "#f59e0b",
  unchanged: "transparent",
  removed: "#475569",
};

const STATUS_FILTERS: Array<{ label: string; value: HostState["status"] }> = [
  { label: "New", value: "added" },
  { label: "Changed", value: "modified" },
  { label: "Removed", value: "removed" },
];

interface TopologyViewProps {
  hosts: HostState[];
  localIp?: string | null;
  selectedIp: string | null;
  onSelectHost: (host: HostState) => void;
}

export default function TopologyView({ hosts, localIp, selectedIp, onSelectHost }: TopologyViewProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<HostState["status"] | null>(null);
  const [listFallback, setListFallback] = useState(false);
  // viewBox = [x, y, w, h]; start fitted to content width.
  const [view, setView] = useState<[number, number, number, number]>([0, 0, 1200, 700]);
  const dragRef = useRef<{ startX: number; startY: number; origView: [number, number, number, number] } | null>(null);
  /** Set while a pan exceeds the click threshold; cleared on pointer-down (#94). */
  const gestureMovedRef = useRef(false);
  const svgRef = useRef<SVGSVGElement>(null);

  const filtered = useMemo(
    () => filterHosts(hosts, { query, statuses: statusFilter ? [statusFilter] : [] }),
    [hosts, query, statusFilter],
  );
  const layout = useMemo(() => buildTopology(filtered, localIp), [filtered, localIp]);

  const zoomBy = useCallback((factor: number, cx?: number, cy?: number) => {
    setView(([x, y, w, h]) => {
      const nw = Math.min(8000, Math.max(300, w * factor));
      const nh = h * (nw / w);
      const fx = cx ?? x + w / 2;
      const fy = cy ?? y + h / 2;
      return [fx - (fx - x) * (nw / w), fy - (fy - y) * (nh / h), nw, nh];
    });
  }, []);

  const onWheel = useCallback((e: React.WheelEvent<SVGSVGElement>) => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return;
    const cx = view[0] + ((e.clientX - rect.left) / rect.width) * view[2];
    const cy = view[1] + ((e.clientY - rect.top) / rect.height) * view[3];
    zoomBy(e.deltaY > 0 ? 1.15 : 1 / 1.15, cx, cy);
  }, [view, zoomBy]);

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    dragRef.current = { startX: e.clientX, startY: e.clientY, origView: view };
    gestureMovedRef.current = false;
    // Capture on the SVG root so drags keep tracking even over child nodes.
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };
  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const d = dragRef.current;
    if (!d || !svgRef.current) return;
    // Issue #94: travel beyond the threshold marks the gesture as a pan, which
    // suppresses node activation on the following pointer-up/click.
    if (!isClickGesture(e.clientX - d.startX, e.clientY - d.startY)) gestureMovedRef.current = true;
    const rect = svgRef.current.getBoundingClientRect();
    const dx = ((e.clientX - d.startX) / rect.width) * d.origView[2];
    const dy = ((e.clientY - d.startY) / rect.height) * d.origView[3];
    setView([d.origView[0] - dx, d.origView[1] - dy, d.origView[2], d.origView[3]]);
  };
  const onPointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    // Release the capture so a below-threshold pointer-up delivers its click
    // to the node element instead of being swallowed by the SVG root.
    e.currentTarget.releasePointerCapture?.(e.pointerId);
    dragRef.current = null;
  };

  const nodeByKey = useMemo(() => {
    const map = new Map<string, HostState>();
    for (const h of filtered) map.set(h.ip, h);
    return map;
  }, [filtered]);

  const activate = (ip: string) => {
    const h = nodeByKey.get(ip);
    if (h) onSelectHost(h);
  };

  /** Node activation gated by the drag-vs-click gesture rule (#94). Keyboard
   * activation still calls activate() directly - it is never a drag. */
  const nodeActivate = (ip: string) => {
    if (gestureMovedRef.current) return;
    activate(ip);
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-border p-2">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search IP / hostname / vendor…"
          className="w-56 rounded-md border border-border bg-background px-3 py-1.5 text-sm focus:border-primary/50 focus:outline-none"
          aria-label="Search topology"
        />
        <div className="flex gap-1" role="group" aria-label="Filter by change status">
          {STATUS_FILTERS.map(f => (
            <button
              key={f.value}
              onClick={() => setStatusFilter(statusFilter === f.value ? null : f.value)}
              className={cn("rounded-md border px-2 py-1 text-xs",
                statusFilter === f.value ? "border-primary bg-primary/10 text-primary" : "border-border text-muted-foreground hover:text-foreground")}
              aria-pressed={statusFilter === f.value}
            >
              {f.label}
            </button>
          ))}
        </div>
        <span className="text-xs text-muted-foreground">{filtered.length}/{hosts.length} hosts</span>
        <div className="ml-auto flex items-center gap-1">
          <button onClick={() => zoomBy(1 / 1.3)} className="rounded border border-border px-2 py-1 text-sm hover:bg-accent" aria-label="Zoom in">+</button>
          <button onClick={() => zoomBy(1.3)} className="rounded border border-border px-2 py-1 text-sm hover:bg-accent" aria-label="Zoom out">−</button>
          <button onClick={() => setView([0, 0, Math.max(1200, layout.width), Math.max(700, layout.height)])} className="rounded border border-border px-2 py-1 text-xs hover:bg-accent" aria-label="Fit view">Fit</button>
          <button
            onClick={() => setListFallback(v => !v)}
            className="rounded border border-border px-2 py-1 text-xs hover:bg-accent"
            aria-pressed={listFallback}
          >
            {listFallback ? "Graph view" : "List view"}
          </button>
        </div>
      </div>

      {listFallback ? (
        // Non-graph fallback: semantic grouped list, fully keyboard accessible.
        <div className="flex-1 overflow-y-auto p-3">
          {layout.subnets.map(s => (
            <section key={s.label} className="mb-3">
              <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">
                {s.label} · {s.nodes.length} hosts
              </h3>
              <ul className="space-y-0.5">
                {s.nodes.map(n => (
                  <li key={n.ip}>
                    <button
                      onClick={() => nodeActivate(n.ip)}
                      className={cn("flex w-full items-center gap-2 rounded px-2 py-1 text-left text-sm hover:bg-accent",
                        selectedIp === n.ip && "bg-accent")}
                    >
                      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: ROLE_COLORS[n.role] }} />
                      <span className="font-mono">{n.ip}</span>
                      <span className="text-xs text-muted-foreground">{n.hostname ?? n.role}</span>
                      {n.status !== "unchanged" && <span className="ml-auto text-[10px] uppercase text-amber-400">{n.status}</span>}
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      ) : (
        <svg
          ref={svgRef}
          className="flex-1 min-h-0 cursor-grab active:cursor-grabbing"
          viewBox={view.join(" ")}
          onWheel={onWheel}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          role="img"
          aria-label={`Network topology: ${filtered.length} hosts in ${layout.subnets.length} subnets`}
        >
          {/* Scanner -> host edges (layer-3 inventory graph, not physical links) */}
          {layout.scanner && layout.subnets.map(s => (
            <g key={`edges-${s.label}`}>
              {s.nodes.map(n => (
                <line
                  key={`e-${n.ip}`}
                  x1={layout.scanner!.x} y1={layout.scanner!.y}
                  x2={s.x + n.x} y2={s.y + n.y}
                  stroke="currentColor" className="text-border" strokeWidth={0.8} strokeDasharray="4 4" opacity={n.status === "removed" ? 0.3 : 0.6}
                />
              ))}
            </g>
          ))}

          {/* Subnet groups */}
          {layout.subnets.map(s => (
            <g key={s.label} transform={`translate(${s.x} ${s.y})`}>
              <rect x={4} y={0} width={s.width} height={s.height} rx={10}
                className="fill-card/40 stroke-border" strokeWidth={1} strokeDasharray="6 4" />
              <text x={12} y={-8} className="fill-muted-foreground text-[13px] font-mono">{s.label}</text>
              {s.nodes.map(n => (
                <g
                  key={n.ip}
                  transform={`translate(${n.x} ${n.y})`}
                  tabIndex={0}
                  role="button"
                  aria-label={`${n.ip}, ${n.role} (inferred), status ${n.status}`}
                  className="cursor-pointer focus:outline-none [&:focus-visible>circle:first-child]:stroke-primary"
                  onClick={() => nodeActivate(n.ip)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); activate(n.ip); } }}
                >
                  <circle r={14} fill={ROLE_COLORS[n.role]} opacity={n.status === "removed" ? 0.35 : 0.9}
                    stroke={selectedIp === n.ip ? "#818cf8" : STATUS_RING[n.status]} strokeWidth={selectedIp === n.ip ? 3 : 2}
                    strokeDasharray={n.status === "removed" ? "3 3" : undefined} />
                  <text y={4} textAnchor="middle" className="fill-background text-[10px] font-bold">
                    {n.role.slice(0, 2).toUpperCase()}
                  </text>
                  <text y={30} textAnchor="middle" className="fill-muted-foreground text-[10px] font-mono">
                    {n.ip.split(".").pop() ?? n.ip.slice(0, 8)}
                  </text>
                  {n.hostname && (
                    <text y={42} textAnchor="middle" className="fill-muted-foreground/70 text-[9px]">
                      {n.hostname.length > 16 ? n.hostname.slice(0, 15) + "…" : n.hostname}
                    </text>
                  )}
                </g>
              ))}
            </g>
          ))}

          {/* Scanner node */}
          {layout.scanner && (
            <g transform={`translate(${layout.scanner.x} ${layout.scanner.y})`}>
              <rect x={-16} y={-16} width={32} height={32} rx={8} className="fill-primary" />
              <text y={5} textAnchor="middle" className="fill-primary-foreground text-[11px] font-bold">ME</text>
              <text y={34} textAnchor="middle" className="fill-muted-foreground text-[10px] font-mono">{layout.scanner.ip}</text>
            </g>
          )}
        </svg>
      )}

      {/* Legend: roles are inferred, not verified */}
      <div className="flex flex-wrap items-center gap-3 border-t border-border px-3 py-1.5 text-[10px] text-muted-foreground">
        {(Object.keys(ROLE_COLORS) as DeviceRole[]).map(r => (
          <span key={r} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: ROLE_COLORS[r] }} />{r}
          </span>
        ))}
        <span className="ml-auto italic">inventory graph — roles inferred from ports/hostnames, links not physically verified</span>
      </div>
    </div>
  );
}
