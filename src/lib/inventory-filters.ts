// Administration-grade device table support (issue #170).
// Pure TS: built-in predicates, AND/OR saved-view composition, cross-field
// search, column sorting, view sanitisation/migration + export/import, and
// guarded localStorage persistence mirroring the nsr-device-registry pattern.

import type { HostState } from "@/types";

// ---- Columns ---------------------------------------------------------------

export type ColumnId =
  | "status"
  | "ip"
  | "hostname"
  | "vendor"
  | "mac"
  | "ports"
  | "tls"
  | "latency"
  | "lastSeen";

export const ALL_COLUMNS: ColumnId[] = [
  "status", "ip", "hostname", "vendor", "mac", "ports", "tls", "latency", "lastSeen",
];

export const DEFAULT_COLUMNS: ColumnId[] = ["status", "ip", "hostname", "vendor", "ports", "tls"];

export const COLUMN_LABELS: Record<ColumnId, string> = {
  status: "Status", ip: "IP", hostname: "Hostname", vendor: "Vendor", mac: "MAC",
  ports: "Ports", tls: "TLS", latency: "Latency", lastSeen: "Last seen",
};

/** Keep only known column ids, drop duplicates, fall back to defaults when
 * the stored order is empty/invalid. Always keeps at least one column. */
export function sanitizeColumnOrder(raw: unknown): ColumnId[] {
  const valid = new Set(ALL_COLUMNS);
  if (!Array.isArray(raw)) return [...DEFAULT_COLUMNS];
  const out: ColumnId[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string" || !valid.has(item as ColumnId)) continue;
    if (seen.has(item)) continue;
    seen.add(item);
    out.push(item as ColumnId);
  }
  return out.length > 0 ? out : [...DEFAULT_COLUMNS];
}

export type Density = "compact" | "cozy";

// ---- Built-in predicates ----------------------------------------------------

export type PredicateId =
  | "new-devices"
  | "offline"
  | "windows"
  | "printers"
  | "cameras"
  | "exposed-mgmt-ports"
  | "expiring-tls";

export const PREDICATE_IDS: PredicateId[] = [
  "new-devices", "offline", "windows", "printers", "cameras",
  "exposed-mgmt-ports", "expiring-tls",
];

const VALID_PREDICATES = new Set<string>(PREDICATE_IDS);

/** Management ports whose exposure is an admin concern (SSH/Telnet/RDP/VNC). */
export const MGMT_PORTS = [22, 23, 3389, 5900];
/** Default days-until-expiry threshold for the expiring-tls predicate. */
export const TLS_EXPIRY_DAYS = 30;

const hasPort = (host: HostState, ports: number[]) =>
  host.info.open_ports.some((p) => ports.includes(p));

const textHits = (host: HostState, needle: string): boolean => {
  const n = needle.toLowerCase();
  const hay = [
    host.ip,
    host.info.hostname ?? "",
    host.info.vendor ?? "",
    Object.values(host.info.services).join(" "),
  ].join(" ").toLowerCase();
  return hay.includes(n);
};

export function matchesPredicate(id: PredicateId, host: HostState): boolean {
  switch (id) {
    case "new-devices":
      return host.status === "added";
    case "offline":
      return host.status === "removed";
    case "windows":
      return textHits(host, "windows") || textHits(host, "microsoft") || Boolean(
        host.info.services && Object.values(host.info.services).some((b) => /windows/i.test(b)),
      );
    case "printers":
      return hasPort(host, [9100, 515, 631]) || textHits(host, "printer");
    case "cameras":
      return hasPort(host, [554]) || textHits(host, "camera") || (hasPort(host, [8080]) && textHits(host, "cam"));
    case "exposed-mgmt-ports":
      return hasPort(host, MGMT_PORTS);
    case "expiring-tls":
      return host.info.tls != null && host.info.tls.days_remaining <= TLS_EXPIRY_DAYS;
  }
}

// ---- Cross-field search -----------------------------------------------------

/** Every searchable token of a host, lowercased. */
export function searchableText(host: HostState): string {
  return [
    host.ip,
    host.info.hostname ?? "",
    host.info.mac ?? "",
    host.info.vendor ?? "",
    String(host.status),
    host.info.open_ports.join(" "),
    Object.values(host.info.services).join(" "),
    host.info.tls?.subject ?? "",
  ].join(" ").toLowerCase();
}

/** Multi-term search: every whitespace-separated token must be present (AND). */
export function matchesSearch(host: HostState, query: string): boolean {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return true;
  const hay = searchableText(host);
  return terms.every((t) => hay.includes(t));
}

// ---- Saved views (AND/OR composition) ---------------------------------------

export type ViewMode = "and" | "or";

export interface SavedView {
  id: string;
  name: string;
  mode: ViewMode;
  predicates: PredicateId[];
  tlsDays?: number;
}

export const VIEWS_SCHEMA_VERSION = 1;
const MAX_VIEWS = 50;
const MAX_NAME_LEN = 80;

let idCounter = 0;
function nextViewId(): string {
  idCounter += 1;
  return `view-${Date.now().toString(36)}-${idCounter}`;
}

/** Apply one saved view (search already applied separately). Empty predicate
 * lists match everything; AND requires all, OR requires any. */
export function matchesView(host: HostState, view: SavedView): boolean {
  if (view.predicates.length === 0) return true;
  const tlsDays = typeof view.tlsDays === "number" && Number.isFinite(view.tlsDays)
    ? view.tlsDays : TLS_EXPIRY_DAYS;
  for (const id of view.predicates) {
    const hit = id === "expiring-tls" && tlsDays !== TLS_EXPIRY_DAYS
      ? host.info.tls != null && host.info.tls.days_remaining <= tlsDays
      : matchesPredicate(id, host);
    if (view.mode === "and" && !hit) return false;
    if (view.mode === "or" && hit) return true;
  }
  return view.mode === "and";
}
/** Compose: search AND/OR view(s). `activeViews` empty = search only. */
/** Compose: search AND/OR view(s). `activeViews` empty = search only. */
export function applyInventoryFilters(hosts: HostState[], query: string, activeViews: SavedView[]): HostState[] {
  if (activeViews.length === 0) return hosts.filter((h) => matchesSearch(h, query));
  // Multiple saved views combine with AND between views (each view internally
  // uses its own mode). Search is always applied first.
  const searched = hosts.filter((h) => matchesSearch(h, query));
  return searched.filter((h) => activeViews.every((v) => matchesView(h, v)));
}

// ---- Sorting -----------------------------------------------------------------

export type SortDir = "asc" | "desc";

/** Numeric IPv4 ordering with sane fallback; handles mixed v4/v6 gracefully. */
function compareIp(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  if (pa.length === 4 && pb.length === 4 && pa.every((n) => Number.isFinite(n)) && pb.every((n) => Number.isFinite(n))) {
    for (let i = 0; i < 4; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
    return 0;
  }
  return a.localeCompare(b);
}

export function sortHosts(hosts: HostState[], column: ColumnId, dir: SortDir): HostState[] {
  const sign = dir === "desc" ? -1 : 1;
  const value = (h: HostState): string | number => {
    switch (column) {
      case "status": return h.status;
      case "ip": return h.ip;
      case "hostname": return h.info.hostname ?? "";
      case "vendor": return h.info.vendor ?? "";
      case "mac": return h.info.mac ?? "";
      case "ports": return h.info.open_ports.length;
      case "tls": return h.info.tls?.days_remaining ?? Number.POSITIVE_INFINITY;
      case "latency": return h.info.latency_ms ?? Number.POSITIVE_INFINITY;
      case "lastSeen": return h.lastSeen;
    }
  };
  const sorted = [...hosts].sort((a, b) => {
    if (column === "ip") return compareIp(a.ip, b.ip) * sign;
    const va = value(a);
    const vb = value(b);
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * sign;
    return String(va).localeCompare(String(vb)) * sign;
  });
  return sorted;
}

// ---- View sanitisation / migration ------------------------------------------

function sanitizeView(raw: unknown): SavedView | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const name = typeof obj.name === "string" ? obj.name.trim().slice(0, MAX_NAME_LEN) : "";
  if (!name) return null;
  // Migration: legacy views stored predicates as free-text labels — keep only
  // ids that map to a known predicate; anything else is dropped.
  const preds = Array.isArray(obj.predicates)
    ? [...new Set(obj.predicates.filter((p): p is PredicateId => typeof p === "string" && VALID_PREDICATES.has(p)))]
    : [];
  const mode: ViewMode = obj.mode === "or" ? "or" : "and";
  const tlsDays = typeof obj.tlsDays === "number" && Number.isFinite(obj.tlsDays)
    ? Math.max(0, Math.min(3650, Math.round(obj.tlsDays))) : undefined;
  return {
    id: typeof obj.id === "string" && obj.id ? obj.id : nextViewId(),
    name,
    mode,
    predicates: preds,
    ...(tlsDays !== undefined ? { tlsDays } : {}),
  };
}

/** Migrate arbitrary stored content into valid views: caps the count, dedupes
 * names (case-insensitive, first wins), drops garbage entries. */
export function sanitizeViews(raw: unknown): SavedView[] {
  if (!Array.isArray(raw)) return [];
  const out: SavedView[] = [];
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();
  for (const item of raw) {
    if (out.length >= MAX_VIEWS) break;
    const view = sanitizeView(item);
    if (!view) continue;
    if (seenIds.has(view.id) || seenNames.has(view.name.toLowerCase())) continue;
    seenIds.add(view.id);
    seenNames.add(view.name.toLowerCase());
    out.push(view);
  }
  return out;
}

export function makeView(name: string, mode: ViewMode, predicates: PredicateId[], tlsDays?: number): SavedView {
  const view: SavedView = { id: nextViewId(), name: name.trim().slice(0, MAX_NAME_LEN), mode, predicates };
  if (tlsDays !== undefined) view.tlsDays = tlsDays;
  return view;
}

// ---- Export / import of view configs ----------------------------------------

export interface ViewExportEnvelope {
  version: number;
  exportedAt: string;
  views: SavedView[];
}

export function exportViewsJson(views: SavedView[]): string {
  const envelope: ViewExportEnvelope = {
    version: VIEWS_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    views: sanitizeViews(views),
  };
  return JSON.stringify(envelope, null, 2);
}

export interface ImportReport { views: SavedView[]; imported: number; skipped: number }

/** Merge imported configs into existing views: same-name imports are skipped,
 * everything else appended up to the cap. Never throws on bad input. */
export function parseImportedViews(rawJson: string, existing: SavedView[]): ImportReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { views: [...existing], imported: 0, skipped: 1 };
  }
  const incoming = sanitizeViews(
    parsed && typeof parsed === "object" && Array.isArray((parsed as Record<string, unknown>).views)
      ? (parsed as Record<string, unknown>).views : parsed,
  );
  const seenNames = new Set(existing.map((v) => v.name.toLowerCase()));
  let imported = 0;
  let skipped = 0;
  const merged = [...existing];
  for (const view of incoming) {
    if (merged.length >= MAX_VIEWS) { skipped += 1; continue; }
    if (seenNames.has(view.name.toLowerCase())) { skipped += 1; continue; }
    seenNames.add(view.name.toLowerCase());
    merged.push(view);
    imported += 1;
  }
  return { views: sanitizeViews(merged), imported, skipped };
}

// ---- Bulk selection edge cases (pure) ---------------------------------------

/** Selected hosts in the given id order, deduped, unknown ids ignored. */
export function selectHostsById(hosts: HostState[], ids: string[]): HostState[] {
  const byIp = new Map(hosts.map((h) => [h.ip, h]));
  const out: HostState[] = [];
  const seen = new Set<string>();
  for (const id of ids) {
    if (seen.has(id)) continue;
    const host = byIp.get(id);
    if (host) { seen.add(id); out.push(host); }
  }
  return out;
}

/** Rescan targets for a bulk selection: deduplicated IPv4 addresses only —
 * the CIDR target path is IPv4-scoped, and v6 privacy addresses are not
 * rescan-able through `targets`. Empty selection yields []. */
export function bulkRescanTargets(hosts: HostState[], ids: string[]): string[] {
  return [...new Set(selectHostsById(hosts, ids).map((h) => h.ip))].filter((ip) => !ip.includes(":"));
}

// ---- Guarded persistence (demo/desktop localStorage) -------------------------

const VIEWS_KEY = "nsr-saved-views";
const PREFS_KEY = "nsr-table-prefs";

function readJson<T>(key: string, fallback: T): T {
  if (typeof window === "undefined") return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage unavailable — persistence is best-effort, never fatal.
  }
}

export function loadSavedViews(): SavedView[] {
  return sanitizeViews(readJson<unknown>(VIEWS_KEY, []));
}

export function saveSavedViews(views: SavedView[]): void {
  writeJson(VIEWS_KEY, sanitizeViews(views));
}

export interface TablePrefs {
  columns: ColumnId[];
  density: Density;
}

export const DEFAULT_TABLE_PREFS: TablePrefs = { columns: [...DEFAULT_COLUMNS], density: "compact" };

export function sanitizeTablePrefs(raw: unknown): TablePrefs {
  if (!raw || typeof raw !== "object") return { ...DEFAULT_TABLE_PREFS };
  const obj = raw as Record<string, unknown>;
  return {
    columns: sanitizeColumnOrder(obj.columns),
    density: obj.density === "cozy" ? "cozy" : "compact",
  };
}

export function loadTablePrefs(): TablePrefs {
  return sanitizeTablePrefs(readJson<unknown>(PREFS_KEY, null));
}

export function saveTablePrefs(prefs: TablePrefs): void {
  writeJson(PREFS_KEY, sanitizeTablePrefs(prefs));
}