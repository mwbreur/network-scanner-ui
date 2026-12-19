export interface HistoryEntry {
  id: string;
  timestamp: number;
  subnet: string;
  hostCount: number;
  durationMs: number;
  added: number;
  modified: number;
  unchanged: number;
  removed: number;
}

const KEY = "nsr-scan-history";
const MAX_ENTRIES = 20;

const CORRUPT_KEY = `${KEY}.corrupt`;

/** Shape-check a stored entry so one corrupt row cannot poison the whole log. */
function isHistoryEntry(e: unknown): e is HistoryEntry {
  if (!e || typeof e !== "object") return false;
  const r = e as Record<string, unknown>;
  return typeof r.id === "string" && typeof r.timestamp === "number" &&
    typeof r.subnet === "string" &&
    ["hostCount", "durationMs", "added", "modified", "unchanged", "removed"]
      .every((k) => typeof r[k] === "number");
}

/** Park an unusable payload under a side key so it stays recoverable (#128). */
function preserveCorrupted(raw: string): void {
  try {
    window.localStorage.setItem(CORRUPT_KEY, raw);
  } catch {
    // storage unavailable — preservation is best-effort
  }
}

export function loadHistory(): HistoryEntry[] {
  if (typeof window === "undefined") return [];
  const raw = window.localStorage.getItem(KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      console.warn("[history] stored value is not an array; ignoring");
      preserveCorrupted(raw);
      return [];
    }
    // Salvage well-formed entries rather than dropping the whole store on one bad row.
    const valid = parsed.filter(isHistoryEntry);
    if (valid.length !== parsed.length) {
      console.warn(`[history] dropped ${parsed.length - valid.length} malformed entr(y/ies)`);
    }
    return valid;
  } catch (err) {
    console.warn("[history] stored value is corrupted; parking raw for recovery", err);
    preserveCorrupted(raw);
    return [];
  }
}

export function recordScan(entry: Omit<HistoryEntry, "id">): HistoryEntry[] {
  const next = [{ ...entry, id: `${entry.timestamp}-${Math.random().toString(36).slice(2, 8)}` }, ...loadHistory()].slice(0, MAX_ENTRIES);
  try {
    window.localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    // storage unavailable — history is best-effort
  }
  return next;
}

export function clearHistory(): void {
  try {
    window.localStorage.removeItem(KEY);
  } catch {
    // ignore
  }
}

