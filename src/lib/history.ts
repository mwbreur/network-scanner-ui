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

export function loadHistory(): HistoryEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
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

