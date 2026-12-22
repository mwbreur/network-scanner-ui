// Pure IPv6 helpers (issue #14). Kept free of React/Tauri so they can be
// unit-tested under the Node test runner: npm run test.

/** Is this string a plausible IPv6 address? Optional %zone suffix allowed. */
export function isValidIpv6Address(input: string): boolean {
  let addr = input.trim();
  if (addr.includes("%")) {
    const idx = addr.indexOf("%");
    const base = addr.slice(0, idx);
    const zone = addr.slice(idx + 1);
    if (!base || !zone) return false;
    addr = base;
  }
  if (addr.includes(":::")) return false;
  const halves = addr.split("::");
  if (halves.length > 2) return false;

  const countGroups = (side: string): number | null => {
    if (side === "") return 0;
    const groups = side.split(":");
    for (const g of groups) {
      if (g.length === 0 || g.length > 4 || /[^0-9a-fA-F]/.test(g)) return null;
    }
    return groups.length;
  };

  if (halves.length === 2) {
    const left = countGroups(halves[0]);
    const right = countGroups(halves[1]);
    if (left === null || right === null) return false;
    // "::" must stand for at least one omitted all-zero group.
    return left + right <= 7;
  }
  const n = countGroups(addr);
  return n !== null && n === 8;
}

/**
 * Validate a single CIDR-style IPv6 prefix such as "fd00:1234:5678::/64".
 * Empty input is allowed (returns null) so callers can treat it as "unset".
 */
export function validateIpv6Prefix(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (!trimmed.includes(":")) return "must contain ':'";
  if (!trimmed.includes("/")) return "prefix length required (e.g. /64)";
  // Exactly one '/': destructuring two of three parts would silently drop an
  // embedded second slash ("fd00::/64/x") instead of rejecting it.
  const parts = trimmed.split("/");
  if (parts.length !== 2) return "unexpected extra '/'";
  const [addr, len] = parts;
  if (!addr || !len) return "missing address or prefix length";
  // Digits only: Number() also accepts hex ("0x40"), scientific ("1e2"), signed
  // and whitespace-padded forms, none of which are valid CIDR lengths.
  if (!/^\d{1,3}$/.test(len)) return "prefix length must be 1-128";
  const n = Number(len);
  if (n < 1 || n > 128) return "prefix length must be 1-128";
  if (!isValidIpv6Address(addr)) return "address part is not valid IPv6";
  return null;
}

/**
 * Parse a settings-field list of prefixes (comma or whitespace separated).
 * Deduplicates case-insensitively and normalizes to lowercase, trimmed form.
 */
export function parseIpv6PrefixList(text: string): { prefixes: string[] } | { error: string } {
  const parts = text.split(/[\s,]+/).filter(Boolean);
  const seen = new Set<string>();
  for (const part of parts) {
    const err = validateIpv6Prefix(part);
    if (err) return { error: `'${part}' ${err}` };
    seen.add(part.trim().toLowerCase());
  }
  return { prefixes: [...seen] };
}

/** Merge two host maps (IPv4 scan + IPv6 sweep); later entries win on collision. */
export function mergeHostMaps<T>(base: Record<string, T>, extra: Record<string, T>): Record<string, T> {
  return { ...base, ...extra };
}

/**
 * Parse an imported explicit IPv6 address list (issue #172): whitespace/comma
 * separated single addresses, optional %zone suffix. Deduplicates
 * case-insensitively; returns the first invalid entry as an error.
 */
export function parseIpv6AddressList(text: string): { addresses: string[] } | { error: string } {
  const parts = text.split(/[\s,]+/).filter(Boolean);
  const seen = new Set<string>();
  for (const part of parts) {
    if (!isValidIpv6Address(part)) return { error: `'${part}' is not a valid IPv6 address` };
    seen.add(part.trim().toLowerCase());
  }
  return { addresses: [...seen] };
}

/** Backend coverage report (camelCase wire shape) for one candidate sweep. */
export interface Ipv6CoverageReport {
  prefix: string;
  prefixLen: number;
  /** 2^(128-len) as decimal text (u128-safe on the wire). */
  totalAddrs: string;
  sourceCounts: Record<string, number>;
  candidates: number;
  probed: number;
  note: string;
}

/** Human-readable coverage lines for the scan UI. The limitation line must
 * always be present — a candidate sample is never an exhaustive inventory. */
export function formatIpv6Coverage(report: Ipv6CoverageReport): string[] {
  const lines: string[] = [];
  const sources = Object.entries(report.sourceCounts ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([source, count]) => `${source}: ${count}`);
  lines.push(
    `IPv6 candidates for ${report.prefix}/${report.prefixLen}: ${sources.length ? sources.join(", ") : "none"} → probed ${report.probed} of ${report.totalAddrs} possible addresses`
  );
  const note = report.note && report.note.trim()
    ? report.note
    : `Sampled ${report.candidates} candidates in ${report.prefix}/${report.prefixLen}; NOT an exhaustive inventory.`;
  lines.push(note);
  return lines;
}
