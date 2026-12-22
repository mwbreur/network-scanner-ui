// Scan profiles (issue #16): local persistence, presets and import/export.
// The Rust backend re-validates everything server-side; these checks exist
// only to give fast, actionable feedback in the UI.
import { isValidIpv6Address } from "./ipv6";
import { validateAdvancedBounds } from "./scan-advanced";

export const PROFILE_SCHEMA_VERSION = 1;
export const MAX_TOTAL_TARGETS = 4096;
export const MIN_PREFIX = 16;
export const MAX_PREFIX = 30;
export const MAX_PORTS = 256;
export const MAX_CONCURRENCY = 64;
/** Mirrors src-tauri profiles.rs validate_ipv6_addresses ceiling (#172). */
export const MAX_IPV6_LIST = 256;

export interface ScanProfile {
  name: string;
  targets: string[]; // IPv4 CIDRs, e.g. "192.168.1.0/24"
  ports: number[];
  timeoutMs?: number | null;
  concurrency?: number | null;
  /** Explicit imported IPv6 host addresses (#172); optional for old files. */
  ipv6Addresses?: string[];
  /** Issue #168: advanced knobs round-tripped through profile import/export. */
  advanced?: import("./scan-advanced").AdvancedOptions | null;
}

export interface ProfileFile {
  schemaVersion: number;
  profiles: ScanProfile[];
}

export interface PreflightSummary {
  profileName: string;
  targetCount: number;
  portCount: number;
  probeCount: number;
  allTargetsLocal: boolean;
  localIp?: string | null;
}

const STORAGE_KEY = "nsr-scan-profiles";

// ---- wire format helpers (backend uses snake_case) ----

export function toWire(p: ScanProfile) {
  return {
    name: p.name,
    targets: p.targets,
    ports: p.ports,
    timeout_ms: p.timeoutMs ?? null,
    concurrency: p.concurrency ?? null,
    ipv6_addresses: p.ipv6Addresses ?? [],
    // Issue #168: advanced settings ride along verbatim so export/import
    // round-trips every new setting (the backend re-validates on load).
    advanced: p.advanced ?? null,
  };
}

function fromWire(raw: Record<string, unknown>): ScanProfile {
  return {
    name: String(raw.name ?? ""),
    targets: Array.isArray(raw.targets) ? raw.targets.map(String) : [],
    ports: Array.isArray(raw.ports) ? raw.ports.map(Number) : [],
    // Files exported by exportProfilesJson carry camelCase timeoutMs; older
    // hand-written files use snake_case timeout_ms - accept both spellings so
    // an exported file round-trips its settings instead of silently losing them.
    timeoutMs:
      typeof raw.timeout_ms === "number" ? raw.timeout_ms
      : typeof raw.timeoutMs === "number" ? raw.timeoutMs
      : null,
    concurrency: typeof raw.concurrency === "number" ? raw.concurrency : null,
    // Issue #172: explicit v6 list — accept snake and camel spellings; absent
    // means empty (older profile files round-trip unchanged).
    ipv6Addresses: Array.isArray(raw.ipv6_addresses)
      ? raw.ipv6_addresses.map(String)
      : Array.isArray(raw.ipv6Addresses)
        ? raw.ipv6Addresses.map(String)
        : [],
    advanced:
      raw.advanced !== null && typeof raw.advanced === "object"
        ? (raw.advanced as import("./scan-advanced").AdvancedOptions)
        : null,
  };
}

// ---- validation mirroring src-tauri/src/profiles.rs ----

function parseCidr(raw: string): { error: string } | { ok: true } {
  // Exactly one '/': an embedded second slash must be rejected, not truncated.
  const parts = raw.split("/");
  if (parts.length !== 2) return { error: `Target '${raw}' must be CIDR notation like 192.168.1.0/24` };
  const [base, mask] = parts;
  if (!base || !mask) return { error: `Target '${raw}' must be CIDR notation like 192.168.1.0/24` };
  // Strict dotted-quad: digits-only octets, no leading zeros ("01"/"007" reject).
  // Number() would otherwise accept hex/scientific forms, and an empty segment
  // (trailing dot, "192.168.1.") coerces to 0 and slips through as valid.
  const octetStr = base.trim().split(".");
  if (octetStr.length !== 4 || octetStr.some((o) => !/^(0|[1-9]\d{0,2})$/.test(o))) {
    return { error: `'${base}' is not a valid IPv4 address` };
  }
  const octets = octetStr.map(Number);
  if (octets.some((o) => o > 255)) {
    return { error: `'${base}' is not a valid IPv4 address` };
  }
  // Digits-only prefix; Number() would accept "0x18"/"1e1"-style forms.
  if (!/^\d{1,2}$/.test(mask)) {
    return { error: `Target '${raw}': prefix /${mask} out of range (/${MIN_PREFIX}-/${MAX_PREFIX})` };
  }
  const prefix = Number(mask);
  if (prefix < MIN_PREFIX || prefix > MAX_PREFIX) {
    return { error: `Target '${raw}': prefix /${mask} out of range (/${MIN_PREFIX}-/${MAX_PREFIX})` };
  }
  // Host bits must be zero.
  const addr = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const maskValue = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  if ((addr & ~maskValue) >>> 0 !== 0) {
    const network = (addr & maskValue) >>> 0;
    const fixed = [(network >>> 24) & 255, (network >>> 16) & 255, (network >>> 8) & 255, network & 255].join(".");
    return { error: `Target '${raw}' is ambiguous: try ${fixed}/${prefix}` };
  }
  return { ok: true };
}

export function validateProfile(p: ScanProfile): { error: string } | { profile: ScanProfile } {
  const name = p.name.trim();
  if (!name) return { error: "Profile name is empty" };
  if ([...name].length > 40) return { error: "Profile name is longer than 40 characters" };
  if (!p.targets.length) return { error: "Profile has no targets" };
  if (!p.ports.length) return { error: `Profile '${name}' has no ports` };
  if (p.ports.length > MAX_PORTS) return { error: `Profile '${name}': too many ports (max ${MAX_PORTS})` };
  if (p.ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
    return { error: `Profile '${name}': every port must be 1-65535` };
  }
  if (p.timeoutMs != null && (p.timeoutMs < 50 || p.timeoutMs > 10_000)) {
    return { error: `Profile '${name}': timeout must be 50-10000 ms` };
  }
  if (p.concurrency != null && (p.concurrency < 1 || p.concurrency > MAX_CONCURRENCY)) {
    return { error: `Profile '${name}': concurrency must be 1-${MAX_CONCURRENCY}` };
  }
  // Issue #168: advanced knobs are bounds-checked here for fast feedback;
  // the Rust backend re-validates them on every profile load and scan.
  if (p.advanced) {
    const check = validateAdvancedBounds(p.advanced);
    if ("error" in check) return { error: `Profile '${name}': ${check.error}` };
  }
  let total = 0;
  for (const target of p.targets) {
    const check = parseCidr(target.trim());
    if ("error" in check) return check;
    const prefix = Number(target.split("/")[1]);
    total += 2 ** (32 - prefix);
    if (total > MAX_TOTAL_TARGETS) {
      return { error: `Targets exceed the ${MAX_TOTAL_TARGETS}-address cap after adding '${target}'` };
    }
  }
  const ports = [...new Set(p.ports)].sort((a, b) => a - b);
  // Issue #172: imported explicit v6 list mirrors the Rust validator.
  const ipv6 = p.ipv6Addresses ?? [];
  if (ipv6.length > MAX_IPV6_LIST) {
    return { error: `IPv6 address list exceeds the ${MAX_IPV6_LIST}-address cap` };
  }
  const normalizedIpv6: string[] = [];
  for (const raw of ipv6) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (!isValidIpv6Address(trimmed)) {
      return { error: `'${trimmed}' is not a valid IPv6 address` };
    }
    if (!normalizedIpv6.some((a) => a.toLowerCase() === trimmed.toLowerCase())) {
      normalizedIpv6.push(trimmed);
    }
  }
  return { profile: { name, targets: p.targets.map((t) => t.trim()), ports, timeoutMs: p.timeoutMs ?? null, concurrency: p.concurrency ?? null, ipv6Addresses: normalizedIpv6 } };
}

// ---- presets ----

export function presetQuickDiscovery(targets: string[]): ScanProfile {
  return { name: "Quick discovery", targets, ports: [80, 443], timeoutMs: 300, concurrency: 32 };
}

export function presetStandardInventory(targets: string[]): ScanProfile {
  return { name: "Standard inventory", targets, ports: [22, 80, 443, 445, 3389, 8080], timeoutMs: 1000, concurrency: 16 };
}

// ---- storage ----

export function loadProfiles(): { profiles: ScanProfile[]; error?: string } {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { profiles: [] };
    const parsed = JSON.parse(raw) as ProfileFile;
    if (!Array.isArray(parsed.profiles)) {
      return { profiles: [], error: "Stored profile data is unreadable — starting with none" };
    }
    return { profiles: parsed.profiles };
  } catch {
    return { profiles: [], error: "Stored profile data could not be read — starting with none" };
  }
}

export function saveProfiles(profiles: ScanProfile[]): { ok: true } | { ok: false; error: string } {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ schemaVersion: PROFILE_SCHEMA_VERSION, profiles } satisfies ProfileFile));
    return { ok: true };
  } catch (err) {
    // Storage unavailable (quota exceeded, private browsing, disabled): report
    // so the UI can warn instead of silently losing the profiles (#125).
    return { ok: false, error: err instanceof Error ? err.message : "storage unavailable" };
  }
}

// ---- import / export ----

export function exportProfilesJson(profiles: ScanProfile[]): string {
  return JSON.stringify({ schemaVersion: PROFILE_SCHEMA_VERSION, profiles }, null, 2);
}

export function importProfilesJson(json: string): { profiles: ScanProfile[] } | { error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return { error: "File is not valid JSON" };
  }
  const file = parsed as ProfileFile;
  if (typeof file?.schemaVersion !== "number") return { error: "Missing schemaVersion" };
  if (file.schemaVersion > PROFILE_SCHEMA_VERSION) {
    return { error: `File schema v${file.schemaVersion} is newer than this app (v${PROFILE_SCHEMA_VERSION})` };
  }
  if (!Array.isArray(file.profiles) || file.profiles.length === 0) return { error: "No profiles in file" };
  const valid: ScanProfile[] = [];
  for (const raw of file.profiles) {
    const profile = fromWire(raw as unknown as Record<string, unknown>);
    if (!profile.name) return { error: "A profile in the file has no name" };
    // Issue #90: imported profiles must pass the same validation as the
    // create path - invalid CIDRs, ports or limits are rejected with the
    // validator's named error instead of slipping through un-checked.
    const check = validateProfile(profile);
    if ("error" in check) return { error: check.error };
    valid.push(check.profile);
  }
  return { profiles: valid };
}

/** Normalize either casing of the Rust PreflightSummary payload (#167 black
 * screen: snake_case rows landing on camelCase readers crash the dialog). */
export function toPreflight(w: Record<string, unknown>): PreflightSummary {
  const num = (v: unknown, fallback: number) => (typeof v === "number" && Number.isFinite(v) ? v : fallback);
  const bool = (v: unknown) => v === true;
  const str = (v: unknown) => (typeof v === "string" ? v : null);
  return {
    profileName: str(w.profileName) ?? str(w.profile_name) ?? "",
    targetCount: num(w.targetCount, num(w.target_count, 0)),
    portCount: num(w.portCount, num(w.port_count, 0)),
    probeCount: num(w.probeCount, num(w.probe_count, 0)),
    allTargetsLocal: bool(w.allTargetsLocal) || bool(w.all_targets_local),
    localIp: str(w.localIp) ?? str(w.local_ip),
  };
}
