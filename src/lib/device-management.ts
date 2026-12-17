// Device identity management (issue #54): manual merge/split of registry
// records with a local audit trail, supporting evidence beyond the MAC, and
// JSON export/import of inventory metadata. Pure functions first (unit-tested),
// then guarded localStorage persistence mirroring device-identity.ts.
//
// Rules (per the issue):
// - Merge folds an IP-scoped record into a surviving record (typically when an
//   IP-scoped device becomes known by its MAC). IPs are deduped and merged;
//   the survivor keeps the earliest firstSeen. Randomized MACs are never used
//   as merge keys anywhere.
// - Split detaches selected addresses from a wrongly merged record. A split
//   off a MAC-keyed record leaves an IP-scoped fragment behind so the detached
//   host is never silently re-merged on the next scan.
// - Every identity-changing action appends one bounded audit entry.
// - Export dumps registry + annotations to versioned JSON; import validates
//   every field strictly before touching storage and reports what was applied.

// Relative imports so the compiled test build (tsconfig.test.json, CommonJS)
// resolves without the vite "@" alias.
import { loadDeviceAnnotations, normalizeMac, isRandomizedMac, sanitizeAnnotation, saveDeviceAnnotation, type DeviceRecord } from "./device-identity";
import type { HostInfo } from "../types";

export type AuditAction = "merge" | "split" | "import";

export interface AuditEntry {
  at: number;
  action: AuditAction;
  /** Keys involved in the change, e.g. [fromKey, toKey] for a merge. */
  keys: string[];
  /** Human-readable description shown in the audit log. */
  detail: string;
}

const AUDIT_KEY = "nsr-device-audit";
const MAX_AUDIT_ENTRIES = 200;

// ---- Merge (pure) ---------------------------------------------------------

/** Fold `removeKey` into `targetKey`. The survivor keeps its key, basis and
 * confidence (the target usually has the stronger identity); it absorbs the
 * other record's IP list, annotation (only if it had none of its own), evidence
 * lines and the earliest firstSeen. Unknown or identical keys are refused. */
export function mergeDevices(
  registry: Record<string, DeviceRecord>,
  targetKey: string,
  removeKey: string,
  now: number,
): { ok: boolean; error?: string; registry: Record<string, DeviceRecord> } {
  const target = registry[targetKey];
  const removed = registry[removeKey];
  if (!target || !removed) return { ok: false, error: "unknown device key", registry };
  if (targetKey === removeKey) return { ok: false, error: "cannot merge a device into itself", registry };

  const ips = [...target.ips];
  for (const ip of removed.ips) if (!ips.includes(ip)) ips.push(ip);

  const evidence = [...target.evidence];
  for (const line of removed.evidence) if (!evidence.includes(line)) evidence.push(line);

  const merged: DeviceRecord = {
    ...target,
    ips,
    evidence,
    // Keep the strongest identity data observed across both records.
    info: richerInfo(target.info, removed.info),
    firstSeen: Math.min(target.firstSeen, removed.firstSeen, now),
    lastSeen: Math.max(target.lastSeen, removed.lastSeen, now),
    annotation: target.annotation ?? removed.annotation,
  };

  const next = { ...registry };
  next[targetKey] = merged;
  delete next[removeKey];
  return { ok: true, registry: next };
}

/** Prefer the observation carrying more identity signal (MAC/hostname/port count). */
function richerInfo(a: HostInfo, b: HostInfo): HostInfo {
  const score = (h: HostInfo) =>
    (h.mac ? 2 : 0) + (h.hostname ? 1 : 0) + h.open_ports.length + Object.keys(h.services).length;
  return score(b) > score(a) ? b : a;
}

// ---- Split (pure) ----------------------------------------------------------

/** Detach `separatedIps` from the record at `key`. The main record keeps the
 * remaining IPs; if any were separated, an IP-scoped fragment record is created
 * per address (`ip:<addr>` unless that key already exists, in which case the
 * address just moves onto it). Refuses to empty the source record entirely. */
export function splitDevice(
  registry: Record<string, DeviceRecord>,
  key: string,
  separatedIps: string[],
  now: number,
): { ok: boolean; error?: string; registry: Record<string, DeviceRecord> } {
  const record = registry[key];
  if (!record) return { ok: false, error: "unknown device key", registry };
  const wanted = separatedIps.filter((ip) => record.ips.includes(ip));
  if (wanted.length === 0) return { ok: false, error: "no listed addresses selected for split", registry };
  if (wanted.length >= record.ips.length) {
    return { ok: false, error: "cannot move every address away - split would empty the record", registry };
  }

  const next = { ...registry };
  next[key] = { ...record, ips: record.ips.filter((ip) => !wanted.includes(ip)), lastSeen: now };
  // Carry existing annotations so a detached host keeps its alias/type history.
  const ann = loadDeviceAnnotations();
  const oldAnns = ann[key];
  if (oldAnns && (oldAnns.displayName || oldAnns.deviceType)) {
    const carried: Record<string, unknown> = {};
    if (oldAnns.displayName) carried.displayName = oldAnns.displayName;
    if (oldAnns.deviceType) carried.deviceType = oldAnns.deviceType;
    for (const ip of wanted) {
      saveDeviceAnnotation(`ip:${ip}`, carried);
    }
  }

  for (const ip of wanted) {
    const existing = next[`ip:${ip}`];
    if (existing) {
      next[`ip:${ip}`] = { ...existing, lastSeen: now };
    } else {
      next[`ip:${ip}`] = {
        key: `ip:${ip}`,
        basis: "ip",
        confidence: record.basis === "mac" ? "low" : record.confidence,
        evidence: [`detached from ${key} via manual split`],
        ips: [ip],
        firstSeen: Math.min(record.firstSeen, now),
        lastSeen: now,
        info: record.info,
      };
    }
  }
  return { ok: true, registry: next };
}

// ---- Supporting evidence beyond MAC (pure) ---------------------------------

/** Build evidence lines from hostname/vendor/open ports/service banners that
 * SUPPORT an existing attribution (they never create merge keys themselves). */
export function supportingEvidenceLines(info: HostInfo): string[] {
  const lines: string[] = [];
  const hostname = typeof info.hostname === "string" ? info.hostname.trim() : "";
  if (hostname && hostname.length <= 253) {
    lines.push(`hostname "${hostname}" observed`);
  }
  const vendor = typeof info.vendor === "string" ? info.vendor.trim() : "";
  if (vendor && vendor.length <= 120) {
    lines.push(`OUI vendor "${vendor}"`);
  }
  if (info.open_ports.length > 0) {
    lines.push(`open TCP ports: ${info.open_ports.slice(0, 8).join(", ")}`);
  }
  const banners = Object.entries(info.services ?? {})
    .filter(([, banner]) => typeof banner === "string" && banner.trim().length > 0)
    .slice(0, 4)
    .map(([port, banner]) => `${port}: ${banner.replace(/\s+/g, " ").trim().slice(0, 60)}`);
  for (const line of banners) lines.push(`service fingerprint ${line}`);
  return lines;
}

/** Append fresh supporting-evidence lines to a record, newest reasoning first,
 * capped at 8 lines. No-ops when nothing new applies. */
export function enrichEvidence(registry: Record<string, DeviceRecord>, key: string, info: HostInfo): Record<string, DeviceRecord> {
  const record = registry[key];
  if (!record) return registry;
  const additions = supportingEvidenceLines(info).filter((line) => !record.evidence.includes(line));
  if (additions.length === 0) return registry;
  const evidence = [...additions, ...record.evidence].slice(0, 8);
  return { ...registry, [key]: { ...record, evidence } };
}

// ---- Export / import (pure validation) --------------------------------------

export const IDENTITY_EXPORT_VERSION = 1;

export interface IdentityExport {
  version: number;
  exportedAt: number;
  registry: Record<string, DeviceRecord>;
  annotations: Record<string, Record<string, unknown>>;
}

/** Serialize registry + annotations into a versioned, plain-JSON payload. */
export function buildIdentityExport(
  registry: Record<string, DeviceRecord>,
  annotations: Record<string, Record<string, unknown>>,
  now: number,
): IdentityExport {
  return {
    version: IDENTITY_EXPORT_VERSION,
    exportedAt: now,
    registry: JSON.parse(JSON.stringify(registry)) as Record<string, DeviceRecord>,
    annotations: JSON.parse(JSON.stringify(annotations ?? {})) as Record<string, Record<string, unknown>>,
  };
}

export interface ImportReport {
  ok: boolean;
  error?: string;
  importedRecords: number;
  skippedRecords: number;
  importedAnnotations: number;
  skippedAnnotations: number;
  registry: Record<string, DeviceRecord>;
  annotations: Record<string, Record<string, unknown>>;
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
// Same shape as device-identity's IPv6 handling (compressed + embedded v4 tail).
const IPV6_RE = /^[0-9a-f:.]+$/i;
const safeText = (v: unknown, max: number): string | null => {
  if (typeof v !== "string") return null;
  const t = v.trim();
  return t.length > 0 && t.length <= max ? t : null;
};

const validIp = (v: unknown): v is string => {
  if (typeof v !== "string") return false;
  if (IPV4_RE.test(v)) {
    return v.split(".").every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
  }
  return IPV6_RE.test(v) && v.includes(":");
};

/** Strictly validate one untrusted registry entry from an exported file. */
// `alias` lets an export whose inner key differs from the normalized outer key
// (e.g. a dotted MAC written verbatim) still validate: r.key must equal the
// canonical key OR the original raw key (issue #86).
function parseRecord(raw: unknown, key: string, alias?: string): DeviceRecord | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if ((r.key !== key && r.key !== alias) || (r.basis !== "mac" && r.basis !== "ip")) return null;
  if (key.startsWith("mac:") && (!normalizeMac(key.slice(4)) || isRandomizedMac(key.slice(4)))) return null;
  if (key.startsWith("ip:") && !validIp(key.slice(3))) return null;
  if (r.confidence !== "high" && r.confidence !== "medium" && r.confidence !== "low") return null;
  if (!Array.isArray(r.evidence) || r.evidence.length > 12) return null;
  const evidence = r.evidence.map((e) => safeText(e, 300)).filter((e): e is string => e !== null);
  if (!Array.isArray(r.ips) || r.ips.length === 0 || r.ips.length > 64) return null;
  const ips = r.ips.filter((ip): ip is string => validIp(ip));
  if (ips.length === 0) return null;
  if (typeof r.firstSeen !== "number" || typeof r.lastSeen !== "number" ||
      !Number.isFinite(r.firstSeen) || !Number.isFinite(r.lastSeen)) return null;
  const info = r.info;
  if (!info || typeof info !== "object") return null;
  const i = info as Record<string, unknown>;
  if (!Array.isArray(i.open_ports) || i.open_ports.length > 200) return null;
  if (!i.open_ports.every((p) => typeof p === "number" && Number.isInteger(p) && p >= 1 && p <= 65535)) return null;
  if ((i.services !== undefined && (typeof i.services !== "object" || i.services === null || Array.isArray(i.services))) ||
      (i.hostname !== undefined && typeof i.hostname !== "string" && i.hostname !== null) ||
      (i.mac !== undefined && typeof i.mac !== "string" && i.mac !== null) ||
      (i.vendor !== undefined && typeof i.vendor !== "string" && i.vendor !== null)) return null;
  return {
    key,
    basis: r.basis as DeviceRecord["basis"],
    confidence: r.confidence as DeviceRecord["confidence"],
    evidence,
    ips,
    firstSeen: Math.max(0, Math.floor(r.firstSeen)),
    lastSeen: Math.max(0, Math.floor(r.lastSeen)),
    info: {
      open_ports: i.open_ports as number[],
      services: (i.services as Record<string, string>) ?? {},
      hostname: (i.hostname as string | null | undefined) ?? null,
      mac: normalizeMac(i.mac as string | null | undefined),
      vendor: safeText(i.vendor, 120) ?? null,
    },
  };
}

/** Validate an exported payload against the CURRENT registry. Never throws and
 * never trusts: bad entries are counted and skipped, good ones replace same-key
 * records. Annotations go through sanitizeAnnotation. */
export function parseIdentityImport(
  parsed: unknown,
  currentRegistry: Record<string, DeviceRecord>,
): ImportReport {
  const fail = (error: string): ImportReport => ({
    ok: false, error, importedRecords: 0, skippedRecords: 0,
    importedAnnotations: 0, skippedAnnotations: 0,
    registry: currentRegistry, annotations: {},
  });
  if (!parsed || typeof parsed !== "object") return fail("file is not a JSON object");
  const payload = parsed as Record<string, unknown>;
  if (payload.version !== IDENTITY_EXPORT_VERSION) return fail(`unsupported export version ${String(payload.version)}`);
  const rawRegistry = payload.registry;
  if (!rawRegistry || typeof rawRegistry !== "object" || Array.isArray(rawRegistry)) return fail("export has no registry object");

  const registry = { ...currentRegistry };
  let importedRecords = 0;
  let skippedRecords = 0;
  for (const [key, raw] of Object.entries(rawRegistry as Record<string, unknown>)) {
    // MAC keys normalize to the canonical colon form BEFORE storage so a
    // dotted/dashed/case-varied export merges into the existing entry instead
    // of duplicating it (issue #86). Invalid or randomized MACs are skipped.
    let canon = key;
    let alias: string | undefined;
    if (key.startsWith("mac:")) {
      const norm = normalizeMac(key.slice(4));
      if (!norm || isRandomizedMac(norm)) { skippedRecords += 1; continue; }
      canon = `mac:${norm}`;
      alias = key;
    }
    const record = parseRecord(raw, canon, alias);
    if (!record) { skippedRecords += 1; continue; }
    registry[canon] = record;
    importedRecords += 1;
  }

  const rawAnnotations = payload.annotations;
  const annotations: Record<string, Record<string, unknown>> = {};
  let importedAnnotations = 0;
  let skippedAnnotations = 0;
  if (rawAnnotations && typeof rawAnnotations === "object" && !Array.isArray(rawAnnotations)) {
    for (const [key, raw] of Object.entries(rawAnnotations as Record<string, unknown>)) {
    let akey = key;
    if (key.startsWith("mac:")) {
      const norm = normalizeMac(key.slice(4));
      if (norm && !isRandomizedMac(norm)) akey = `mac:${norm}`;
    }
    const cleaned = sanitizeAnnotation(raw as Record<string, unknown> | null);
    if (Object.keys(cleaned).length === 0) { skippedAnnotations += 1; continue; }
    annotations[akey] = cleaned as Record<string, unknown>;
    importedAnnotations += 1;
  }
  }
  return { ok: true, importedRecords, skippedRecords, importedAnnotations, skippedAnnotations, registry, annotations };
}

// ---- Audit log (guarded localStorage) ---------------------------------------

export function loadAuditLog(): AuditEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(AUDIT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as AuditEntry[]) : [];
  } catch {
    return [];
  }
}

/** Append one audit entry, newest last, capped at MAX_AUDIT_ENTRIES. */
export function appendAudit(at: number, action: AuditAction, keys: string[], detail: string): AuditEntry[] {
  const entry: AuditEntry = { at, action, keys, detail };
  const log = [...loadAuditLog(), entry].slice(-MAX_AUDIT_ENTRIES);
  if (typeof window !== "undefined") {
    try { window.localStorage.setItem(AUDIT_KEY, JSON.stringify(log)); } catch { /* best-effort */ }
  }
  return log;
}

export function clearAuditLog(): void {
  if (typeof window === "undefined") return;
  try { window.localStorage.removeItem(AUDIT_KEY); } catch { /* best-effort */ }
}

// ---- Persisted management actions -------------------------------------------

const REGISTRY_KEY = "nsr-device-registry";
const ANNOTATIONS_KEY = "nsr-device-annotations";

function writeJson(key: string, value: unknown): void {
  if (typeof window === "undefined") return;
  try { window.localStorage.setItem(key, JSON.stringify(value)); } catch { /* best-effort */ }
}

function readStoredRegistry(): Record<string, DeviceRecord> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(REGISTRY_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, DeviceRecord>)
      : {};
  } catch {
    return {};
  }
}

function loadStoredAnnotations(): Record<string, Record<string, unknown>> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(ANNOTATIONS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, Record<string, unknown>>)
      : {};
  } catch {
    return {};
  }
}

/** Merge two registry records, persist, and append an audit entry. */
export function managedMerge(targetKey: string, removeKey: string, now: number = Date.now()):
  { ok: boolean; error?: string } {
  const result = mergeDevices(readStoredRegistry(), targetKey, removeKey, now);
  if (!result.ok) return { ok: false, error: result.error };
  writeJson(REGISTRY_KEY, result.registry);
  appendAudit(now, "merge", [targetKey, removeKey], `merged ${removeKey} into ${targetKey}`);
  return { ok: true };
}

/** Split addresses off one registry record, persist, and audit. */
export function managedSplit(key: string, separatedIps: string[], now: number = Date.now()):
  { ok: boolean; error?: string } {
  const result = splitDevice(readStoredRegistry(), key, separatedIps, now);
  if (!result.ok) return { ok: false, error: result.error };
  writeJson(REGISTRY_KEY, result.registry);
  appendAudit(now, "split", [key, ...separatedIps], `split ${separatedIps.join(", ")} off ${key}`);
  return { ok: true };
}

/** Export registry + annotations to a JSON payload (download helper lives in UI). */
export function exportIdentityBundle(now: number = Date.now()): IdentityExport {
  return buildIdentityExport(readStoredRegistry(), loadStoredAnnotations(), now);
}

/** Import an exported bundle: validate, persist registry+annotations, audit. */
export function importIdentityBundle(parsed: unknown, now: number = Date.now()): ImportReport {
  const report = parseIdentityImport(parsed, readStoredRegistry());
  if (!report.ok) return report;
  writeJson(REGISTRY_KEY, report.registry);
  const annotations = loadStoredAnnotations();
  for (const [key, cleaned] of Object.entries(report.annotations)) annotations[key] = cleaned;
  writeJson(ANNOTATIONS_KEY, annotations);
  appendAudit(now, "import", [], `imported ${report.importedRecords} records (${report.skippedRecords} skipped)`);
  return report;
}
