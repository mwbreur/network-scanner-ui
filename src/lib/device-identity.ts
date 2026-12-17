// Stable device identities, aliases and asset metadata (issue #48).
// Pure helpers first (unit-tested), then guarded localStorage persistence
// mirroring the conventions in history.ts / snapshots.ts.
//
// Identity rules (per the issue):
// - A validated, globally-unique MAC address is the preferred stable key:
//   a device that changes its IPv4 address (DHCP) keeps its identity.
// - Locally-administered (randomized/private) MACs are NOT used as merge
//   keys - two different devices can share one - they fall back to an
//   IP-scoped identity so devices stay safely distinguishable.
// - Devices without a MAC (including IPv6-only / privacy-address hosts)
//   get an IP-scoped identity. A hostname alone never merges two devices.

import type { HostInfo } from "@/types";

export type IdentityBasis = "mac" | "ip";
export type IdentityConfidence = "high" | "medium" | "low";

export interface DeviceIdentity {
  /** Stable merge key: "mac:<aa:bb:cc:dd:ee:ff>" or "ip:<address>". */
  key: string;
  basis: IdentityBasis;
  confidence: IdentityConfidence;
  /** Human-readable evidence behind the attribution, newest reasoning first. */
  evidence: string[];
}

export interface DeviceAnnotation {
  displayName?: string;
  deviceType?: string;
  location?: string;
  owner?: string;
  tags?: string[];
  notes?: string;
}

export interface DeviceRecord {
  key: string;
  basis: IdentityBasis;
  confidence: IdentityConfidence;
  evidence: string[];
  /** Every address this device has been seen at, oldest first. */
  ips: string[];
  firstSeen: number;
  lastSeen: number;
  /** Most recent observation of the device. */
  info: HostInfo;
  annotation?: DeviceAnnotation;
}

// ---- MAC validation ----------------------------------------------------

const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

/** Normalize a MAC to lowercase colon form, or null when it is not a usable
 * hardware address (bad length, non-hex, all-zero, broadcast). */
export function normalizeMac(raw: string | null | undefined): string | null {
  if (!raw) return null;
  let s = raw.trim().toLowerCase();
  // Cisco-style dotted triples (001b.4411.3ab5) regroup into colon pairs;
  // dashes and stray dots become separators.
  if (/^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$/.test(s)) {
    s = s.split(".").map((g) => g.slice(0, 2) + ":" + g.slice(2)).join(":");
  } else {
    s = s.replace(/-/g, ":").replace(/\./g, ":");
  }
  // Collapse accidental double separators ("aa::bb") conservatively.
  if (!MAC_RE.test(s)) {
    const collapsed = s.replace(/:{2,}/g, ":");
    if (!MAC_RE.test(collapsed)) return null;
    s = collapsed;
  }
  if (/^00:00:00:00:00:00$/.test(s)) return null;
  if (/^ff:ff:ff:ff:ff:ff$/.test(s)) return null;
  // IEEE I/G bit: group/multicast addresses are not individual host MACs.
  if ((parseInt(s.slice(0, 2), 16) & 0x01) !== 0) return null;
  return s;
}

/** True when the MAC carries the IEEE locally-administered bit (bit 1 of the
 * first octet) - the flag randomized/private MACs set. Such addresses must
 * never be used to merge two devices. */
export function isRandomizedMac(mac: string | null | undefined): boolean {
  const norm = normalizeMac(mac);
  if (!norm) return false;
  const firstOctet = parseInt(norm.slice(0, 2), 16);
  return (firstOctet & 0x02) !== 0;
}

// ---- Identity resolution -------------------------------------------------

/** Resolve the stable identity for one observed host. Never merges on a
 * hostname alone; randomized MACs and MAC-less hosts fall back to IP scope. */
export function resolveDeviceIdentity(info: HostInfo, ip: string): DeviceIdentity {
  const normalized = normalizeMac(info.mac);
  if (normalized && !isRandomizedMac(normalized)) {
    return {
      key: `mac:${normalized}`,
      basis: "mac",
      confidence: "high",
      evidence: [`validated MAC ${normalized}`],
    };
  }
  if (normalized) {
    return {
      key: `ip:${ip}`,
      basis: "ip",
      confidence: "low",
      evidence: [
        `MAC ${normalized} is locally administered (randomized) - not used as a merge key`,
      ],
    };
  }
  return {
    key: `ip:${ip}`,
    basis: "ip",
    confidence: "medium",
    evidence: ["no MAC observed - identity scoped to the current address"],
  };
}

// ---- Inventory grouping (pure) -------------------------------------------

/** Group scanned hosts into device records keyed by stable identity. Hosts
 * sharing a validated MAC collapse into ONE device whose `ips` list grows -
 * this is what makes a DHCP address change visible as "same device, new IP". */
export function buildInventory(
  hosts: Record<string, HostInfo>,
  now: number,
): DeviceRecord[] {
  const byKey = new Map<string, DeviceRecord>();
  for (const [ip, info] of Object.entries(hosts)) {
    const identity = resolveDeviceIdentity(info, ip);
    const existing = byKey.get(identity.key);
    if (existing) {
      if (!existing.ips.includes(ip)) existing.ips.push(ip);
      existing.lastSeen = Math.max(existing.lastSeen, now);
      existing.info = info;
      continue;
    }
    byKey.set(identity.key, {
      key: identity.key,
      basis: identity.basis,
      confidence: identity.confidence,
      evidence: identity.evidence,
      ips: [ip],
      firstSeen: now,
      lastSeen: now,
      info,
    });
  }
  return [...byKey.values()].sort((a, b) => a.key.localeCompare(b.key));
}

/** Union of two evidence lists, newest reasoning first, deduplicated and
 * sanitized (trim, drop empties, cap length) like sanitizeAnnotation does -
 * so accumulated evidence survives repeated reconciles instead of being
 * overwritten. Tolerates malformed (non-string) entries from old storage. */
function mergeEvidence(oldList: unknown, freshList: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const oldItems = Array.isArray(oldList) ? oldList : [];
  const freshItems = Array.isArray(freshList) ? freshList : [];
  for (const raw of [...freshItems, ...oldItems]) {
    if (typeof raw !== "string") continue;
    const entry = raw.trim().slice(0, MAX_TEXT);
    if (!entry || seen.has(entry)) continue;
    seen.add(entry);
    out.push(entry);
  }
  return out;
}

/** Reconcile a freshly built inventory against the persisted device registry
 * so identity and IP history survive rescans and app restarts. Records keep
 * their earlier firstSeen and accumulated IP list; new addresses append.
 * Evidence ACCUMULATES: the union of previous and freshly derived evidence,
 * deduplicated (issue #87). */
export function reconcileRegistry(
  registry: Record<string, DeviceRecord>,
  inventory: DeviceRecord[],
  now: number,
): Record<string, DeviceRecord> {
  const next: Record<string, DeviceRecord> = { ...registry };
  for (const record of inventory) {
    const existing = next[record.key];
    if (existing) {
      const ips = [...existing.ips];
      for (const ip of record.ips) {
        if (!ips.includes(ip)) ips.push(ip);
      }
      next[record.key] = {
        ...existing,
        ips,
        firstSeen: Math.min(existing.firstSeen, record.firstSeen, now),
        lastSeen: Math.max(existing.lastSeen, record.lastSeen, now),
        info: record.info,
        // Identity basis upgrades when a previously MAC-less host gains a MAC.
        basis: record.basis,
        confidence: record.confidence,
        evidence: mergeEvidence(existing.evidence, record.evidence),
      };
    } else {
      next[record.key] = { ...record };
    }
  }
  return next;
}

// ---- Annotation sanitation (pure) ----------------------------------------

const MAX_TEXT = 500;
const MAX_TAGS = 12;
const MAX_TAG_LEN = 40;

const cleanText = (value: unknown): string | undefined => {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim().slice(0, MAX_TEXT);
  return trimmed.length > 0 ? trimmed : undefined;
};

/** Sanitize user-entered annotation fields: trim, drop empties, cap sizes,
 * ignore wrong types. Keeps hostile or accidental input out of storage. */
export function sanitizeAnnotation(input: Partial<DeviceAnnotation> | null | undefined): DeviceAnnotation {
  const out: DeviceAnnotation = {};
  if (!input || typeof input !== "object") return out;
  const displayName = cleanText(input.displayName);
  if (displayName) out.displayName = displayName;
  const deviceType = cleanText(input.deviceType);
  if (deviceType) out.deviceType = deviceType;
  const location = cleanText(input.location);
  if (location) out.location = location;
  const owner = cleanText(input.owner);
  if (owner) out.owner = owner;
  const notes = cleanText(input.notes);
  if (notes) out.notes = notes;
  if (Array.isArray(input.tags)) {
    const tags: string[] = [];
    for (const raw of input.tags) {
      const tag = cleanText(raw);
      if (tag) tags.push(tag.slice(0, MAX_TAG_LEN));
      if (tags.length >= MAX_TAGS) break;
    }
    if (tags.length > 0) out.tags = tags;
  }
  return out;
}

/** Attach stored annotations to inventory records by device key. */
export function applyAnnotations(
  records: DeviceRecord[],
  annotations: Record<string, DeviceAnnotation>,
): DeviceRecord[] {
  return records.map((record) => {
    const annotation = annotations[record.key];
    return annotation ? { ...record, annotation } : record;
  });
}

// ---- Snapshot migration (pure) --------------------------------------------

/** Migrate a legacy saved host map (pre-identity snapshots and older app
 * versions) into device records. Old entries simply lack MAC data, so they
 * resolve to IP-scoped identities - no crash, no false merges. */
export function migrateHostMap(
  hosts: Record<string, HostInfo>,
  now: number,
): Record<string, DeviceRecord> {
  const registry: Record<string, DeviceRecord> = {};
  for (const record of buildInventory(hosts, now)) {
    registry[record.key] = record;
  }
  return registry;
}

// ---- Guarded persistence (demo/desktop localStorage) ----------------------

const REGISTRY_KEY = "nsr-device-registry";
const ANNOTATIONS_KEY = "nsr-device-annotations";

function readJson<T>(key: string, fallback: T): T {
  if (typeof window === "undefined") return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    return (parsed && typeof parsed === "object" ? parsed : fallback) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage unavailable - identity tracking is best-effort, never fatal.
  }
}

export function loadDeviceRegistry(): Record<string, DeviceRecord> {
  return readJson<Record<string, DeviceRecord>>(REGISTRY_KEY, {});
}

export function saveDeviceRegistry(registry: Record<string, DeviceRecord>): void {
  writeJson(REGISTRY_KEY, registry);
}

export function clearDeviceRegistry(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(REGISTRY_KEY);
  } catch {
    // best-effort
  }
}

export function loadDeviceAnnotations(): Record<string, DeviceAnnotation> {
  return readJson<Record<string, DeviceAnnotation>>(ANNOTATIONS_KEY, {});
}

/** Store one sanitized annotation under a device key; returns the full map. */
export function saveDeviceAnnotation(key: string, annotation: Partial<DeviceAnnotation>): Record<string, DeviceAnnotation> {
  const all = loadDeviceAnnotations();
  const cleaned = sanitizeAnnotation(annotation);
  // Merge, then drop fields the caller explicitly reset to empty, so a
  // partial update never wipes untouched fields of an existing annotation.
  const merged = { ...(all[key] ?? {}), ...cleaned };
  for (const field of ["displayName", "deviceType", "location", "owner", "notes"] as const) {
    if (annotation[field] !== undefined && cleaned[field] === undefined) {
      delete merged[field];
    }
  }
  if (annotation.tags !== undefined && cleaned.tags === undefined) {
    delete merged.tags;
  }
  if (Object.keys(merged).length === 0) {
    delete all[key];
  } else {
    all[key] = merged;
  }
  writeJson(ANNOTATIONS_KEY, all);
  return all;
}

export function clearDeviceAnnotation(key: string): Record<string, DeviceAnnotation> {
  const all = loadDeviceAnnotations();
  delete all[key];
  writeJson(ANNOTATIONS_KEY, all);
  return all;
}