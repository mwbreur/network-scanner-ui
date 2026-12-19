// Shared wire-casing convention (issue #88): Tauri commands deliver
// snake_case rows/JSON, and every client boundary converts them into the
// camelCase shapes the UI consumes. Demo-mode objects are built camelCase
// directly, so both clients present identical field names to callers. The
// mappers are pure (type-only imports erase at compile time) so the
// convention is serialisation-testable without Tauri or a DOM.

import type { Snapshot, SnapshotSummary, DeviceTimeline } from "./snapshots";
import type { DiscoveredIpv6Prefix } from "./backend";

/** Snapshot list row (snake) -> consumer summary (camel). */
export function snapshotSummaryFromWire(r: Record<string, unknown>): SnapshotSummary {
  return {
    id: String(r.id ?? ""),
    timestamp: Number(r.timestamp ?? 0),
    subnet: String(r.subnet ?? ""),
    status: r.status as SnapshotSummary["status"],
    hostCount: Number(r.host_count ?? 0),
    durationMs: Number(r.duration_ms ?? 0),
  };
}

/** Persisted snapshot JSON (snake aliases) -> consumer Snapshot (camel). */
export function snapshotFromWire(s: Record<string, unknown>): Snapshot {
  // Drop the snake_case aliases explicitly so they don't linger in the output
  // alongside the camelCase keys consumers expect (no duplicated *_ms/*_count).
  const { duration_ms, host_count, ...rest } = s as Record<string, unknown>;
  return {
    ...(rest as unknown as Snapshot),
    durationMs: Number(duration_ms ?? 0),
    hostCount: Number(host_count ?? 0),
  };
}

/** Device-timeline row (snake) -> consumer DeviceTimeline (camel). */
export function timelineFromWire(r: Record<string, unknown>): DeviceTimeline {
  return {
    ip: String(r.ip ?? ""),
    firstSeen: Number(r.first_seen ?? 0),
    lastSeen: Number(r.last_seen ?? 0),
    appearances: Number(r.appearances ?? 0),
  };
}

/** IPv6-prefix discovery row (snake) -> consumer DiscoveredIpv6Prefix (camel). */
export function ipv6PrefixFromWire(r: Record<string, unknown>): DiscoveredIpv6Prefix {
  return {
    prefix: String(r.prefix ?? ""),
    sampleFirst: String(r.sample_first ?? ""),
    sampleLast: String(r.sample_last ?? ""),
    scope: r.scope as DiscoveredIpv6Prefix["scope"],
    interface: typeof r.interface === "string" ? r.interface : undefined,
    totalAddrs: Number(r.total_addrs ?? 0),
  };
}
