// Pure SNMP wire-decode helpers (issue #169). No Tauri imports here so the
// compiled regression suite can load this module in plain Node; IPC calls
// live in ./snmp-api.ts.
//
// The backend gates queries until the user opts in and configures a community;
// this module only decodes wire rows. Communities never cross IPC -
// the settings view is redacted server-side (has_community flag only).

/** Wire row shape produced by the Rust `snmp_query` command (snake_case). */
export interface SnmpFieldWire {
  oid: string;
  label: string;
  value: string | null;
  /** ok | empty | unauthenticated | timed_out | unsupported */
  status: string;
  source: string;
  timestamp_ms: number;
  confidence: string;
}

/** Decoded row the UI renders: one enriched field with provenance. */
export interface SnmpField {
  oid: string;
  label: string;
  value: string | null;
  status: "ok" | "empty" | "unauthenticated" | "timed_out" | "unsupported";
  source: string;
  timestampMs: number;
  confidence: string;
}

const VALID_STATUSES = ["ok", "empty", "unauthenticated", "timed_out", "unsupported"] as const;

/** snake_case wire row -> camelCase UI shape; unknown statuses clamp to unsupported. */
export function snmpFieldFromWire(w: SnmpFieldWire): SnmpField {
  const status = (VALID_STATUSES as readonly string[]).includes(w.status)
    ? (w.status as SnmpField["status"])
    : "unsupported";
  return {
    oid: w.oid,
    label: w.label,
    value: w.value,
    status,
    source: w.source,
    timestampMs: w.timestamp_ms,
    confidence: w.confidence,
  };
}

export interface SnmpSettingsView {
  enabled: boolean;
  hasCommunity: boolean;
  timeoutMs: number;
  retries: number;
}

/** Redacted settings view (no community value ever crosses IPC). */
export function snmpSettingsFromWire(w: {
  enabled: boolean;
  has_community: boolean;
  timeout_ms: number;
  retries: number;
}): SnmpSettingsView {
  return {
    enabled: w.enabled,
    hasCommunity: w.has_community,
    timeoutMs: w.timeout_ms,
    retries: w.retries,
  };
}

/** Human label for a status badge. */
export function snmpStatusText(status: SnmpField["status"]): string {
  switch (status) {
    case "ok":
      return "answered";
    case "empty":
      return "no data";
    case "unauthenticated":
      return "refused (check community)";
    case "timed_out":
      return "timed out";
    case "unsupported":
      return "unsupported";
  }
}