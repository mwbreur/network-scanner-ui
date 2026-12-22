// Opt-in SNMP inventory panel for the host detail view (issue #169).
//
// Every enriched field shows its source, timestamp and confidence, and the
// four failure classes (unsupported / unauthenticated / timed-out / empty)
// are surfaced distinctly. The community string never reaches this component:
// the backend only exposes a redacted settings view.

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { snmpGetSettings, snmpQuery } from "@/lib/snmp-api";
import { snmpStatusText, type SnmpField, type SnmpSettingsView } from "@/lib/snmp";
import type { HostState } from "@/types";

interface SnmpPanelProps {
  host: HostState;
}

const STATUS_VARIANT: Record<SnmpField["status"], "success" | "warning" | "destructive" | "info" | "secondary"> = {
  ok: "success",
  empty: "secondary",
  unauthenticated: "warning",
  timed_out: "warning",
  unsupported: "info",
};

export function SnmpPanel({ host }: SnmpPanelProps) {
  const [settings, setSettings] = useState<SnmpSettingsView | null>(null);
  const [fields, setFields] = useState<SnmpField[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // Reset per host switch; settings probe is cheap and local.
    setFields(null);
    setError(null);
    void snmpGetSettings().then(setSettings).catch(() => setSettings(null));
  }, [host.ip]);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setFields(await snmpQuery(host.ip));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setFields(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-lg border bg-card border-border p-4 space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div>
          <span className="font-medium">SNMP inventory</span>
          {settings && (
            <span className="ml-2 text-xs text-muted-foreground">
              {settings.enabled
                ? settings.hasCommunity
                  ? "enabled, community configured"
                  : "enabled but no community configured"
                : "disabled (opt-in)"}
            </span>
          )}
        </div>
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void run()}>
          {busy ? "Querying…" : "Query SNMP"}
        </Button>
      </div>

      {error && (
        <p className="text-sm text-muted-foreground">
          {error.includes("disabled") || error.includes("community")
            ? "Enable SNMP and set a read-only community in the app settings first."
            : error}
        </p>
      )}

      {fields && fields.length === 0 && (
        <p className="text-sm text-muted-foreground">No fields returned.</p>
      )}

      {fields && fields.length > 0 && (
        <div className="space-y-2">
          {fields.map((f) => (
            <div key={f.oid} className="rounded border border-border p-2 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{f.label}</span>
                <Badge variant={STATUS_VARIANT[f.status]}>{snmpStatusText(f.status)}</Badge>
              </div>
              {f.value !== null && f.value !== "" && (
                <p className="text-sm font-mono text-muted-foreground break-all">{f.value}</p>
              )}
              {/* Issue #169 acceptance: source + timestamp + confidence per field. */}
              <p className="text-xs text-muted-foreground">
                {f.source} · {new Date(f.timestampMs).toLocaleString()} · confidence: {f.confidence} ·{" "}
                <span className="font-mono">{f.oid}</span>
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}