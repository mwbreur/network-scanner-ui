// Device fingerprint panel (issue #12): on-demand evidence-based role report
// with an opt-in read-only SNMP probe. Passive discovery stays the default.

"use client";

import { useEffect, useState } from "react";
import { applyHostSwitch } from "@/lib/fingerprint-view";
import { fingerprintHost, isTauri, type FingerprintReport } from "@/lib/backend";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import type { HostState } from "@/types";

export function HostFingerprint({ host }: { host: HostState }) {
  const [report, setReport] = useState<FingerprintReport | null>(null);
  const [useSnmp, setUseSnmp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Issue #93: a host switch must never carry the previous device's report,
  // error or busy flag into the new selection.
  useEffect(() => {
    const fresh = applyHostSwitch({ report, error, busy });
    setReport(fresh.report);
    setError(fresh.error);
    setBusy(fresh.busy);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [host.ip]);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setReport(await fingerprintHost(host.ip, useSnmp));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Device fingerprint" className="rounded-lg border border-border bg-card/50 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="text-sm font-medium">Fingerprint</h3>
        {report && (
          <>
            <Badge variant="outline" className={cn("capitalize",
              report.role === "unknown" ? "text-muted-foreground" : "border-primary/40 text-primary")}>
              {report.role}
            </Badge>
            <span className="text-xs text-muted-foreground">
              confidence {(report.confidence * 100).toFixed(0)}%
              {report.snmpDescription && " · SNMP sysDescr captured"}
            </span>
          </>
        )}
        <div className="ml-auto flex items-center gap-2">
          {isTauri && (
            <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground" title="One read-only SNMP v2c GET (sysDescr/sysName), rate limited; community is never exported or logged">
              <input type="checkbox" checked={useSnmp} onChange={(e) => setUseSnmp(e.target.checked)} className="accent-primary" />
              SNMP probe
            </label>
          )}
          <Button variant="outline" size="sm" onClick={run} disabled={busy}>
            {busy ? "Analyzing…" : report ? "Re-run" : "Run fingerprint"}
          </Button>
        </div>
      </div>

      {error && <p className="mt-2 text-xs text-destructive">{error}</p>}

      {report && report.evidence.length > 0 && (
        <ul className="mt-3 space-y-1">
          {report.evidence.map((ev, i) => (
            <li key={i} className="flex items-start gap-2 text-xs">
              <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px] uppercase text-muted-foreground">{ev.source}</Badge>
              <span className="text-muted-foreground">{ev.detail}</span>
              <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground/70">+{(ev.weight * 100).toFixed(0)}%</span>
            </li>
          ))}
        </ul>
      )}
      {report && report.role === "unknown" && (
        <p className="mt-2 text-xs text-muted-foreground">
          Not enough evidence for a confident role. Try the SNMP probe on a device you administer, or open more ports in scan settings.
        </p>
      )}
      {report?.snmpDescription && (
        <p className="mt-2 break-words rounded bg-secondary px-2 py-1 font-mono text-[11px] text-muted-foreground">{report.snmpDescription}</p>
      )}
    </section>
  );
}
