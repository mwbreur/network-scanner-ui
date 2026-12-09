"use client";

import { Badge } from "@/components/ui/Badge";
import type { HostState } from "@/types";
import { cn } from "@/lib/utils";

function formatDate(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toLocaleDateString([], {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function HostTls({ host }: { host: HostState }) {
  const tls = host.info.tls;
  if (!tls) return null;

  const expired = tls.days_remaining < 0;
  const expiringSoon = !expired && tls.days_remaining <= 30;

  return (
    <div className="rounded-lg border border-border bg-card p-4">
      <div className="flex items-center justify-between gap-3">
        <h4 className="text-sm font-medium text-muted-foreground">TLS certificate</h4>
        <Badge
          variant={expired ? "destructive" : expiringSoon ? "secondary" : "outline"}
          className={cn(
            "text-xs",
            expired && "bg-red-500/15 text-red-400 border-red-500/30",
            expiringSoon && "bg-amber-500/15 text-amber-500 border-amber-500/30",
            !expired && !expiringSoon && "text-emerald-500 border-emerald-500/30 bg-emerald-500/10"
          )}
        >
          {expired
            ? `Expired ${Math.abs(tls.days_remaining)}d ago`
            : expiringSoon
              ? `Expires in ${tls.days_remaining}d`
              : `Valid · ${tls.days_remaining}d remaining`}
        </Badge>
      </div>
      <p className="mt-2 break-all font-mono text-xs text-muted-foreground" title={tls.subject}>
        {tls.subject}
      </p>
      <p className="mt-1 text-xs text-muted-foreground">
        {formatDate(tls.not_before)} → {formatDate(tls.not_after)}
      </p>
    </div>
  );
}
