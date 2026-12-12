// IPv6 prefix picker (issue #14). Controlled component: the parent owns the
// selected prefix list. Discovers prefixes on local interfaces and lets the
// user toggle them or add an explicit manual prefix. Demo mode shows a fixed
// set via the backend's demo fallbacks.

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { discoverIpv6Prefixes, type DiscoveredIpv6Prefix } from "@/lib/backend";
import { parseIpv6PrefixList, validateIpv6Prefix } from "@/lib/ipv6";

const SCOPE_COLORS: Record<string, string> = {
  global: "text-emerald-400 border-emerald-500/40",
  ula: "text-sky-400 border-sky-500/40",
  "link-local": "text-amber-400 border-amber-500/40",
  other: "text-muted-foreground border-border",
};

interface Ipv6SettingsProps {
  /** Currently selected prefixes (lowercase, trimmed). */
  value: string[];
  onChange: (prefixes: string[]) => void;
}

export function Ipv6Settings({ value, onChange }: Ipv6SettingsProps) {
  const [discovered, setDiscovered] = useState<DiscoveredIpv6Prefix[]>([]);
  const [manual, setManual] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    discoverIpv6Prefixes().then(setDiscovered).catch(() => setDiscovered([]));
  }, []);

  const selected = new Set(value.map((v) => v.toLowerCase()));

  const toggleDiscovered = (prefix: string) => {
    const next = value.filter((v) => v.toLowerCase() !== prefix.toLowerCase());
    if (!selected.has(prefix.toLowerCase())) next.push(prefix);
    onChange(next);
  };

  const addManual = () => {
    const parsed = parseIpv6PrefixList(manual);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const merged = [...value];
    for (const p of parsed.prefixes) {
      if (!merged.some((v) => v.toLowerCase() === p)) merged.push(p);
    }
    onChange(merged);
    setManual("");
    setError(null);
  };

  const remove = (prefix: string) => {
    onChange(value.filter((v) => v !== prefix));
  };

  return (
    <div>
      <label className="text-sm font-medium">IPv6 prefixes</label>
      {discovered.length === 0 ? (
        <p className="mt-1.5 text-xs text-muted-foreground">
          No IPv6 prefixes discovered on this machine. Enter one manually below.
        </p>
      ) : (
        <ul className="mt-1.5 space-y-1">
          {discovered.map((p) => (
            <li key={p.prefix}>
              <label className="flex cursor-pointer items-center justify-between rounded-md border border-border bg-background px-2.5 py-1.5 text-xs hover:border-primary/40">
                <span className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={selected.has(p.prefix.toLowerCase())}
                    onChange={() => toggleDiscovered(p.prefix)}
                    className="accent-primary"
                    aria-label={`Scan IPv6 prefix ${p.prefix}`}
                  />
                  <span className="font-mono">{p.prefix}</span>
                </span>
                <span className="flex items-center gap-1.5">
                  {p.interface && <span className="text-muted-foreground">%{p.interface}</span>}
                  <Badge variant="outline" className={`px-1.5 py-0 text-[10px] ${SCOPE_COLORS[p.scope] ?? SCOPE_COLORS.other}`}>
                    {p.scope}
                  </Badge>
                </span>
              </label>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-2 flex gap-2">
        <input
          value={manual}
          onChange={(e) => { setManual(e.target.value); setError(e.target.value ? validateIpv6Prefix(e.target.value) : null); }}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addManual(); } }}
          placeholder="Manual prefix, e.g. fd00:1234:5678::/64"
          className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm focus:border-primary/50 focus:outline-none"
          aria-label="Manual IPv6 prefix"
        />
        <Button variant="outline" onClick={addManual} disabled={!manual.trim()}>Add</Button>
      </div>
      {error && <p className="mt-1 text-xs text-destructive">{error}</p>}
      {value.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {value.map((p) => (
            <Badge key={p} variant="outline" className="gap-1 py-0.5 pl-2 pr-1 font-mono text-[11px]">
              {p}
              <button
                onClick={() => remove(p)}
                className="rounded px-1 text-muted-foreground hover:text-foreground"
                aria-label={`Remove prefix ${p}`}
              >
                ×
              </button>
            </Badge>
          ))}
        </div>
      )}
      <p className="mt-1 text-xs text-muted-foreground">
        Each selected prefix is swept after the IPv4 scan; capped at 512 addresses, no broad sweeps.
      </p>
    </div>
  );
}
