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

interface SelectedPrefix { prefix: string; interface?: string; }

interface Ipv6SettingsProps {
  /** Selected prefixes retain their interface identity for link-local scans. */
  value: SelectedPrefix[];
  onChange: (prefixes: SelectedPrefix[]) => void;
}

export function Ipv6Settings({ value, onChange }: Ipv6SettingsProps) {
  const [discovered, setDiscovered] = useState<DiscoveredIpv6Prefix[]>([]);
  const [manual, setManual] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    discoverIpv6Prefixes().then(setDiscovered).catch(() => setDiscovered([]));
  }, []);

  const keyOf = (p: SelectedPrefix) => `${p.prefix.toLowerCase()}%${p.interface ?? ""}`;
  const selected = new Set(value.map(keyOf));

  const toggleDiscovered = (item: DiscoveredIpv6Prefix) => {
    const selectedItem: SelectedPrefix = { prefix: item.prefix, interface: item.interface };
    const key = keyOf(selectedItem);
    const next = value.filter((v) => keyOf(v) !== key);
    if (!selected.has(key)) next.push(selectedItem);
    onChange(next);
  };

  const addManual = () => {
    const parsed = parseIpv6PrefixList(manual);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const merged = [...value];
    for (const prefix of parsed.prefixes) {
      const item = { prefix };
      if (!merged.some((v) => keyOf(v) === keyOf(item))) merged.push(item);
    }
    onChange(merged);
    setManual("");
    setError(null);
  };

  const remove = (item: SelectedPrefix) => {
    onChange(value.filter((v) => keyOf(v) !== keyOf(item)));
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
            <li key={`${p.prefix}%${p.interface ?? ""}`}>
              <label className="flex cursor-pointer items-center justify-between rounded-md border border-border bg-background px-2.5 py-1.5 text-xs hover:border-primary/40">
                <span className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={selected.has(keyOf(p))}
                    onChange={() => toggleDiscovered(p)}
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
            <Badge key={keyOf(p)} variant="outline" className="gap-1 py-0.5 pl-2 pr-1 font-mono text-[11px]">
              {p.prefix}{p.interface ? ` %${p.interface}` : ""}
              <button
                onClick={() => remove(p)}
                className="rounded px-1 text-muted-foreground hover:text-foreground"
                aria-label={`Remove prefix ${p.prefix}`}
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
