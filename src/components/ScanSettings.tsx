"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";

export const DEFAULT_PORTS = [22, 80, 443, 445, 3389, 8080];

interface ScanSettingsProps {
  open: boolean;
  initialPorts: number[] | null; // null = defaults
  initialSubnet: string | null; // null = auto-detect local /24
  onClose: () => void;
  onSave: (ports: number[] | null, subnet: string | null) => void;
}

function parsePorts(input: string): { ports: number[] | null } | { error: string } {
  const trimmed = input.trim();
  if (!trimmed) return { ports: null };
  const parts = trimmed.split(/[\s,]+/).filter(Boolean);
  if (parts.length === 0) return { ports: null };
  if (parts.length > 256) return { error: "Maximum 256 ports" };
  const seen = new Set<number>();
  for (const part of parts) {
    const port = Number(part);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { error: `'${part}' is not a valid port (1-65535)` };
    }
    seen.add(port);
  }
  return { ports: [...seen].sort((a, b) => a - b) };
}

export function ScanSettings({ open, initialPorts, initialSubnet, onClose, onSave }: ScanSettingsProps) {
  const [portsText, setPortsText] = useState("");
  const [subnetText, setSubnetText] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPortsText(initialPorts ? initialPorts.join(", ") : DEFAULT_PORTS.join(", "));
      setSubnetText(initialSubnet ?? "");
      setError(null);
    }
  }, [open, initialPorts, initialSubnet]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleSave = () => {
    const parsed = parsePorts(portsText);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const subnet = subnetText.trim() || null;
    onSave(parsed.ports, subnet);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-lg border border-border bg-card p-6 shadow-xl"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Scan settings"
      >
        <h2 className="text-lg font-medium">Scan settings</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Applied to the next scan. Leave a field empty for defaults.
        </p>

        <div className="mt-4 space-y-4">
          <div>
            <label htmlFor="scan-ports" className="text-sm font-medium">
              Ports
            </label>
            <input
              id="scan-ports"
              value={portsText}
              onChange={(e) => { setPortsText(e.target.value); setError(null); }}
              placeholder="22, 80, 443, 445, 3389, 8080"
              className={cn(
                "mt-1.5 w-full rounded-md border bg-background px-3 py-2 font-mono text-sm",
                error ? "border-destructive" : "border-border focus:border-primary/50 focus:outline-none"
              )}
            />
            {error && <p className="mt-1 text-xs text-destructive">{error}</p>}
          </div>

          <div>
            <label htmlFor="scan-subnet" className="text-sm font-medium">
              Subnet (/24 only)
            </label>
            <input
              id="scan-subnet"
              value={subnetText}
              onChange={(e) => setSubnetText(e.target.value)}
              placeholder="Auto-detect (local adapter /24)"
              className="mt-1.5 w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm focus:border-primary/50 focus:outline-none"
            />
            <p className="mt-1 text-xs text-muted-foreground">
              e.g. 192.168.1 or 10.0.5.0/24
            </p>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-between">
          <Button
            variant="ghost"
            onClick={() => { setPortsText(DEFAULT_PORTS.join(", ")); setSubnetText(""); setError(null); }}
          >
            Reset defaults
          </Button>
          <div className="flex gap-2">
            <Button variant="outline" onClick={onClose}>Cancel</Button>
            <Button onClick={handleSave}>Save</Button>
          </div>
        </div>
      </div>
    </div>
  );
}
