// Scan-profile manager and pre-flight confirmation dialog (issue #16).
import { useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import {
  loadProfiles,
  saveProfiles,
  validateProfile,
  exportProfilesJson,
  importProfilesJson,
  presetQuickDiscovery,
  presetStandardInventory,
  type ScanProfile,
} from "@/lib/profiles";
import { renameProfile } from "@/lib/profile-rename";

interface ProfilePanelProps {
  open: boolean;
  defaultSubnet: string; // e.g. "192.168.1.0/24" derived from the current scan
  onClose: () => void;
  onPickProfile: (profile: ScanProfile) => void; // user confirmed a scan with this profile
}

function emptyProfile(subnet: string): ScanProfile {
  return { name: "", targets: [subnet], ports: [22, 80, 443, 445, 3389, 8080], timeoutMs: 1000, concurrency: 16 };
}

export function ProfilePanel({ open, defaultSubnet, onClose, onPickProfile }: ProfilePanelProps) {
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [editing, setEditing] = useState<ScanProfile | null>(null);
  const [editingOriginal, setEditingOriginal] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (open) {
      const loaded = loadProfiles();
      setProfiles(loaded.profiles);
      setEditing(null);
      setEditingOriginal(null);
      setError(loaded.error ?? null);
    }
  }, [open]);

  // #129: move focus into the dialog on open and let Escape close it (the other
  // panels already register Escape); the backdrop close stays mouse-only.
  useEffect(() => {
    if (!open) return;
    dialogRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const subnetForPreset = useMemo(() => defaultSubnet || "192.168.1.0/24", [defaultSubnet]);

  if (!open) return null;

  // #125: surface storage failures instead of silently losing profiles.
  const persist = (next: ScanProfile[]): boolean => {
    setProfiles(next);
    const result = saveProfiles(next);
    if (!result.ok) {
      setError(`Saved in memory but NOT to storage (${result.error}) — profiles will be lost on reload; use Export to keep them.`);
      return false;
    }
    return true;
  };

  const saveEditing = () => {
    if (!editing) return;
    const check = validateProfile(editing);
    if ("error" in check) {
      setError(check.error);
      return;
    }
    // Issue #92: key the update on the ORIGINAL name captured at edit-open so a
    // rename updates in place instead of re-adding a duplicate profile.
    const result = renameProfile(profiles, editingOriginal ?? check.profile.name, check.profile);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    const ok = persist(result.profiles);
    setEditing(null);
    setEditingOriginal(null);
    if (ok) setError(null);
  };

  const handleImport = (file: File) => {
    const reader = new FileReader();
    reader.onerror = () => setError("Could not read the selected file");
    reader.onload = () => {
      const result = importProfilesJson(String(reader.result));
      if ("error" in result) {
        setError(result.error);
        return;
      }
      // Merge: imported profiles replace same-named local ones.
      const names = new Set(result.profiles.map((p) => p.name));
      const ok = persist([...profiles.filter((p) => !names.has(p.name)), ...result.profiles]);
      if (ok) setError(null);
    };
    reader.readAsText(file);
  };

  const download = () => {
    const blob = new Blob([exportProfilesJson(profiles)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "nsr-profiles.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={onClose}>
      <div ref={dialogRef} tabIndex={-1} aria-modal="true" className="w-full max-w-lg rounded-lg border border-border bg-card p-6 shadow-xl focus:outline-none" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Scan profiles">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold">Scan profiles</h2>
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" onClick={() => { setEditingOriginal(null); setEditing(presetQuickDiscovery([subnetForPreset])); }}>+ Quick preset</Button>
            <Button size="sm" variant="ghost" onClick={() => { setEditingOriginal(null); setEditing(presetStandardInventory([subnetForPreset])); }}>+ Standard preset</Button>
          </div>
        </div>

        {editing ? (
          <div className="space-y-3">
            <label className="block text-sm">
              <span className="text-muted-foreground">Name</span>
              <input
                className="mt-1 w-full rounded border border-border bg-background px-2 py-1"
                value={editing.name}
                onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                maxLength={40}
              />
            </label>
            <label className="block text-sm">
              <span className="text-muted-foreground">Targets (one CIDR per line, /{16}-/{30})</span>
              <textarea
                className="mt-1 w-full rounded border border-border bg-background px-2 py-1 font-mono"
                rows={3}
              value={editing.targets.join("\n")}
              onChange={(e) => setEditing({ ...editing, targets: e.target.value.split("\n").filter((l) => l.trim()) })}
            />
          </label>
          {/* Issue #172: explicit IPv6 host list imported into the profile.
              Validated by validateProfile (mirrors the Rust validator). */}
          <label className="block text-sm">
            <span className="text-muted-foreground">IPv6 hosts (one per line, optional %zone) — candidate discovery</span>
            <textarea
              className="mt-1 w-full rounded border border-border bg-background px-2 py-1 font-mono"
              rows={3}
              value={(editing.ipv6Addresses ?? []).join("\n")}
              onChange={(e) => setEditing({ ...editing, ipv6Addresses: e.target.value.split("\n").map((l) => l.trim()).filter(Boolean) })}
            />
          </label>
          <label className="block text-sm">
            <span className="text-muted-foreground">Ports (comma-separated)</span>
              <input
                className="mt-1 w-full rounded border border-border bg-background px-2 py-1 font-mono"
                value={editing.ports.join(", ")}
                onChange={(e) =>
                  setEditing({
                    ...editing,
                    ports: e.target.value.split(/[\s,]+/).filter(Boolean).map(Number).filter((n) => Number.isInteger(n)),
                  })
                }
              />
            </label>
            {error && <p className="text-sm text-red-400">{error}</p>}
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="ghost" onClick={() => { setEditing(null); setEditingOriginal(null); setError(null); }}>Cancel</Button>
              <Button size="sm" onClick={saveEditing}>Save profile</Button>
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            {profiles.length === 0 && <p className="text-sm text-muted-foreground">No saved profiles yet — start from a preset or add one.</p>}
            {profiles.map((p) => (
              <div key={p.name} className="flex items-center justify-between rounded border border-border px-3 py-2">
                <div>
                  <p className="text-sm font-medium">{p.name}</p>
                  <p className="font-mono text-xs text-muted-foreground">{p.targets.join(", ")} · {p.ports.length} ports</p>
                  {p.ipv6Addresses && p.ipv6Addresses.length > 0 && (
                    <p className="text-xs text-muted-foreground">+{p.ipv6Addresses.length} imported IPv6 hosts</p>
                  )}
                </div>
                <div className="flex gap-1">
                  <Button size="sm" variant="ghost" onClick={() => onPickProfile(p)}>Scan</Button>
                  <Button size="sm" variant="ghost" onClick={() => { setEditing({ ...p }); setEditingOriginal(p.name); }}>Edit</Button>
                  <Button size="sm" variant="ghost" onClick={() => persist([...profiles, { ...p, name: `${p.name} (copy)`.slice(0, 40) }])}>Duplicate</Button>
                  <Button size="sm" variant="ghost" onClick={() => persist(profiles.filter((x) => x.name !== p.name))}>Delete</Button>
                </div>
              </div>
            ))}
            <div className="flex justify-between pt-2">
              <Button size="sm" variant="ghost" onClick={() => { setEditingOriginal(null); setEditing(emptyProfile(subnetForPreset)); }}>+ New profile</Button>
              <div className="flex gap-2">
                <Button size="sm" variant="ghost" onClick={() => fileInput.current?.click()}>Import…</Button>
                <Button size="sm" variant="ghost" onClick={download} disabled={profiles.length === 0}>Export</Button>
                <input ref={fileInput} type="file" accept=".json,application/json" className="hidden"
                  onChange={(e) => { const f = e.target.files?.[0]; if (f) handleImport(f); e.target.value = ""; }} />
              </div>
            </div>
            {error && <p className="text-sm text-red-400">{error}</p>}
          </div>
        )}
      </div>
    </div>
  );
}
