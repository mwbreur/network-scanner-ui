// Identity management (issue #54): per-device alias/type editing, manual
// merge & split of registry records, an audit trail of every identity change,
// and export/import of the whole identity bundle. Mutating actions go through
// device-management.ts (merge/split/import are audited); annotation edits use
// device-identity.ts directly since notes are not identity structure.
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import {
  loadDeviceAnnotations,
  loadDeviceRegistry,
  saveDeviceAnnotation,
  type DeviceRecord,
} from "@/lib/device-identity";
import {
  clearAuditLog,
  exportIdentityBundle,
  importIdentityBundle,
  loadAuditLog,
  managedMerge,
  managedSplit,
  type ImportReport,
} from "@/lib/device-management";

const inputClass =
  "rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground placeholder:text-muted-foreground";

function formatWhen(ts: number): string {
  return new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

/** Alias/type editor persisted under the stable identity key (#48/#54). */
function AnnotationEditor({
  record,
  onDone,
}: {
  record: DeviceRecord;
  onDone: () => void;
}) {
  const existing = loadDeviceAnnotations()[record.key];
  const [displayName, setDisplayName] = useState(existing?.displayName ?? "");
  const [deviceType, setDeviceType] = useState(existing?.deviceType ?? "");
  const [saved, setSaved] = useState(false);

  const save = () => {
    saveDeviceAnnotation(record.key, { displayName: displayName.trim(), deviceType: deviceType.trim() });
    setSaved(true);
    window.setTimeout(() => {
      setSaved(false);
      onDone();
    }, 700);
  };

  return (
    <div className="space-y-1">
      <input
        value={displayName}
        onChange={(e) => setDisplayName(e.target.value)}
        placeholder="Alias (e.g. living-room TV)"
        className={`${inputClass} w-full`}
      />
      <input
        value={deviceType}
        onChange={(e) => setDeviceType(e.target.value)}
        placeholder="Type (e.g. printer)"
        className={`${inputClass} w-full`}
      />
      <div className="flex gap-1">
        <Button variant="outline" size="sm" onClick={save}>{saved ? "Saved" : "Save"}</Button>
        <Button variant="ghost" size="sm" onClick={onDone}>Cancel</Button>
      </div>
    </div>
  );
}

export function DeviceManagementTab({ version }: { version: number }) {
  const [dataVersion, setDataVersion] = useState(0);
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [mergeSource, setMergeSource] = useState("");
  const [mergeTarget, setMergeTarget] = useState("");
  const [splitKey, setSplitKey] = useState<string | null>(null);
  const [splitIp, setSplitIp] = useState("");
  const [importText, setImportText] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Re-read storage whenever a scan completes (version bump) or a local
  // mutation happened (dataVersion bump inside refresh()).
  useEffect(() => {
    setDataVersion((v) => v + 1);
  }, [version]);

  const refresh = () => {
    setDataVersion((v) => v + 1);
    setError(null);
    setNotice("Applied");
    window.setTimeout(() => setNotice(null), 2500);
  };

  // Read-through so re-renders below observe fresh localStorage state.
  void dataVersion;
  const registry = loadDeviceRegistry();
  const annotations = loadDeviceAnnotations();
  const log = loadAuditLog();
  const entries = Object.entries(registry).sort(([a], [b]) => a.localeCompare(b));

  const handleMerge = () => {
    const source = mergeSource.trim();
    const target = mergeTarget.trim();
    if (!source || !target) {
      setError("Pick both the device to merge away and the survivor.");
      return;
    }
    const outcome = managedMerge(target, source);
    if (!outcome.ok) {
      setError(outcome.error ?? "Merge failed");
      return;
    }
    setMergeSource("");
    setMergeTarget("");
    refresh();
  };

  const handleSplit = () => {
    if (!splitKey) return;
    const ip = splitIp.trim();
    if (!ip) {
      setError("Enter the address to detach.");
      return;
    }
    const outcome = managedSplit(splitKey, [ip]);
    if (!outcome.ok) {
      setError(outcome.error ?? "Split failed");
      return;
    }
    setSplitKey(null);
    setSplitIp("");
    refresh();
  };

  const handleExport = async () => {
    const blob = JSON.stringify(exportIdentityBundle(), null, 2);
    const name = `device-identities-${new Date().toISOString().slice(0, 10)}.json`;
    try {
      const pickerWindow = window as Window & {
        showSaveFilePicker?: (options: unknown) => Promise<{ createWritable: () => Promise<{ write: (b: string) => Promise<void>; close: () => Promise<void> }> }>;
      };
      if (typeof pickerWindow.showSaveFilePicker === "function") {
        const handle = await pickerWindow.showSaveFilePicker({
          suggestedName: name,
          types: [{ description: "Identity bundle", accept: { "application/json": [".json"] } }],
        });
        const writable = await handle.createWritable();
        await writable.write(blob);
        await writable.close();
      } else {
        throw new Error("file-system-access-unavailable");
      }
    } catch {
      // Fallback download for browsers without the File System Access API.
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([blob], { type: "application/json" }));
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
    }
    setNotice(`Exported ${entries.length} records`);
  };

  const handleImport = () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(importText);
    } catch {
      setError("Import text is not valid JSON.");
      return;
    }
    const report: ImportReport = importIdentityBundle(parsed);
    if (!report.ok) {
      setError(report.error ?? "Import rejected");
      return;
    }
    setImportText("");
    refresh();
    setNotice(
      `Imported ${report.importedRecords} records, ${report.importedAnnotations} annotations` +
        (report.skippedRecords + report.skippedAnnotations > 0
          ? ` (${report.skippedRecords + report.skippedAnnotations} skipped)`
          : ""),
    );
  };

  const handleClearAudit = () => {
    clearAuditLog();
    refresh();
  };

  const annotationLine = (key: string): string => {
    const ann = annotations[key];
    if (!ann) return "";
    const parts: string[] = [];
    if (ann.displayName) parts.push(ann.displayName);
    if (ann.deviceType) parts.push(ann.deviceType);
    return parts.join(" · ");
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onClick={() => void handleExport()}>
          Export identities
        </Button>
        {notice && <Badge variant="success">{notice}</Badge>}
      </div>

      <details className="rounded-md border border-border p-3">
        <summary className="cursor-pointer text-sm font-medium">Import bundle from JSON</summary>
        <div className="mt-2 space-y-2">
          <textarea
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            rows={5}
            placeholder='Paste an exported bundle {"version":1,"exportedAt":...,"registry":{...},"annotations":{...}}'
            className={`${inputClass} w-full font-mono`}
          />
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={handleImport}>Import</Button>
            <span className="text-xs text-muted-foreground">
              Unsupported versions and malformed entries are reported as skipped, never applied silently.
            </span>
          </div>
        </div>
      </details>

      {error && <p className="text-xs text-destructive">{error}</p>}

      {/* Registry table */}
      <div className="overflow-hidden rounded-md border border-border">
        <table className="w-full text-left text-xs">
          <thead className="bg-background text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Identity</th>
              <th className="px-3 py-2 font-medium">Alias / type</th>
              <th className="px-3 py-2 font-medium">Addresses</th>
              <th className="px-3 py-2 font-medium">Evidence</th>
              <th className="px-3 py-2 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {entries.map(([key, record]) => (
              <tr key={key} className="border-t border-border align-top">
                <td className="px-3 py-2 font-mono break-all max-w-[240px]">
                  <Badge variant={record.basis === "mac" ? "info" : "outline"} className="mb-1">
                    {record.basis.toUpperCase()} · {record.confidence}
                  </Badge>
                  <div>{key}</div>
                  <div className="text-muted-foreground">since {formatWhen(record.firstSeen)}</div>
                </td>
                <td className="px-3 py-2 max-w-[200px]">
                  {editingKey === key ? (
                    <AnnotationEditor record={record} onDone={() => setEditingKey(null)} />
                  ) : (
                    <button
                      type="button"
                      title="Edit alias/type"
                      className="text-left hover:underline"
                      onClick={() => setEditingKey(key)}
                    >
                      {annotationLine(key) || <span className="text-muted-foreground">— add —</span>}
                    </button>
                  )}
                </td>
                <td className="px-3 py-2 text-muted-foreground break-all">
                  {record.ips.join(", ")}
                </td>
                <td className="px-3 py-2 text-muted-foreground max-w-[260px]">
                  {record.evidence.slice(0, 3).map((line) => (
                    <div key={line} className="break-all">&bull; {line}</div>
                  ))}
                </td>
                <td className="px-3 py-2 text-right whitespace-nowrap">
                  <Button variant="ghost" size="sm" onClick={() => setMergeSource(key)}>Merge…</Button>
                  <Button variant="ghost" size="sm" onClick={() => { setSplitKey(key); setSplitIp(""); }}>Split</Button>
                </td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={5} className="px-3 py-6 text-center text-muted-foreground">
                  No tracked devices yet — run a scan to build the identity registry.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Merge controls */}
      <div className="rounded-md border border-border p-3 space-y-2">
        <h4 className="text-sm font-medium">Merge two identity records</h4>
        <p className="text-xs text-muted-foreground">
          Fold one record into another: the survivor keeps its identity basis and confidence,
          addresses union, earliest first-seen wins. Use it when an IP-scoped device turns out
          to belong to a MAC-known device.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground block">Merge away</span>
            <select value={mergeSource} onChange={(e) => setMergeSource(e.target.value)} className={inputClass}>
              <option value="">Select…</option>
              {entries.map(([key]) => <option key={key} value={key}>{key}</option>)}
            </select>
          </label>
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground block">Into</span>
            <select value={mergeTarget} onChange={(e) => setMergeTarget(e.target.value)} className={inputClass}>
              <option value="">Select survivor…</option>
              {entries.filter(([key]) => key !== mergeSource).map(([key]) => (
                <option key={key} value={key}>{key}</option>
              ))}
            </select>
          </label>
          <Button variant="outline" size="sm" onClick={handleMerge}>Merge</Button>
        </div>

        {splitKey && (
          <div className="flex flex-wrap items-end gap-2 border-t border-border pt-2">
            <span className="text-xs text-muted-foreground">Detach one address from {splitKey}:</span>
            <input
              value={splitIp}
              onChange={(e) => setSplitIp(e.target.value)}
              placeholder="IP to move out"
              className={inputClass}
            />
            <Button variant="outline" size="sm" onClick={handleSplit}>Split off</Button>
            <Button variant="ghost" size="sm" onClick={() => setSplitKey(null)}>Cancel</Button>
          </div>
        )}
      </div>

      {/* Audit trail */}
      <div className="rounded-md border border-border p-3">
        <div className="mb-2 flex items-center justify-between">
          <h4 className="text-sm font-medium">Change history ({log.length})</h4>
          {log.length > 0 && (
            <Button variant="ghost" size="sm" onClick={handleClearAudit}>Clear</Button>
          )}
        </div>
        {log.length === 0 ? (
          <p className="text-xs text-muted-foreground">No identity changes recorded yet.</p>
        ) : (
          <ul className="space-y-1 text-xs">
            {[...log].reverse().slice(0, 200).map((entry, i) => (
              <li key={i} className="flex items-baseline gap-2">
                <span className="shrink-0 text-muted-foreground">{formatWhen(entry.at)}</span>
                <Badge variant={entry.action === "merge" ? "info" : entry.action === "split" ? "warning" : "secondary"}>
                  {entry.action}
                </Badge>
                <span className="break-all">{entry.detail}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}