// Per-device first/last appearance table (issue #15 history view).
import type { DeviceTimeline } from "@/lib/snapshot-api";

function formatWhen(ts: number): string {
  return new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

export function DeviceTab({ timelines }: { timelines: DeviceTimeline[] }) {
  if (timelines.length === 0) {
    return (
      <p className="py-6 text-center text-sm text-muted-foreground">
        No device history yet — run at least one scan to start tracking appearances.
      </p>
    );
  }
  return (
    <div className="overflow-hidden rounded-md border border-border">
      <table className="w-full text-left text-xs">
        <thead className="bg-background text-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">Device</th>
            <th className="px-3 py-2 font-medium">First seen</th>
            <th className="px-3 py-2 font-medium">Last seen</th>
            <th className="px-3 py-2 font-medium text-right">Scans</th>
          </tr>
        </thead>
        <tbody>
          {timelines.map((t) => (
            <tr key={t.ip} className="border-t border-border">
              <td className="px-3 py-2 font-mono">{t.ip}</td>
              <td className="px-3 py-2 text-muted-foreground">{formatWhen(t.firstSeen)}</td>
              <td className="px-3 py-2 text-muted-foreground">{formatWhen(t.lastSeen)}</td>
              <td className="px-3 py-2 text-right">{t.appearances}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
