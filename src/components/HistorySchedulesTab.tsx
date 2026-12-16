// Local opt-in schedule CRUD tab (issue #15).
import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { computeNextRun, type Schedule } from "@/lib/snapshot-api";
import { loadScheduleLastRuns } from "@/hooks/useScheduleRunner";

function formatWhen(ts: number): string {
  return new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}


const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export function ScheduleTab({ schedules, onChange }: { schedules: Schedule[]; onChange: (next: Schedule[]) => void }) {
  const [name, setName] = useState("");
  const [frequency, setFrequency] = useState<Schedule["frequency"]>("daily");
  const [time, setTime] = useState("03:00");
  const [weekday, setWeekday] = useState(1);
  const [editingId, setEditingId] = useState<string | null>(null);

  const submit = () => {
    if (!/^([01]?\d|2[0-3]):[0-5]\d$/.test(time)) return;
    const entry: Schedule = {
      id: editingId ?? `sched-${Date.now()}`,
      name: name.trim() || (frequency === "daily" ? "Daily scan" : "Weekly scan"),
      frequency,
      time,
      weekday: frequency === "weekly" ? weekday : undefined,
      paused: editingId ? schedules.find((s) => s.id === editingId)?.paused ?? false : false,
    };
    const next = editingId
      ? schedules.map((s) => (s.id === editingId ? entry : s))
      : [...schedules, entry];
    onChange(next);
    setName(""); setFrequency("daily"); setTime("03:00"); setWeekday(1); setEditingId(null);
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1 text-muted-foreground">
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Office nightly"
            className="rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground" />
        </label>
        <label className="flex flex-col gap-1 text-muted-foreground">
          Frequency
          <select value={frequency} onChange={(e) => setFrequency(e.target.value as Schedule["frequency"])}
            className="rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground">
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </select>
        </label>
        <label className="flex flex-col gap-1 text-muted-foreground">
          Time
          <input type="time" value={time} onChange={(e) => setTime(e.target.value)}
            className="rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground" />
        </label>
        {frequency === "weekly" && (
          <label className="flex flex-col gap-1 text-muted-foreground">
            Day
            <select value={weekday} onChange={(e) => setWeekday(Number(e.target.value))}
              className="rounded border border-border bg-background px-2 py-1.5 text-xs text-foreground">
              {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
            </select>
          </label>
        )}
        <Button variant="outline" size="sm" onClick={submit}>
          {editingId ? "Save changes" : "Add schedule"}
        </Button>
      </div>

      {schedules.length === 0 ? (
        <p className="py-4 text-center text-muted-foreground">
          No schedules yet. They are local and opt-in — while the app is open, a due
          schedule triggers one scan; missed runs never burst into catch-ups.
        </p>
      ) : (
        <ul className="space-y-1.5">
          {schedules.map((s) => {
            const next = computeNextRun(s, Date.now());
            const lastRuns = loadScheduleLastRuns();
            return (
              <li key={s.id} className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2">
                <div className="min-w-0 text-xs">
                  <div className="font-medium">{s.name} <span className="text-muted-foreground">· {s.frequency} at {s.time}{s.weekday !== undefined ? ` (${WEEKDAYS[s.weekday]})` : ""}</span></div>
                  <div className="text-muted-foreground">
                    {s.paused ? "Paused" : next ? `Next run ${formatWhen(next)}` : "—"}
                    {lastRuns[s.id] !== undefined ? ` · Last run ${formatWhen(lastRuns[s.id])}` : ""}
                  </div>
                </div>
                <div className="flex shrink-0 gap-1">
                  <Button variant="ghost" size="sm" onClick={() => onChange(schedules.map((x) => x.id === s.id ? { ...x, paused: !x.paused } : x))}>
                    {s.paused ? "Resume" : "Pause"}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => { setEditingId(s.id); setName(s.name); setFrequency(s.frequency); setTime(s.time); setWeekday(s.weekday ?? 1); }}>
                    Edit
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => onChange(schedules.filter((x) => x.id !== s.id))}>
                    Delete
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
