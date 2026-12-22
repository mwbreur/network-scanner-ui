// In-app toast surface (issue #171): fallback notification channel when the
// desktop notifier is unavailable (browser demo, denied permission).

import { useEffect, useState } from "react";
import { toastStore, type Toast } from "@/lib/notifications";

const SEV_CLASS: Record<Toast["severity"], string> = {
  info: "border-border",
  warning: "border-amber-500/40 text-amber-300",
  critical: "border-red-500/40 text-red-300",
};

export function ToastStack() {
  const [toasts, setToasts] = useState<Toast[]>(toastStore.get());
  useEffect(() => toastStore.subscribe(setToasts), []);
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-[60] flex w-80 flex-col gap-2" role="status" aria-label="Notifications">
      {toasts.map((t) => (
        <div key={t.id} className={`rounded-md border bg-card px-3 py-2 text-xs shadow-lg ${SEV_CLASS[t.severity]}`}>
          <div className="flex items-start gap-2">
            <div className="min-w-0 flex-1">
              <p className="font-medium">{t.title}</p>
              <p className="mt-0.5 break-words text-muted-foreground">{t.body}</p>
            </div>
            <button
              className="shrink-0 text-muted-foreground hover:text-foreground"
              onClick={() => toastStore.dismiss(t.id)}
              aria-label="Dismiss notification"
            >✕</button>
          </div>
        </div>
      ))}
    </div>
  );
}