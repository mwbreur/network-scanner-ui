// Notification delivery (issue #171): desktop notification via the Tauri
// notifier plugin when running in the app, otherwise an in-app toast. Both
// paths are funnelled through one async entry point so callers never branch.

import { isTauri } from "./backend";

export interface Toast {
  id: string;
  title: string;
  body: string;
  severity: "info" | "warning" | "critical";
}

let nextId = 1;

/** Tiny observable toast store — pure and testable (no DOM required). */
export function createToastStore(maxToasts = 4) {
  let toasts: Toast[] = [];
  const listeners = new Set<(t: Toast[]) => void>();
  return {
    get(): Toast[] { return [...toasts]; },
    push(title: string, body: string, severity: Toast["severity"] = "info"): Toast {
      const toast: Toast = { id: `toast-${nextId++}`, title, body, severity };
      toasts = [...toasts, toast].slice(-maxToasts);
      for (const fn of listeners) fn([...toasts]);
      return toast;
    },
    dismiss(id: string): void {
      toasts = toasts.filter(t => t.id !== id);
      for (const fn of listeners) fn([...toasts]);
    },
    clear(): void {
      toasts = [];
      for (const fn of listeners) fn([]);
    },
    subscribe(fn: (t: Toast[]) => void): () => void {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
  };
}

export const toastStore = createToastStore();

/** True when the Tauri notifier plugin is reachable in this runtime. */
export function desktopNotifierAvailable(): boolean {
  return isTauri;
}

/**
 * Send one notification: desktop via Tauri when available, toast otherwise.
 * Any failure in the desktop path (permission denied, plugin error) falls back
 * to the toast so alerts are never silently dropped.
 */
export async function sendNotification(title: string, body: string, severity: Toast["severity"] = "info"): Promise<"desktop" | "toast"> {
  if (isTauri) {
    try {
      const { isPermissionGranted, requestPermission, sendNotification } = await import("@tauri-apps/plugin-notification");
      let granted = await isPermissionGranted();
      if (!granted) granted = (await requestPermission()) === "granted";
      if (granted) {
        sendNotification({ title, body });
        return "desktop";
      }
    } catch {
      // plugin missing/blocked — fall through to toast.
    }
  }
  toastStore.push(title, body, severity);
  return "toast";
}