// Monitoring alert state container (issue #11). Owns rules + timeline,
// persistence, acknowledge/clear actions and opt-in desktop notifications so
// App.tsx stays focused on the scan lifecycle.

import { useCallback, useRef, useState } from "react";
import {
  evaluateScan,
  acknowledgeAlerts,
  pruneAlertState,
  loadAlertRules,
  saveAlertRules,
  loadAlertState,
  saveAlertState,
  type AlertEvent,
  type AlertRules,
  type AlertState,
} from "@/lib/alerts";
import type { HostInfo } from "@/types";

export function useAlerts() {
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [alertRules, setAlertRules] = useState<AlertRules>(() => loadAlertRules());
  const [alertState, setAlertState] = useState<AlertState>(() => loadAlertState());
  // Refs so the scan completion handler always sees fresh rules/state without
  // re-creating the callback (and without stale-closure surprises).
  const rulesRef = useRef(alertRules);
  rulesRef.current = alertRules;
  const stateRef = useRef(alertState);
  stateRef.current = alertState;

  const updateRules = useCallback((rules: AlertRules) => {
    setAlertRules(rules);
    saveAlertRules(rules);
  }, []);

  const acknowledge = useCallback((id?: string) => {
    setAlertState(prev => {
      const next = acknowledgeAlerts(prev, id);
      saveAlertState(next);
      return next;
    });
  }, []);

  // Clear keeps miss counts + cooldown memory; only empties the visible timeline.
  const clear = useCallback(() => {
    setAlertState(prev => {
      const next: AlertState = { ...prev, events: [] };
      saveAlertState(next);
      return next;
    });
  }, []);

  const notify = useCallback((events: AlertEvent[]) => {
    if (!rulesRef.current.notifications) return;
    if (typeof Notification === "undefined" || Notification.permission !== "granted") return;
    for (const ev of events) {
      try { new Notification(`Network scan: ${ev.kind.replace("-", " ")}`, { body: ev.message, tag: ev.id }); } catch { /* optional */ }
    }
  }, []);

  /** Evaluate one completed scan; fire notifications for fresh alerts. */
  const evaluate = useCallback(
    (baseline: Record<string, HostInfo>, hosts: Record<string, HostInfo>, cancelled: boolean) => {
      const evaluated = evaluateScan(stateRef.current, baseline, hosts, { cancelled }, rulesRef.current);
      const pruned = pruneAlertState(evaluated.state);
      setAlertState(pruned);
      saveAlertState(pruned);
      notify(evaluated.newAlerts);
    },
    [notify],
  );

  return {
    alertsOpen, setAlertsOpen,
    alertRules, updateRules,
    alertState, acknowledge, clear,
    evaluate,
    unackedCount: alertState.events.filter(e => !e.acked).length,
  };
}
