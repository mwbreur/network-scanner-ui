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
import {
  evaluateRules,
  buildTargets,
  loadRulesConfig,
  saveRulesConfig,
  loadDeliveryLog,
  saveDeliveryLog,
  recordAttempt,
  retryableDeliveries,
  buildWebhookPayload,
  maskWebhookUrl,
  type RulesConfig,
  type DeliveryRecord,
  type AlertRule,
  type RuleFiring,
} from "@/lib/alert-rules";
import { sendNotification } from "@/lib/notifications";
import { notifyWebhook } from "@/lib/backend";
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
  // Issue #171: configurable rule engine + delivery history state.
  const [ruleConfig, setRuleConfigState] = useState<RulesConfig>(() => loadRulesConfig());
  const [deliveries, setDeliveries] = useState<DeliveryRecord[]>(() => loadDeliveryLog());
  const ruleConfigRef = useRef(ruleConfig);
  ruleConfigRef.current = ruleConfig;
  // Cooldown memory for the rule engine (in-memory; cooldowns are advisory).
  const lastFiredRef = useRef<Record<string, number>>({});

  const updateRuleConfig = useCallback((cfg: RulesConfig) => {
    setRuleConfigState(cfg);
    saveRulesConfig(cfg);
  }, []);

  const dispatchFiring = useCallback(async (firing: RuleFiring) => {
    const severity = firing.severity === "critical" ? "critical" : firing.severity === "warning" ? "warning" : "info";
    // Desktop notifier when available, in-app toast otherwise (#171).
    const channel = await sendNotification(`Network scan alert (${firing.severity})`, firing.message, severity);
    setDeliveries((prev) => {
      const next = recordAttempt(prev, firing, channel, `app://scan/${firing.ip}`, { ok: true }, Date.now());
      saveDeliveryLog(next);
      return next;
    });
    // Issue #171 webhook channel: generic JSON POST when the user configured a
    // URL. Failures land in the delivery history (redacted target, retryable).
    const ch = ruleConfigRef.current.channels;
    if (ch.webhookEnabled && ch.webhookUrl) {
      let ok = false;
      let error: string | undefined;
      try {
        const r = await notifyWebhook(ch.webhookUrl, buildWebhookPayload(firing));
        ok = r.ok;
        if (!ok) error = `webhook returned HTTP ${r.status}`;
      } catch (e) {
        error = e instanceof Error ? e.message : "webhook delivery failed";
      }
      setDeliveries((prev) => {
        const next = recordAttempt(prev, firing, "webhook", maskWebhookUrl(ch.webhookUrl), { ok, error }, Date.now());
        saveDeliveryLog(next);
        return next;
      });
    }
  }, []);

  /** Test-notification action (issue #171): fire one synthetic delivery per rule. */
  const testRule = useCallback(async (rule: AlertRule) => {
    const target = {
      ip: "10.0.0.99",
      tags: rule.tag !== undefined ? [rule.tag] : [],
      openPorts: rule.port !== undefined ? [rule.port] : [443],
      services: rule.service !== undefined ? { [String(rule.port ?? 80)]: `${rule.service} test banner` } : {},
      tlsDaysRemaining: rule.tlsDaysWithin !== undefined ? Math.min(rule.tlsDaysWithin, 3) : null,
      missedScans: rule.missThreshold ?? 0,
    };
    const { firings } = evaluateRules([rule], ruleConfigRef.current.quietHours, [target], {
      nowMs: Date.now(),
      localHour: new Date().getHours(),
      lastFired: {},
    });
    if (firings.length === 0) {
      await sendNotification("Alert test suppressed", `Rule "${rule.name}" matched nothing or is in quiet hours — enable it / adjust constraints and retry.`, "info");
      return;
    }
    for (const f of firings) await dispatchFiring(f);
  }, [dispatchFiring]);

  /** Independent webhook-channel test (#171: each channel tested separately).
   * Fixed dedup key so repeated tests update one history record, never spam. */
  const testWebhook = useCallback(async () => {
    const ch = ruleConfigRef.current.channels;
    if (!ch.webhookEnabled || !ch.webhookUrl) {
      await sendNotification("Alert test suppressed", "No webhook configured — set a URL and enable the channel first.", "info");
      return;
    }
    const firing: RuleFiring = {
      key: "test|scope|10.0.0.99",
      ruleId: "test",
      severity: "info",
      ip: "10.0.0.99",
      kind: "scope",
      message: "Test notification — network-scanner-ui webhook channel check",
      timestamp: Date.now(),
    };
    let ok = false;
    let error: string | undefined;
    try {
      const r = await notifyWebhook(ch.webhookUrl, buildWebhookPayload(firing));
      ok = r.ok;
      if (!ok) error = `webhook returned HTTP ${r.status}`;
    } catch (e) {
      error = e instanceof Error ? e.message : "webhook delivery failed";
    }
    setDeliveries((prev) => {
      const next = recordAttempt(prev, firing, "webhook", maskWebhookUrl(ch.webhookUrl), { ok, error }, Date.now());
      saveDeliveryLog(next);
      return next;
    });
  }, []);
  /** Retry a failed/retrying delivery without spamming: dedup key updates the same record. */
  const retryDelivery = useCallback(async (record: DeliveryRecord) => {
    const firing: RuleFiring = {
      key: record.firingKey,
      ruleId: record.firingKey.split("|")[0] ?? "",
      severity: "warning",
      ip: record.target.replace("app://scan/", ""),
      kind: "scope",
      message: `Retry of delivery ${record.firingKey}`,
      timestamp: Date.now(),
    };
    await dispatchFiring(firing);
  }, [dispatchFiring]);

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
      // Issue #171 rule engine: evaluate on completed scans only (cancelled
      // scans must never drive miss-based rules).
      if (!cancelled) {
        const cfg = ruleConfigRef.current;
        const nowMs = Date.now();
        const targets = buildTargets(hosts, pruned.missCounts);
        const { firings } = evaluateRules(cfg.rules, cfg.quietHours, targets, {
          nowMs,
          localHour: new Date(nowMs).getHours(),
          lastFired: lastFiredRef.current,
        });
        for (const f of firings) {
          lastFiredRef.current[f.key] = nowMs;
          void dispatchFiring(f);
        }
      }
    },
    [notify, dispatchFiring],
  );

  return {
    alertsOpen, setAlertsOpen,
    alertRules, updateRules,
    alertState,
    acknowledge, clear,
    evaluate,
    unackedCount: alertState.events.filter(e => !e.acked).length,
    ruleConfig, updateRuleConfig,
    deliveries, retryable: retryableDeliveries(deliveries),
    testRule, testWebhook, retryDelivery,
  };
}
