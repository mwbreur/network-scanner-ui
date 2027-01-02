// Monitoring alert state container (issue #11). Owns rules + timeline,
// persistence, acknowledge/clear actions and opt-in desktop notifications so
// App.tsx stays focused on the scan lifecycle.

import { useCallback, useEffect, useRef, useState } from "react";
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
  retryDeliveryChannel,
  createSerialQueue,
  webhookConfigured,
  webhookDisplayTarget,
  webhookHostOf,
  type RulesConfig,
  type ChannelConfig,
  type DeliveryRecord,
  type AlertRule,
  type RuleFiring,
} from "@/lib/alert-rules";
import { sendNotification, toastStore } from "@/lib/notifications";
import { isTauri, notifyWebhook, notifyWebhookStored, saveWebhookUrlSecret } from "@/lib/backend";
import type { HostInfo } from "@/types";

// Issue #215: every webhook credential-store write (legacy migration, user
// save, user clear) goes through one FIFO queue, so a slow migration write
// can never land after — and overwrite — a newer user save/clear. Module
// scope so it is shared even if the hook remounts.
const enqueueWebhookSecretWrite = createSerialQueue();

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

  // Issue #209 migration: a webhook URL saved by an older version sits in
  // local storage in plaintext. On desktop, move it into the OS credential
  // store once, then persist only the reference flag + display host (which
  // also rewrites local storage without the secret). If the store is
  // unavailable, keep the existing fallback untouched — webhooks keep
  // working, and the panel says where the URL lives.
  const webhookMigrationTriedRef = useRef(false);
  useEffect(() => {
    if (webhookMigrationTriedRef.current || !isTauri) return;
    webhookMigrationTriedRef.current = true;
    const ch = ruleConfigRef.current.channels;
    const legacyUrl = ch.webhookUrl;
    if (!legacyUrl || ch.webhookUrlInKeyring) return;
    void enqueueWebhookSecretWrite(() => saveWebhookUrlSecret(legacyUrl))
      .then(() => {
        const current = ruleConfigRef.current;
        // Only rewrite if the user hasn't changed the URL meanwhile.
        if (current.channels.webhookUrl !== legacyUrl) return;
        updateRuleConfig({
          ...current,
          channels: {
            webhookEnabled: current.channels.webhookEnabled,
            webhookUrl: undefined,
            webhookUrlInKeyring: true,
            webhookHost: webhookHostOf(legacyUrl),
          },
        });
      })
      .catch(() => {
        // Credential store unavailable: deliberate local-storage fallback.
      });
  }, [updateRuleConfig]);

  /** Save/clear the webhook URL (#209). Desktop: OS credential store, with
   * only the reference kept in config. If the store rejects (unavailable,
   * invalid URL) or this is the browser demo, fall back to the previous
   * local-storage behaviour so a configured webhook is never silently lost.
   * Returns where the URL ended up, for the panel's status note. */
  const setWebhookUrl = useCallback(async (url: string | null): Promise<"keyring" | "local" | "cleared"> => {
    if (url === null) {
      if (isTauri) {
        try { await enqueueWebhookSecretWrite(() => saveWebhookUrlSecret(null)); } catch { /* nothing stored / store gone: clearing config still applies */ }
      }
      // Read the config after the queued write settles, not before, so edits
      // made while waiting in the queue are not overwritten.
      updateRuleConfig({ ...ruleConfigRef.current, channels: { webhookEnabled: false, webhookUrl: undefined, webhookUrlInKeyring: undefined, webhookHost: undefined } });
      return "cleared";
    }
    if (isTauri) {
      try {
        await enqueueWebhookSecretWrite(() => saveWebhookUrlSecret(url));
        const latest = ruleConfigRef.current;
        updateRuleConfig({
          ...latest,
          channels: {
            webhookEnabled: latest.channels.webhookEnabled,
            webhookUrl: undefined,
            webhookUrlInKeyring: true,
            webhookHost: webhookHostOf(url),
          },
        });
        return "keyring";
      } catch {
        // fall through to local-storage fallback below
      }
    }
    const latest = ruleConfigRef.current;
    updateRuleConfig({
      ...latest,
      channels: { webhookEnabled: latest.channels.webhookEnabled, webhookUrl: url, webhookUrlInKeyring: undefined, webhookHost: undefined },
    });
    return "local";
  }, [updateRuleConfig]);

  /** App channel only: desktop notifier when available, in-app toast
   * otherwise (#171). Records the attempt under the channel actually used. */
  const deliverApp = useCallback(async (firing: RuleFiring): Promise<"desktop" | "toast"> => {
    const severity = firing.severity === "critical" ? "critical" : firing.severity === "warning" ? "warning" : "info";
    const channel = await sendNotification(`Network scan alert (${firing.severity})`, firing.message, severity);
    setDeliveries((prev) => {
      const next = recordAttempt(prev, firing, channel, `app://scan/${firing.ip}`, { ok: true }, Date.now());
      saveDeliveryLog(next);
      return next;
    });
    return channel;
  }, []);

  /** Webhook channel only (#171): generic JSON POST to the configured URL.
   * Failures land in the delivery history (redacted target, retryable).
   * The caller decides whether the channel is enabled/configured. */
  const deliverWebhook = useCallback(async (firing: RuleFiring, ch: ChannelConfig): Promise<{ ok: boolean; error?: string }> => {
    let ok = false;
    let error: string | undefined;
    try {
      const r = ch.webhookUrlInKeyring
        ? await notifyWebhookStored(buildWebhookPayload(firing))
        : await notifyWebhook(ch.webhookUrl ?? "", buildWebhookPayload(firing));
      ok = r.ok;
      if (!ok) error = `webhook returned HTTP ${r.status}`;
    } catch (e) {
      error = e instanceof Error ? e.message : "webhook delivery failed";
    }
    setDeliveries((prev) => {
      const next = recordAttempt(prev, firing, "webhook", webhookDisplayTarget(ch), { ok, error }, Date.now());
      saveDeliveryLog(next);
      return next;
    });
    return { ok, error };
  }, []);

  const dispatchFiring = useCallback(async (firing: RuleFiring) => {
    await deliverApp(firing);
    const ch = ruleConfigRef.current.channels;
    if (ch.webhookEnabled && webhookConfigured(ch)) {
      await deliverWebhook(firing, ch);
    }
  }, [deliverApp, deliverWebhook]);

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
    if (!ch.webhookEnabled || !webhookConfigured(ch)) {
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
    await deliverWebhook(firing, ch);
  }, [deliverWebhook]);

  /** Retry a failed/retrying delivery on its own channel only (issue #214):
   * a webhook retry never re-sends the app notification and vice versa. The
   * firing key is preserved, so the same history record is updated. If the
   * webhook was removed/disabled since the failure, nothing is sent and the
   * user is told why instead of another channel firing silently. */
  const retryDelivery = useCallback(async (record: DeliveryRecord) => {
    const ch = ruleConfigRef.current.channels;
    const outcome = await retryDeliveryChannel(record, ch, {
      // Raw senders: retryDeliveryChannel routes to exactly one of them, and
      // the outcome is recorded here once, for the selected channel only.
      sendApp: async (firing) => {
        const severity = firing.severity === "critical" ? "critical" : firing.severity === "warning" ? "warning" : "info";
        return sendNotification(`Network scan alert (${firing.severity})`, firing.message, severity);
      },
      sendWebhook: async (firing) => {
        try {
          const r = ch.webhookUrlInKeyring
            ? await notifyWebhookStored(buildWebhookPayload(firing))
            : await notifyWebhook(ch.webhookUrl ?? "", buildWebhookPayload(firing));
          return r.ok ? { ok: true } : { ok: false, error: `webhook returned HTTP ${r.status}` };
        } catch (e) {
          return { ok: false, error: e instanceof Error ? e.message : "webhook delivery failed" };
        }
      },
    }, Date.now());
    if (outcome.kind === "not-retryable") {
      toastStore.push("Retry not possible", `This delivery cannot be retried: ${outcome.reason}.`, "warning");
      return outcome;
    }
    setDeliveries((prev) => {
      const next = outcome.kind === "app"
        ? recordAttempt(prev, outcome.firing, outcome.channel, `app://scan/${outcome.firing.ip}`, { ok: true }, Date.now())
        : recordAttempt(prev, outcome.firing, "webhook", webhookDisplayTarget(ch), { ok: outcome.ok, error: outcome.error }, Date.now());
      saveDeliveryLog(next);
      return next;
    });
    return outcome;
  }, []);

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
    testRule, testWebhook, retryDelivery, setWebhookUrl,
  };
}
