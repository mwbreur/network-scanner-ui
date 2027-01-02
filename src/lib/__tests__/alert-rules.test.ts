// Regression tests for the configurable alert rule engine + delivery history
// (issue #171). Runs under the built-in Node test runner: npm run test

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  matchesSubnet,
  inQuietHours,
  ruleMatches,
  evaluateRules,
  buildTargets,
  dedupKey,
  redactSecret,
  maskWebhookUrl,
  webhookHostOf,
  webhookDisplayTarget,
  webhookConfigured,
  sanitizeChannels,
  saveRulesConfig,
  loadRulesConfig,
  buildWebhookPayload,
  recordAttempt,
  retryableDeliveries,
  retryDeliveryChannel,
  createSerialQueue,
  MAX_DELIVERY_ATTEMPTS,
  DEFAULT_RULES,
  type AlertRule,
  type AlertTarget,
  type DeliveryRecord,
} from "../alert-rules";

function target(overrides: Partial<AlertTarget> = {}): AlertTarget {
  return {
    ip: "192.168.1.57",
    tags: ["printer"],
    openPorts: [22, 443],
    services: { "22": "OpenSSH 9.2", "443": "nginx" },
    tlsDaysRemaining: 10,
    missedScans: 0,
    ...overrides,
  };
}

test("subnet matching respects segment boundaries", () => {
  assert.ok(matchesSubnet("192.168.1.57", "192.168.1"));
  assert.ok(matchesSubnet("192.168.1", "192.168.1"));
  assert.ok(!matchesSubnet("192.168.10.5", "192.168.1"));
  assert.ok(!matchesSubnet("10.0.0.1", "192.168.1"));
});

test("quiet hours wrap midnight correctly", () => {
  const cfg = { enabled: true, startHour: 22, endHour: 7 };
  assert.ok(inQuietHours(cfg, 23));
  assert.ok(inQuietHours(cfg, 6));
  assert.ok(!inQuietHours(cfg, 12));
  assert.ok(!inQuietHours({ ...cfg, enabled: false }, 23));
  // same start/end = window disabled
  assert.ok(!inQuietHours({ enabled: true, startHour: 8, endHour: 8 }, 8));
});

test("rule constraints all must hold", () => {
  const base: AlertRule = { id: "r", name: "r", enabled: true, severity: "warning", respectQuietHours: false, cooldownMs: 0 };
  assert.ok(ruleMatches(base, target())); // no constraints → matches
  assert.ok(ruleMatches({ ...base, port: 443 }, target()));
  assert.ok(!ruleMatches({ ...base, port: 80 }, target()));
  assert.ok(ruleMatches({ ...base, tag: "printer" }, target()));
  assert.ok(!ruleMatches({ ...base, tag: "server" }, target()));
  assert.ok(ruleMatches({ ...base, service: "openssh" }, target()));
  assert.ok(!ruleMatches({ ...base, service: "mysql" }, target()));
  assert.ok(ruleMatches({ ...base, subnet: "192.168.1" }, target()));
  assert.ok(!ruleMatches({ ...base, subnet: "10.0.0" }, target()));
});

test("evaluateRules fires, dedups by cooldown, sorts deterministically", () => {
  const rule: AlertRule = { id: "tls", name: "tls", enabled: true, severity: "warning", tlsDaysWithin: 14, respectQuietHours: false, cooldownMs: 3600000 };
  const opts = { nowMs: 1_000_000, localHour: 12, lastFired: {} as Record<string, number> };
  const first = evaluateRules([rule], { enabled: false, startHour: 0, endHour: 0 }, [target({ ip: "192.168.1.9" }), target({ ip: "192.168.1.2" })], opts);
  assert.equal(first.firings.length, 2);
  // deterministic order: sorted by key (ip ascending)
  assert.equal(first.firings[0].ip, "192.168.1.2");
  const lastFired: Record<string, number> = {};
  for (const f of first.firings) lastFired[f.key] = opts.nowMs;
  const second = evaluateRules([rule], { enabled: false, startHour: 0, endHour: 0 }, [target({ ip: "192.168.1.2" })], { ...opts, lastFired });
  assert.equal(second.firings.length, 0);
  assert.equal(second.suppressed, 1);
});

test("quiet hours suppress rules that opt in", () => {
  const rule: AlertRule = { id: "miss", name: "miss", enabled: true, severity: "critical", missThreshold: 2, respectQuietHours: true, cooldownMs: 0 };
  const res = evaluateRules([rule], { enabled: true, startHour: 22, endHour: 7 }, [target({ missedScans: 3 })], { nowMs: 5, localHour: 23, lastFired: {} });
  assert.equal(res.firings.length, 0);
  assert.equal(res.suppressed, 1);
});

test("missed-scans rule only fires at/above threshold", () => {
  const rule: AlertRule = { id: "m", name: "m", enabled: true, severity: "warning", missThreshold: 2, respectQuietHours: false, cooldownMs: 0 };
  assert.equal(evaluateRules([rule], { enabled: false, startHour: 0, endHour: 0 }, [target({ missedScans: 1 })], { nowMs: 1, localHour: 0, lastFired: {} }).firings.length, 0);
  assert.equal(evaluateRules([rule], { enabled: false, startHour: 0, endHour: 0 }, [target({ missedScans: 2 })], { nowMs: 1, localHour: 0, lastFired: {} }).firings.length, 1);
});

test("buildTargets is deterministic and reads tls/miss counts", () => {
  const hosts: Record<string, import("../../types").HostInfo> = {
    "192.168.1.7": { open_ports: [80], services: { "80": "lighttpd" }, tls: { subject: "x", not_before: 0, not_after: 1, days_remaining: 5 } },
    "192.168.1.3": { open_ports: [], services: {} },
  };
  const targets = buildTargets(hosts, { "192.168.1.3": 4 });
  assert.deepEqual(targets.map((t) => t.ip), ["192.168.1.3", "192.168.1.7"]);
  assert.equal(targets[0].missedScans, 4);
  assert.equal(targets[1].tlsDaysRemaining, 5);
});

test("dedupKey is stable", () => {
  assert.equal(dedupKey("r", "tls-expiry", "1.2.3.4", 10), "r|tls-expiry|1.2.3.4|10");
  assert.equal(dedupKey("r", "missed-scans", "1.2.3.4"), "r|missed-scans|1.2.3.4");
});

test("redactSecret masks query tokens and userinfo passwords", () => {
  assert.equal(redactSecret("https://h/x?token=abc&y=1"), "https://h/x?token=***&y=1");
  const out = redactSecret("https://user:s3cret@hooks.example.com/x");
  assert.ok(!out.includes("s3cret"));
  assert.ok(out.includes("***"));
});

test("delivery attempts update one record; failures escalate to failed at cap", () => {
  let log: DeliveryRecord[] = [];
  const firing = { key: dedupKey("r", "missed-scans", "1.2.3.4") };
  log = recordAttempt(log, firing, "toast", "app://scan/1.2.3.4", { ok: false, error: "boom" }, 100);
  assert.equal(log[0].status, "retrying");
  assert.equal(log[0].attempts, 1);
  log = recordAttempt(log, firing, "toast", "app://scan/1.2.3.4", { ok: false, error: "boom" }, 200);
  assert.equal(log.length, 1); // dedup — no duplicate rows
  assert.equal(log[0].attempts, 2);
  log = recordAttempt(log, firing, "toast", "app://scan/1.2.3.4", { ok: false, error: "boom" }, 300);
  assert.equal(log[0].status, "failed");
  assert.deepEqual(retryableDeliveries(log), []);
  log = recordAttempt(log, firing, "desktop", "app://scan/1.2.3.4", { ok: true }, 400);
  assert.equal(log.length, 2); // different channel = separate record
  assert.equal(log[0].status, "delivered");
});

test("recordAttempt redacts secrets in targets and errors", () => {
  const log = recordAttempt([], { key: "k" }, "webhook", "https://h/x?token=leak", { ok: false, error: "auth=leak2 failed" }, 1);
  assert.ok(!log[0].target.includes("leak"));
  assert.ok(!log[0].error!.includes("leak2"));
});

test("defaults are sane", () => {
  assert.ok(DEFAULT_RULES.length > 0);
  for (const r of DEFAULT_RULES) assert.ok(r.cooldownMs > 0);
});

test("maskWebhookUrl keeps host/path but hides secret query values (#171)", () => {
  const masked = maskWebhookUrl("https://hooks.example.com/abc?token=supersecret&x=1");
  assert.ok(masked.includes("hooks.example.com/abc"));
  assert.ok(!masked.includes("supersecret"));
  assert.equal(maskWebhookUrl(undefined), "—");
  assert.ok(!maskWebhookUrl("not a url secret=leak").includes("leak"));
});

test("buildWebhookPayload is deterministic and carries no secrets (#171)", () => {
  const firing = { key: "r|tls-expiry|1.2.3.4|3", ruleId: "r", severity: "warning" as const, ip: "1.2.3.4", kind: "tls-expiry" as const, message: "cert soon", timestamp: 1_700_000_000_000 };
  const p1 = buildWebhookPayload(firing);
  const p2 = buildWebhookPayload(firing);
  assert.deepEqual(p1, p2);
  assert.equal(p1.source, "network-scanner-ui");
  assert.equal(p1.timestamp, new Date(1_700_000_000_000).toISOString());
});
test("maskWebhookUrl truncates secret-bearing paths (#209)", () => {
  const secretPath = "https://hooks.example.com/api/webhooks/123456/" + "s3cr3t-path-value";
  const masked = maskWebhookUrl(secretPath);
  assert.ok(masked.includes("hooks.example.com/api"));
  assert.ok(!masked.includes("s3cr3t-path-value"));
  assert.ok(!masked.includes("123456"));
});

test("keyring-stored webhook counts as configured and enabled survives load (#209)", () => {
  const ch = sanitizeChannels({
    webhookEnabled: true,
    webhookUrlInKeyring: true,
    webhookHost: "https://hooks.example.com",
  });
  assert.equal(ch.webhookEnabled, true);
  assert.equal(ch.webhookUrl, undefined);
  assert.ok(webhookConfigured(ch));
  assert.equal(webhookDisplayTarget(ch), "https://hooks.example.com");
});

test("sanitizeChannels drops plaintext URL next to the keyring flag (#209)", () => {
  const ch = sanitizeChannels({
    webhookEnabled: true,
    webhookUrl: "https://hooks.example.com/legacy-secret",
    webhookUrlInKeyring: true,
    webhookHost: "https://hooks.example.com",
  });
  assert.equal(ch.webhookUrl, undefined);
  assert.equal(ch.webhookEnabled, true);
});

test("saveRulesConfig never persists a plaintext URL when keyring-stored (#209)", () => {
  const store = new Map<string, string>();
  (globalThis as { window?: unknown }).window = {
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => { store.set(k, v); },
    },
  };
  try {
    saveRulesConfig({
      rules: DEFAULT_RULES,
      quietHours: { enabled: false, startHour: 22, endHour: 7 },
      channels: {
        webhookEnabled: true,
        webhookUrl: "https://hooks.example.com/should-not-persist",
        webhookUrlInKeyring: true,
        webhookHost: "https://hooks.example.com",
      },
    });
    const raw = [...store.values()].join("\n");
    assert.ok(!raw.includes("should-not-persist"));
    const loaded = loadRulesConfig();
    assert.equal(loaded.channels.webhookEnabled, true);
    assert.equal(loaded.channels.webhookUrl, undefined);
    assert.equal(loaded.channels.webhookHost, "https://hooks.example.com");
  } finally {
    delete (globalThis as { window?: unknown }).window;
  }
});

test("webhookHostOf returns origin only (#209)", () => {
  assert.equal(webhookHostOf("https://hooks.example.com:8443/a/b?x=1"), "https://hooks.example.com:8443");
  assert.equal(webhookHostOf(undefined), undefined);
  assert.equal(webhookHostOf("not a url"), undefined);
});

// ---- issue #214: retry only the selected channel ----

function deliveryRecord(overrides: Partial<DeliveryRecord> = {}): DeliveryRecord {
  return {
    id: "dl-r|missed-scans|1.2.3.4-webhook",
    firingKey: "r|missed-scans|1.2.3.4",
    channel: "webhook",
    target: "https://hooks.example.com/api",
    status: "retrying",
    attempts: 1,
    lastAttemptAt: 100,
    error: "webhook returned HTTP 500",
    ...overrides,
  };
}

test("webhook retry sends only the webhook, never the app notification (#214)", async () => {
  const calls: string[] = [];
  const outcome = await retryDeliveryChannel(
    deliveryRecord(),
    { webhookEnabled: true, webhookUrlInKeyring: true, webhookHost: "https://hooks.example.com" },
    {
      sendApp: async () => { calls.push("app"); return "toast"; },
      sendWebhook: async (firing) => { calls.push(`webhook:${firing.key}:${firing.ip}`); return { ok: true }; },
    },
    5000,
  );
  assert.deepEqual(calls, ["webhook:r|missed-scans|1.2.3.4:1.2.3.4"]);
  assert.equal(outcome.kind, "webhook");
});

test("app-channel retry sends only the app notification, never the webhook (#214)", async () => {
  for (const channel of ["desktop", "toast"] as const) {
    const calls: string[] = [];
    const outcome = await retryDeliveryChannel(
      deliveryRecord({ channel, target: "app://scan/1.2.3.4" }),
      { webhookEnabled: true, webhookUrl: "https://hooks.example.com/x" },
      {
        sendApp: async () => { calls.push("app"); return channel; },
        sendWebhook: async () => { calls.push("webhook"); return { ok: true }; },
      },
      5000,
    );
    assert.deepEqual(calls, ["app"]);
    assert.equal(outcome.kind, "app");
    if (outcome.kind === "app") assert.equal(outcome.firing.key, "r|missed-scans|1.2.3.4");
  }
});

test("webhook retry is not-retryable when the webhook was removed or disabled (#214)", async () => {
  const calls: string[] = [];
  const senders = {
    sendApp: async () => { calls.push("app"); return "toast" as const; },
    sendWebhook: async () => { calls.push("webhook"); return { ok: true }; },
  };
  for (const channels of [
    { webhookEnabled: false, webhookUrlInKeyring: true },
    { webhookEnabled: true },
    { webhookEnabled: false },
  ]) {
    const outcome = await retryDeliveryChannel(deliveryRecord(), channels, senders, 5000);
    assert.equal(outcome.kind, "not-retryable");
  }
  assert.deepEqual(calls, []); // nothing sent on any channel
});

test("retry respects the attempt limit (#214)", async () => {
  const calls: string[] = [];
  const outcome = await retryDeliveryChannel(
    deliveryRecord({ attempts: MAX_DELIVERY_ATTEMPTS, status: "failed" }),
    { webhookEnabled: true, webhookUrl: "https://hooks.example.com/x" },
    {
      sendApp: async () => { calls.push("app"); return "toast"; },
      sendWebhook: async () => { calls.push("webhook"); return { ok: true }; },
    },
    5000,
  );
  assert.equal(outcome.kind, "not-retryable");
  assert.deepEqual(calls, []);
});

// ---- issue #215: serialized webhook credential-store writes ----

test("serial queue applies writes in enqueue order; last user action wins (#215)", async () => {
  const enqueue = createSerialQueue();
  let stored: string | null = null;
  const order: string[] = [];
  const write = (value: string | null, delayMs: number) => async () => {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    stored = value;
    order.push(String(value));
    return value;
  };
  // Legacy migration starts first but is slow; the user save and then a
  // clear are enqueued while it is still pending. Without serialization the
  // migration would land last and resurrect the old URL.
  const migration = enqueue(write("https://old.example.com/legacy", 30));
  const save = enqueue(write("https://new.example.com/user", 0));
  const clear = enqueue(write(null, 0));
  await Promise.all([migration, save, clear]);
  assert.deepEqual(order, ["https://old.example.com/legacy", "https://new.example.com/user", "null"]);
  assert.equal(stored, null);
});

test("serial queue: a failed write does not block later writes (#215)", async () => {
  const enqueue = createSerialQueue();
  const order: string[] = [];
  const failing = enqueue(async () => { order.push("migration"); throw new Error("store unavailable"); });
  const save = enqueue(async () => { order.push("save"); return "saved"; });
  let rejected = false;
  try { await failing; } catch { rejected = true; }
  assert.ok(rejected);
  assert.equal(await save, "saved");
  assert.deepEqual(order, ["migration", "save"]);
});
