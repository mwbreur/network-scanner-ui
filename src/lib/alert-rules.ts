// Configurable alert rules + delivery history (issue #171).
// Pure TS: every function here is deterministic and unit-tested. Persistence
// helpers mirror the guards used in history.ts / snapshots.ts so corrupt or
// unavailable storage can never throw. Secrets (URL tokens, passwords) are
// redacted from anything that reaches logs, exports or delivery records.

export type RuleSeverity = "info" | "warning" | "critical";

export interface AlertRule {
  id: string;
  name: string;
  enabled: boolean;
  severity: RuleSeverity;
  /** Only hosts under this subnet prefix match (e.g. "192.168.1"). Omit = any. */
  subnet?: string;
  /** Only hosts carrying this device tag match. Omit = any. */
  tag?: string;
  /** Only hosts with this open port match. Omit = any. */
  port?: number;
  /** Only hosts with a service banner containing this substring match (case-insensitive). Omit = any. */
  service?: string;
  /** Fire when TLS cert expires within this many days. Omit = disabled. */
  tlsDaysWithin?: number;
  /** Fire after this many consecutive missed scans. Omit = disabled. */
  missThreshold?: number;
  /** Suppress firing during configured quiet hours. */
  respectQuietHours: boolean;
  /** Minimum gap between firings for the same dedup key (ms). */
  cooldownMs: number;
}

export interface QuietHoursConfig {
  enabled: boolean;
  /** Local hour 0..23 where suppression begins. */
  startHour: number;
  /** Local hour 0..23 where suppression ends; windows may wrap midnight. */
  endHour: number;
}

/** Everything one scanned host contributes to rule evaluation. */
export interface AlertTarget {
  ip: string;
  tags: string[];
  openPorts: number[];
  /** port -> banner, as in HostInfo.services. */
  services: Record<string, string>;
  /** days_remaining from TlsInfo, null when no cert seen. */
  tlsDaysRemaining: number | null;
  /** consecutive missed completed scans for this host. */
  missedScans: number;
}

export interface RuleFiring {
  /** Stable dedup key: rule + kind + ip (+ tls bucket). Re-fires only after cooldown. */
  key: string;
  ruleId: string;
  severity: RuleSeverity;
  ip: string;
  kind: "tls-expiry" | "missed-scans" | "scope";
  message: string;
  timestamp: number;
}

export const DEFAULT_RULES: AlertRule[] = [
  {
    id: "tls-14d",
    name: "TLS expires within 14 days",
    enabled: true,
    severity: "warning",
    tlsDaysWithin: 14,
    respectQuietHours: false,
    cooldownMs: 24 * 60 * 60 * 1000,
  },
  {
    id: "miss-2",
    name: "Missed 2 consecutive scans",
    enabled: true,
    severity: "warning",
    missThreshold: 2,
    respectQuietHours: false,
    cooldownMs: 24 * 60 * 60 * 1000,
  },
];

export const DEFAULT_QUIET_HOURS: QuietHoursConfig = {
  enabled: false,
  startHour: 22,
  endHour: 7,
};

/** Prefix match on dotted IPv4 segments: "192.168.1" matches "192.168.1.57". */
export function matchesSubnet(ip: string, subnet: string): boolean {
  const s = subnet.trim().replace(/\.$/, "");
  if (s === "") return true;
  return ip === s || ip.startsWith(`${s}.`);
}

/** Quiet hours as local-hour membership; windows may wrap midnight (22 -> 7). */
export function inQuietHours(cfg: QuietHoursConfig, localHour: number): boolean {
  if (!cfg.enabled) return false;
  const h = ((Math.trunc(localHour) % 24) + 24) % 24;
  const start = ((Math.trunc(cfg.startHour) % 24) + 24) % 24;
  const end = ((Math.trunc(cfg.endHour) % 24) + 24) % 24;
  if (start === end) return false;
  return start < end ? h >= start && h < end : h >= start || h < end;
}

/** A rule matches when every constraint it carries holds. */
export function ruleMatches(rule: AlertRule, t: AlertTarget): boolean {
  if (rule.subnet !== undefined && !matchesSubnet(t.ip, rule.subnet)) return false;
  if (rule.tag !== undefined && !t.tags.includes(rule.tag)) return false;
  if (rule.port !== undefined && !t.openPorts.includes(rule.port)) return false;
  if (rule.service !== undefined) {
    const needle = rule.service.toLowerCase();
    const hit = Object.values(t.services).some(b => b.toLowerCase().includes(needle));
    if (!hit) return false;
  }
  return true;
}

/** Deterministic dedup key for one firing. */
export function dedupKey(ruleId: string, kind: RuleFiring["kind"], ip: string, bucket?: number): string {
  return bucket === undefined ? `${ruleId}|${kind}|${ip}` : `${ruleId}|${kind}|${ip}|${bucket}`;
}

/**
 * Evaluate all rules against the scanned targets. Pure: caller supplies `nowMs`
 * and the local hour so tests are fully deterministic. Cooldown state lives in
 * `lastFired[key] -> timestamp`; firings inside cooldown or quiet hours are
 * suppressed (never recorded).
 */
export function evaluateRules(
  rules: AlertRule[],
  quiet: QuietHoursConfig,
  targets: AlertTarget[],
  opts: { nowMs: number; localHour: number; lastFired: Record<string, number> },
): { firings: RuleFiring[]; suppressed: number } {
  const firings: RuleFiring[] = [];
  let suppressed = 0;
  for (const rule of rules) {
    if (!rule.enabled) continue;
    for (const t of targets) {
      if (!ruleMatches(rule, t)) continue;
      const candidates: Array<{ kind: RuleFiring["kind"]; bucket?: number; message: string }> = [];
      if (rule.tlsDaysWithin !== undefined && t.tlsDaysRemaining !== null && t.tlsDaysRemaining <= rule.tlsDaysWithin) {
        candidates.push({
          kind: "tls-expiry",
          bucket: Math.floor(t.tlsDaysRemaining),
          message: `TLS cert for ${t.ip} expires in ${t.tlsDaysRemaining} days (rule window ${rule.tlsDaysWithin}d)`,
        });
      }
      if (rule.missThreshold !== undefined && t.missedScans >= rule.missThreshold) {
        candidates.push({
          kind: "missed-scans",
          message: `${t.ip} missed ${t.missedScans} consecutive scans (threshold ${rule.missThreshold})`,
        });
      }
      for (const c of candidates) {
        const key = dedupKey(rule.id, c.kind, t.ip, c.bucket);
        const last = opts.lastFired[key] ?? 0;
        // last === 0 means "never fired": cooldown applies between firings,
        // not against epoch zero.
        if (last !== 0 && opts.nowMs - last < rule.cooldownMs) { suppressed++; continue; }
        if (rule.respectQuietHours && inQuietHours(quiet, opts.localHour)) { suppressed++; continue; }
        firings.push({ key, ruleId: rule.id, severity: rule.severity, ip: t.ip, kind: c.kind, message: c.message, timestamp: opts.nowMs });
      }
    }
  }
  // Deterministic order: severity weight, then key lexicographic.
  const sevRank: Record<RuleSeverity, number> = { critical: 0, warning: 1, info: 2 };
  firings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity] || a.key.localeCompare(b.key));
  return { firings, suppressed };
}

/** Build AlertTargets from scan results + miss counts (pure; tags arrive empty
 * until inventory metadata carries labels — see follow-up note). */
export function buildTargets(
  hosts: Record<string, import("@/types").HostInfo>,
  missCounts: Record<string, number>,
): AlertTarget[] {
  return Object.entries(hosts)
    .map(([ip, info]) => ({
      ip,
      tags: [],
      openPorts: info.open_ports ?? [],
      services: info.services ?? {},
      tlsDaysRemaining: info.tls ? info.tls.days_remaining : null,
      missedScans: missCounts[ip] ?? 0,
    }))
    .sort((a, b) => a.ip.localeCompare(b.ip)); // deterministic evaluation order
}

// ---- delivery history (issue #171: visible failures + retry without spam) ----

export type DeliveryStatus = "delivered" | "failed" | "retrying";
export type DeliveryChannel = "desktop" | "toast" | "webhook";

export interface DeliveryRecord {
  id: string;
  firingKey: string;
  channel: DeliveryChannel;
  /** Redacted target descriptor — never a secret-bearing URL. */
  target: string;
  status: DeliveryStatus;
  attempts: number;
  lastAttemptAt: number;
  error?: string;
}

export const MAX_DELIVERY_ATTEMPTS = 3;

const DELIVERY_KEY = "nsr-delivery-log";
const MAX_DELIVERY_ENTRIES = 50;

/** Redact secrets from any text bound for logs/exports/UI (issue #171). */
export function redactSecret(text: string): string {
  return text
    .replace(/(token|secret|key|password|auth)=[^&\s"']+/gi, "$1=***")
    .replace(/\/\/[^:@/]+:[^@/]+@/g, "//***:***@"); // userinfo passwords in URLs
}

function isDeliveryRecord(r: unknown): r is DeliveryRecord {
  if (!r || typeof r !== "object") return false;
  const x = r as Record<string, unknown>;
  return typeof x.id === "string" && typeof x.firingKey === "string" &&
    ["desktop", "toast", "webhook"].includes(String(x.channel)) &&
    ["delivered", "failed", "retrying"].includes(String(x.status)) &&
    typeof x.attempts === "number" && typeof x.lastAttemptAt === "number";
}

export function loadDeliveryLog(): DeliveryRecord[] {
  if (typeof window === "undefined") return [];
  try {
    const parsed = JSON.parse(window.localStorage.getItem(DELIVERY_KEY) ?? "[]");
    if (!Array.isArray(parsed)) return [];
    // Redaction pass: stored records are already redacted, but re-run so an
    // older un-redacted entry can never leak a token into the UI.
    return parsed.filter(isDeliveryRecord).slice(0, MAX_DELIVERY_ENTRIES)
      .map(r => ({ ...r, target: redactSecret(r.target), error: r.error ? redactSecret(r.error) : undefined }));
  } catch {
    return [];
  }
}

export function saveDeliveryLog(log: DeliveryRecord[]): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(DELIVERY_KEY, JSON.stringify(log.slice(0, MAX_DELIVERY_ENTRIES)));
  } catch {
    // quota/private-mode storage must not throw unhandled (#124 pattern).
  }
}

/** Record (or update) one delivery attempt. Dedup on firingKey+channel means a
 * retry updates the same record instead of spamming the history. */
export function recordAttempt(
  log: DeliveryRecord[],
  firing: Pick<RuleFiring, "key">,
  channel: DeliveryChannel,
  target: string,
  result: { ok: boolean; error?: string },
  nowMs: number,
): DeliveryRecord[] {
  const redacted = redactSecret(target);
  const existing = log.find(d => d.firingKey === firing.key && d.channel === channel);
  const attempts = (existing?.attempts ?? 0) + 1;
  const status: DeliveryStatus = result.ok
    ? "delivered"
    : (attempts < MAX_DELIVERY_ATTEMPTS ? "retrying" : "failed");
  const record: DeliveryRecord = {
    id: existing?.id ?? `dl-${firing.key}-${channel}`,
    firingKey: firing.key,
    channel,
    target: redacted,
    status,
    attempts,
    lastAttemptAt: nowMs,
    error: result.ok ? undefined : redactSecret(result.error ?? "delivery failed"),
  };
  const rest = log.filter(d => d.id !== record.id);
  return [record, ...rest].slice(0, MAX_DELIVERY_ENTRIES);
}

/** Records eligible for another retry attempt (failed within the attempt cap). */
export function retryableDeliveries(log: DeliveryRecord[]): DeliveryRecord[] {
  return log.filter(d => d.status === "retrying" && d.attempts < MAX_DELIVERY_ATTEMPTS);
}
// ---- persisted rule configuration (issue #171) ----

export interface RulesConfig {
  rules: AlertRule[];
  quietHours: QuietHoursConfig;
  /** Issue #171 channels (desktop/toast always on; webhook optional). */
  channels: ChannelConfig;
}

/** Issue #171 notification channels. Desktop/toast need no configuration;
 * the webhook is generic JSON POST to a user-configured URL (local-first:
 * nothing leaves this device until a URL is explicitly set). On desktop the URL is stored in the OS
 * credential store (#209); local storage is only a fallback — see README "Alert rules, channels and diff reports (#171)" for
 * the security note; every UI/log surface uses maskWebhookUrl(). */
export interface ChannelConfig {
  webhookEnabled: boolean;
  /** True when the URL lives in the OS credential store (#209, mirrors the
   * SNMP community #199). Config then carries only this flag + webhookHost;
   * webhookUrl below is only the pre-migration / browser-demo /
   * credential-store-unavailable fallback and is stripped on save whenever
   * this flag is set. */
  webhookUrlInKeyring?: boolean;
  /** Display-safe origin (scheme + host) of the stored URL, for the UI. */
  webhookHost?: string;
  /** May embed a token (e.g. ?token=…); redacted wherever displayed/exported. */
  webhookUrl?: string;
}

export const DEFAULT_CHANNELS: ChannelConfig = { webhookEnabled: false, webhookUrl: undefined };

/** Display-safe form of a webhook URL. Query secrets are masked and the path
 * is truncated after its first segment: for common providers (Discord/Slack
 * style) the secret *is* in the path, so keeping the full path would leak it
 * into delivery history and logs (#209). */
export function maskWebhookUrl(url: string | undefined): string {
  if (!url) return "—";
  try {
    const u = new URL(url);
    const segments = u.pathname.split("/").filter(Boolean);
    const path = segments.length === 0 ? "" : `/${segments[0]}${segments.length > 1 ? "/…" : ""}`;
    return redactSecret(`${u.protocol}//${u.host}${path}`) + (u.search ? `?${redactSecret(u.search.slice(1))}` : "");
  } catch {
    return redactSecret(url);
  }
}

/** Display-safe origin of a webhook URL (scheme + host only), or undefined. */
export function webhookHostOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return undefined;
  }
}

/** What the UI/history may show for the configured webhook target. */
export function webhookDisplayTarget(channels: ChannelConfig): string {
  if (channels.webhookUrlInKeyring) return channels.webhookHost ?? "stored webhook";
  return maskWebhookUrl(channels.webhookUrl);
}

/** True when a webhook URL is configured, wherever it is stored. */
export function webhookConfigured(channels: ChannelConfig): boolean {
  return channels.webhookUrlInKeyring === true || (channels.webhookUrl?.trim() ?? "") !== "";
}

/** Deterministic JSON payload for one firing; contains no secrets. */
export function buildWebhookPayload(firing: Pick<RuleFiring, "key" | "ruleId" | "severity" | "ip" | "kind" | "message" | "timestamp">): Record<string, unknown> {
  return {
    source: "network-scanner-ui",
    alertKey: firing.key,
    ruleId: firing.ruleId,
    severity: firing.severity,
    ip: firing.ip,
    kind: firing.kind,
    message: firing.message,
    timestamp: new Date(firing.timestamp).toISOString(),
  };
}
// ---- channel-scoped retry (issue #214) ----

/** Senders injected by the hook so retry routing stays pure and testable. */
export interface RetrySenders {
  sendApp: (firing: RuleFiring) => Promise<"desktop" | "toast">;
  sendWebhook: (firing: RuleFiring) => Promise<{ ok: boolean; error?: string }>;
}

export type RetryOutcome =
  | { kind: "app"; channel: "desktop" | "toast"; firing: RuleFiring }
  | { kind: "webhook"; firing: RuleFiring; ok: boolean; error?: string }
  | { kind: "not-retryable"; reason: string };

/**
 * Retry exactly the channel a delivery record belongs to (issue #214).
 * The original firing key is preserved so recordAttempt updates the same
 * history record. A webhook that was disabled or removed since the failure
 * is reported as not-retryable — no other channel is sent instead, and the
 * record's attempt count is left untouched so it can be retried if the
 * webhook is configured again.
 */
export async function retryDeliveryChannel(
  record: DeliveryRecord,
  channels: ChannelConfig,
  senders: RetrySenders,
  nowMs: number,
): Promise<RetryOutcome> {
  if (record.attempts >= MAX_DELIVERY_ATTEMPTS) {
    return { kind: "not-retryable", reason: `attempt limit (${MAX_DELIVERY_ATTEMPTS}) already reached` };
  }
  // Dedup keys are rule|kind|ip[|bucket] (see dedupKey), so the firing can
  // be reconstructed from the key alone — the record target is a redacted
  // display string and must not be parsed for the ip.
  const parts = record.firingKey.split("|");
  const kind = parts[1] === "tls-expiry" || parts[1] === "missed-scans" ? parts[1] : "scope";
  const firing: RuleFiring = {
    key: record.firingKey,
    ruleId: parts[0] ?? "",
    severity: "warning",
    ip: parts[2] ?? "",
    kind,
    message: `Retry of delivery ${record.firingKey}`,
    timestamp: nowMs,
  };
  if (record.channel === "webhook") {
    if (!channels.webhookEnabled || !webhookConfigured(channels)) {
      return { kind: "not-retryable", reason: "webhook channel is no longer configured or is disabled" };
    }
    const r = await senders.sendWebhook(firing);
    return { kind: "webhook", firing, ok: r.ok, error: r.error };
  }
  const channel = await senders.sendApp(firing);
  return { kind: "app", channel, firing };
}

// ---- serialized credential-store writes (issue #215) ----

/**
 * A tiny FIFO queue for async operations that must not overlap. Each
 * enqueued operation runs only after the previous one settled, in enqueue
 * order, so the last action enqueued is the last one applied. A failed
 * operation rejects its own promise but never blocks the queue.
 */
export function createSerialQueue(): <T>(op: () => Promise<T>) => Promise<T> {
  let tail: Promise<unknown> = Promise.resolve();
  return function enqueue<T>(op: () => Promise<T>): Promise<T> {
    const run = tail.then(() => op());
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
}

const RULES_KEY = "nsr-alert-rule-config";

function sanitizeRule(raw: unknown): AlertRule | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== "string" || typeof r.name !== "string") return null;
  const sev = r.severity === "info" || r.severity === "warning" || r.severity === "critical" ? r.severity : "warning";
  return {
    id: r.id,
    name: r.name,
    enabled: r.enabled !== false,
    severity: sev,
    subnet: typeof r.subnet === "string" ? r.subnet : undefined,
    tag: typeof r.tag === "string" ? r.tag : undefined,
    port: typeof r.port === "number" && Number.isInteger(r.port) ? r.port : undefined,
    service: typeof r.service === "string" ? r.service : undefined,
    tlsDaysWithin: typeof r.tlsDaysWithin === "number" ? r.tlsDaysWithin : undefined,
    missThreshold: typeof r.missThreshold === "number" ? r.missThreshold : undefined,
    respectQuietHours: r.respectQuietHours === true,
    cooldownMs: typeof r.cooldownMs === "number" && r.cooldownMs >= 0 ? r.cooldownMs : 3600000,
  };
}

/** Sanitise persisted channel config. A keyring-stored URL (#209) counts as
 * configured even though no URL is present here — otherwise enabling would
 * silently reset on every load — and any plaintext copy alongside the flag
 * is dropped so a migrated secret can never linger in local storage. */
export function sanitizeChannels(raw: unknown): ChannelConfig {
  if (!raw || typeof raw !== "object") return DEFAULT_CHANNELS;
  const c = raw as Record<string, unknown>;
  const inKeyring = c.webhookUrlInKeyring === true;
  const url = !inKeyring && typeof c.webhookUrl === "string" && c.webhookUrl.trim() !== "" ? c.webhookUrl.trim() : undefined;
  const host = inKeyring && typeof c.webhookHost === "string" && c.webhookHost.trim() !== "" ? c.webhookHost.trim() : undefined;
  return {
    webhookEnabled: c.webhookEnabled === true && (url !== undefined || inKeyring),
    webhookUrl: url,
    webhookUrlInKeyring: inKeyring ? true : undefined,
    webhookHost: host,
  };
}

export function loadRulesConfig(): RulesConfig {

  const defaults: RulesConfig = { rules: DEFAULT_RULES, quietHours: DEFAULT_QUIET_HOURS, channels: DEFAULT_CHANNELS };
  if (typeof window === "undefined") return defaults;
  try {
    const parsed = JSON.parse(window.localStorage.getItem(RULES_KEY) ?? "null");
    if (!parsed || typeof parsed !== "object") return defaults;
    const p = parsed as Record<string, unknown>;
    const rules = Array.isArray(p.rules) ? p.rules.map(sanitizeRule).filter((r): r is AlertRule => r !== null) : DEFAULT_RULES;
    const q = p.quietHours as Partial<QuietHoursConfig> | undefined;
    const quietHours: QuietHoursConfig = q && typeof q === "object"
      ? { enabled: q.enabled === true, startHour: Number.isFinite(q.startHour) ? Math.trunc(q.startHour!) : 22, endHour: Number.isFinite(q.endHour) ? Math.trunc(q.endHour!) : 7 }
      : DEFAULT_QUIET_HOURS;
    return { rules: rules.length > 0 ? rules : DEFAULT_RULES, quietHours, channels: sanitizeChannels(p.channels) };
  } catch {
    return defaults;
  }
}

export function saveRulesConfig(cfg: RulesConfig): void {
  if (typeof window === "undefined") return;
  try {
    // Defence in depth (#209): never persist a plaintext URL next to the
    // keyring flag, whatever the caller assembled.
    const persisted: RulesConfig = cfg.channels.webhookUrlInKeyring
      ? { ...cfg, channels: { ...cfg.channels, webhookUrl: undefined } }
      : cfg;
    window.localStorage.setItem(RULES_KEY, JSON.stringify(persisted));
  } catch {
    // storage unavailable — best effort (#124 pattern).
  }
}
