// Client-side export of scan results — works identically in the Tauri app and
// the browser demo, no backend involvement needed.

import type { HostState } from "@/types";

function download(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Defer revocation so browsers have time to start consuming the download.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Neutralize spreadsheet formula prefixes in untrusted device names/banners.
export const csvEscape = (rawValue: string) => {
  const value = /^[\u0000-\u0020]*[=+\-@]/.test(rawValue) ? `'${rawValue}` : rawValue;
  return /[",\n\r]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
};

/** ISO stamp for CSV rows. Invalid or missing lastSeen yields "" instead of
 * throwing, so one bad record can never kill the whole export (issue #89). */
export function isoStamp(ms: number): string {
  if (!Number.isFinite(ms)) return "";
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

export function exportHosts(hosts: HostState[], format: "csv" | "json" | "html") {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");

  if (format === "json") {
    download(
      `network-scan-${stamp}.json`,
      JSON.stringify(hosts, null, 2),
      "application/json"
    );
    return;
  }

  if (format === "html") {
    download(
      `network-scan-${stamp}.html`,
      buildHtmlReport(hosts, stamp),
      "text/html"
    );
    return;
  }

  const header = ["ip", "hostname", "mac", "vendor", "latency_ms", "status", "last_seen", "open_ports", "tls", "services"];
  const rows = hosts.map((host) => {
    const services = Object.entries(host.info.services)
      .map(([port, banner]) => `${port}: ${banner.replace(/\s+/g, " ").trim()}`)
      .join(" | ");
    return [
      host.ip,
      host.info.hostname ?? "",
      host.info.mac ?? "",
      host.info.vendor ?? "",
      host.info.latency_ms != null ? String(host.info.latency_ms) : "",
      host.status,
      isoStamp(host.lastSeen),
      host.info.open_ports.join(" "),
      host.info.tls ? `${host.info.tls.subject} (expires in ${host.info.tls.days_remaining}d)` : "",
      services,
    ]
      .map(csvEscape)
      .join(",");
  });

  download(
    `network-scan-${stamp}.csv`,
    // UTF-8 BOM so Excel/Sheets read the file as UTF-8 instead of mojibake.
    `\uFEFF${[header.join(","), ...rows].join("\n")}`,
    "text/csv"
  );
}

// ---------- HTML report ----------

export const escapeHtml = (value: string) =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

function buildHtmlReport(hosts: HostState[], stamp: string): string {
  const rows = hosts
    .map((host) => {
      const services = Object.entries(host.info.services)
        .map(([port, banner]) => `${escapeHtml(port)}: ${escapeHtml(banner.replace(/\s+/g, " ").trim())}`)
        .join("<br>");
      const ports = host.info.open_ports.length
        ? host.info.open_ports.map((p) => `<span class="port">${escapeHtml(String(p))}</span>`).join(" ")
        : '<span class="muted">no open ports</span>';
      const tls = host.info.tls
        ? `${escapeHtml(host.info.tls.subject)} (expires in ${escapeHtml(String(host.info.tls.days_remaining))}d)`
        : '<span class="muted">—</span>';
      const latency = host.info.latency_ms != null ? `${escapeHtml(String(host.info.latency_ms))} ms` : '<span class="muted">—</span>';
      return `<tr>
        <td class="mono">${escapeHtml(host.ip)}</td>
        <td>${host.info.hostname ? escapeHtml(host.info.hostname) : '<span class="muted">—</span>'}</td>
        <td class="mono">${host.info.mac ? escapeHtml(host.info.mac) : '<span class="muted">—</span>'}</td>
        <td>${host.info.vendor ? escapeHtml(host.info.vendor) : '<span class="muted">—</span>'}</td>
        <td>${latency}</td>
        <td><span class="status status-${escapeHtml(host.status)}">${escapeHtml(host.status)}</span></td>
        <td>${ports}</td>
        <td>${tls}</td>
        <td class="services">${services || '<span class="muted">—</span>'}</td>
      </tr>`;
    })
    .join("\n");

  const added = hosts.filter((h) => h.status === "added").length;
  const modified = hosts.filter((h) => h.status === "modified").length;
  const unchanged = hosts.filter((h) => h.status === "unchanged").length;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Scan — ${escapeHtml(stamp)}</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 2rem; background: #f6f7f9; color: #1a1d23; }
  @media (prefers-color-scheme: dark) { body { background: #14161a; color: #e4e7ec; } table { background: #1b1e24; } th, td { border-bottom-color: #2a2e36; } .status-added { background: rgba(16,185,129,.15); color: #34d399; } .status-modified { background: rgba(245,158,11,.15); color: #fbbf24; } .status-unchanged { background: rgba(99,102,241,.15); color: #a5b4fc; } .status-removed { background: rgba(239,68,68,.15); color: #f87171; } .port { border-color: #3a3f49; } }
  h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
  .meta { color: #6b7280; font-size: .875rem; margin-bottom: 1.5rem; }
  table { width: 100%; border-collapse: collapse; background: #fff; border-radius: 12px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.08); font-size: .85rem; }
  th { text-align: left; padding: .75rem .6rem; background: #eef0f4; font-size: .7rem; text-transform: uppercase; letter-spacing: .05em; color: #4b5563; border-bottom: 1px solid #e2e5ea; }
  td { padding: .6rem; border-bottom: 1px solid #eceef2; vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .8rem; }
  .muted { color: #9ca3af; }
  .port { display: inline-block; padding: .1rem .45rem; margin: .1rem .15rem .1rem 0; border: 1px solid #d5d8de; border-radius: 6px; font-family: ui-monospace, monospace; font-size: .75rem; }
  .status { display: inline-block; padding: .15rem .55rem; border-radius: 999px; font-size: .72rem; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .status-added { background: rgba(16,185,129,.12); color: #059669; }
  .status-modified { background: rgba(245,158,11,.14); color: #b45309; }
  .status-unchanged { background: rgba(99,102,241,.12); color: #4338ca; }
  .status-removed { background: rgba(239,68,68,.12); color: #b91c1c; }
  .services { font-size: .78rem; line-height: 1.5; color: #4b5563; max-width: 34rem; }
  @media (prefers-color-scheme: dark) { .services { color: #9ca3af; } th { background: #23262e; color: #8b93a1; } }
</style>
</head>
<body>
  <h1>Network Scan</h1>
  <p class="meta">${escapeHtml(stamp)} &nbsp;·&nbsp; ${hosts.length} host${hosts.length === 1 ? "" : "s"} discovered &nbsp;·&nbsp; ${added} added · ${modified} modified · ${unchanged} unchanged</p>
  <table>
    <thead>
      <tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Latency</th><th>Status</th><th>Ports</th><th>TLS</th><th>Services</th></tr>
    </thead>
    <tbody>
${rows}
    </tbody>
  </table>
</body>
</html>`;
}
