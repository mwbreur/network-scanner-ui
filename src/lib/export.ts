// Client-side export of scan results — works identically in the Tauri app and
// the browser demo, no backend involvement needed.

import type { HostState } from "@/types";

function download(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

const csvEscape = (value: string) =>
  /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;

export function exportHosts(hosts: HostState[], format: "csv" | "json") {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");

  if (format === "json") {
    download(
      `network-scan-${stamp}.json`,
      JSON.stringify(hosts, null, 2),
      "application/json"
    );
    return;
  }

  const header = ["ip", "hostname", "mac", "status", "last_seen", "open_ports", "tls", "services"];
  const rows = hosts.map((host) => {
    const services = Object.entries(host.info.services)
      .map(([port, banner]) => `${port}: ${banner.replace(/\s+/g, " ").trim()}`)
      .join(" | ");
    return [
      host.ip,
      host.info.hostname ?? "",
      host.info.mac ?? "",
      host.status,
      new Date(host.lastSeen).toISOString(),
      host.info.open_ports.join(" "),
      host.info.tls ? `${host.info.tls.subject} (expires in ${host.info.tls.days_remaining}d)` : "",
      services,
    ]
      .map(csvEscape)
      .join(",");
  });

  download(
    `network-scan-${stamp}.csv`,
    [header.join(","), ...rows].join("\n"),
    "text/csv"
  );
}
