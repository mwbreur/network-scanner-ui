// Multicast discovery merge (issue #46): identity claims from the read-only
// mDNS/SSP listeners are merged into scan results WITHOUT claiming presence.
// A device that answered multicast but has no open TCP ports still belongs in
// the inventory as a "discovered" host — its status stays derived from whether
// we could probe it, and its identity fields only fill blanks.

import type { DiscoveredDevice, HostInfo } from "@/types";

/**
 * Merge discovered devices into the scanned host map (mutates `hosts`).
 *
 * Rules:
 * - An IP absent from the scan is created as a new presence-only entry
 *   (no open ports, no services) with the claimed identity.
 * - Identity fields (hostname/mac/vendor) are filled only when blank; TCP-scan
 *   evidence always wins. Ports/services/latency/tls of existing hosts are
 *   never touched by discovery.
 */
export function mergeDiscoveredDevices(
  devices: DiscoveredDevice[],
  hosts: Record<string, HostInfo>
): Record<string, HostInfo> {
  for (const device of devices) {
    const existing = hosts[device.ip];
    if (!existing) {
      hosts[device.ip] = {
        open_ports: [],
        services: {},
        hostname: device.hostname ?? null,
        mac: device.mac ?? null,
        vendor: device.vendor ?? null,
      };
      continue;
    }
    if (!existing.hostname && device.hostname) existing.hostname = device.hostname;
    if (!existing.mac && device.mac) existing.mac = device.mac;
    if (!existing.vendor && device.vendor) existing.vendor = device.vendor;
  }
  return hosts;
}