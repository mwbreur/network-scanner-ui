// Tauri IPC surface for the SNMP inventory (issue #169). Invoke-based; kept
// separate from ./snmp.ts so the pure decode helpers stay test-loadable in Node.
import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { isTauri } from "@/lib/backend";
import { snmpFieldFromWire, snmpSettingsFromWire, type SnmpField, type SnmpFieldWire, type SnmpSettingsView } from "./snmp";

/** Run an inventory query for one host. Throws when SNMP is not opted in. */
export async function snmpQuery(host: string, oids?: string[]): Promise<SnmpField[]> {
  if (!isTauri) {
    throw new Error("SNMP inventory requires the desktop app");
  }
  const rows = await tauriInvoke<SnmpFieldWire[]>("snmp_query", { host, oids: oids ?? null });
  return rows.map(snmpFieldFromWire);
}

export async function snmpGetSettings(): Promise<SnmpSettingsView> {
  if (!isTauri) {
    return { enabled: false, hasCommunity: false, timeoutMs: 1000, retries: 2 };
  }
  const w = await tauriInvoke<{
    enabled: boolean;
    has_community: boolean;
    timeout_ms: number;
    retries: number;
  }>("snmp_get_settings");
  return snmpSettingsFromWire(w);
}

export async function snmpSaveSettings(settings: {
  enabled: boolean;
  community?: string | null;
  timeout_ms: number;
  retries: number;
}): Promise<SnmpSettingsView> {
  if (!isTauri) {
    throw new Error("SNMP settings require the desktop app");
  }
  const w = await tauriInvoke<{
    enabled: boolean;
    has_community: boolean;
    timeout_ms: number;
    retries: number;
  }>("snmp_save_settings", { settingsJson: JSON.stringify(settings) });
  return snmpSettingsFromWire(w);
}
