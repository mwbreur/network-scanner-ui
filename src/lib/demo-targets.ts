// Demo-mode target resolution (issue #44): profile CIDR targets must behave the
// same in the browser demo as on the desktop backend. The demo scanner is
// synthetic and only supports /24 scopes, so every target is validated up front
// and the synthetic devices are placed per /24 prefix by last octet. Kept free
// of window/Tauri imports so the compiled regression suite can test it.

export const DEMO_LOCAL_LAST_OCTET = 50;

const DEMO_ERROR = "Demo mode supports /24 subnets such as 192.168.1.0/24";
const DEFAULT_SUBNET = "192.168.1.0/24";

export interface DemoTargets {
  /** Unique /24 prefixes to sweep, in request order. */
  prefixes: string[];
  /** Demo "local" address inside the first prefix. */
  localIp: string;
  /** Human-readable scope label for ScanResult.subnet. */
  subnetLabel: string;
}

export function resolveDemoTargets(subnet?: string | null, targets?: string[] | null): DemoTargets {
  const raw = (targets ?? []).map((t) => (t ?? "").trim()).filter(Boolean);
  const list = raw.length > 0 ? raw : [(subnet ?? "").trim() || DEFAULT_SUBNET];
  const prefixes: string[] = [];
  for (const entry of list) {
    const parts = entry.split("/");
    if (parts.length !== 2) throw new Error(DEMO_ERROR);
    const [base, mask] = parts;
    const octets = base.split(".");
    if (mask !== "24" || (octets.length !== 3 && octets.length !== 4) ||
        octets.slice(0, 3).some((part) => !/^\d+$/.test(part) || Number(part) > 255) ||
        (octets.length === 4 && octets[3] !== "0")) {
      throw new Error(DEMO_ERROR);
    }
    const prefix = octets.slice(0, 3).join(".");
    if (!prefixes.includes(prefix)) prefixes.push(prefix);
  }
  return {
    prefixes,
    localIp: `${prefixes[0]}.${DEMO_LOCAL_LAST_OCTET}`,
    subnetLabel: prefixes.map((p) => `${p}.0/24`).join(", "),
  };
}
