# Network Scanner

A desktop LAN scanner built with **Tauri 2 + React 19 + TypeScript**. It sweeps your
local `/24` subnet, probes a fixed set of common ports, grabs service banners where
possible, and shows what changed between scans.

Dark/light UI in the spirit of Linear. No cloud component — everything runs locally.

## Live demo

**<https://mwbreur.github.io/network-scanner-ui/>**

Browsers can't open raw TCP sockets, so the web build runs in **demo mode**: a
simulated scan engine invents a plausible `192.168.1.0/24` network (router, NAS,
printers, servers, IoT…) and streams progress exactly like the real backend —
live counter, ETA, working Stop button, simulated hostnames/MACs (including a
working Wake-on-LAN button), CSV/JSON export, and results persisted to
`localStorage` so the added/modified/removed diffing works across reloads. A "Demo mode" badge
in the header makes it obvious the data is simulated. The desktop (Tauri) build
is unaffected: it detects the real backend and scans your actual network.

## What it actually does

On **Start scan** the backend:

1. Determines your local IPv4 address by opening a UDP socket to `8.8.8.8`
   (no packets are sent; this just asks the OS which interface would be used).
2. Derives the subnet as `<a>.<b>.<c>.0/24` from that address and targets hosts
   `.1`–`.254`, skipping your own IP — **253 hosts**. Both the subnet and the port
   list are overridable in **Scan settings** (gear icon, top right); choices persist.
3. Scans each host concurrently (one Tokio task per host, driven through a
   `JoinSet`) for these default ports:

   | Port  | Service |
   |-----:|---------|
   | 22   | SSH     |
   | 80   | HTTP    |
   | 443  | HTTPS   |
   | 445  | SMB     |
   | 3389 | RDP     |
   | 8080 | HTTP-alt|

4. For each port: a TCP connect with a **150 ms** timeout. On success it records the
   port as open, then attempts a banner grab with a **250 ms** read timeout.
5. Ports 80 and 8080 get an HTTP `HEAD /` probe (proper CRLF request) to elicit a
   banner. Port 443 is connect-probed only — a plaintext request against TLS yields
   garbage. Other ports are passively read; some services (SSH, SMTP) announce
   themselves on connect.
6. Banners are classified into a human-readable service description; unrecognised
   responses fall back to the raw text or a "connected but no banner" placeholder.
7. **Device intelligence** for every discovered host: MAC address from the kernel
   ARP table (`/proc/net/arp`), and hostname via `/etc/hosts` then reverse DNS —
   a hand-rolled PTR query (no extra dependencies) sent to your local resolver,
   run in parallel with per-host timeouts. Each host also records the **minimum TCP
   connect latency** observed across its probed ports and a **vendor** attributed from
   its MAC's OUI prefix (a small built-in table — unknown prefixes show nothing rather
   than a guess).
8. Hosts that answer at layer 2 but have no open ports (or were never probed) still
   appear as devices: the ARP table is scanned after the port sweep and any live host
   missing from the results is injected with its MAC, so IoT sensors and similar
   port-less devices show up instead of vanishing.
9. Hosts with a known MAC get a **Wake-on-LAN** button: one click sends a magic
   packet to the broadcast address.

Results are written to `network_state.json` and reloaded on next launch, so the app
can diff against your previous scan and label hosts **added / modified / unchanged /
removed**.

Progress events fire **as each host finishes**, streamed to the UI over the
`scan-progress` Tauri event, so the bar, elapsed/remaining estimates and per-IP
readout update live instead of jumping 0→100% at the end.

**Stop scan** sets a cancellation flag that the loop checks every 50 ms; it then
aborts all remaining tasks (`JoinSet::abort_all`) and reports whatever was found
up to that point. The busy-state flag is reset on every exit path — including
errors and clock faults — so a failed or stopped scan can never wedge the app
into "Scan already in progress". Elapsed time uses a monotonic clock, so system
clock adjustments mid-scan cannot corrupt the reported duration.

### Interface

- **Resizable panels** — drag the divider between host list and detail pane;
  width persists, double-click resets, arrow keys work when focused. Open port
  badges wrap onto their own row so nothing is ever clipped.
- **Export** — CSV, JSON or a self-contained HTML report of all discovered hosts
  (IP, hostname, MAC, vendor, latency, status, ports, banners) with one click from
  the header. Works in demo mode too.
- **Scan summary toast** — after each scan completes, a small toast shows what
  changed: added / modified / unchanged / removed counts. Auto-dismisses after a
  few seconds or on click.
- **Scan settings** — custom port list and /24 subnet, validated client- and
  server-side, persisted across sessions.

### Backend commands

| Command           | Returns                          |
|-------------------|----------------------------------|
| `start_scan`      | `ScanResult` (hosts, timing, subnet); optional `ports` / `subnet` overrides |
| `stop_scan`       | sets the stop flag               |
| `get_saved_state` | previously saved host map        |
| `wake_on_lan`     | sends a WoL magic packet for a MAC address |

## Development

```bash
npm install
npm run tauri dev     # Vite on :1420 + Rust backend
```

Production bundle:

```bash
npm run tauri build
```

Frontend-only checks (no Rust toolchain or GTK required):

```bash
npx tsc --noEmit      # type check
npx vite build        # production bundle
```

### Requirements

- Node 20+
- Rust (stable)
- Linux: `libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libgdk-pixbuf-2.0-dev`

## Project layout

```
src/
  App.tsx              scan orchestration, state, event listeners
  types.ts             shared TS types (mirrors the Rust wire format)
  lib/utils.ts         subnet parsing, service names, formatting, cn()
  components/
    Header.tsx         subnet/local IP display, scan controls, theme toggle
    HostList.tsx       host list grouped by change status
    HostDetail.tsx     per-host ports, banners, diff vs previous scan
    ScanProgressBar.tsx progress + ETA
    ui/                Button, Badge, Card, Progress, ScrollArea, Separator
src-tauri/src/lib.rs   scanning engine, banner probing, state persistence
```

Path alias `@/` maps to `src/` — configured in both `tsconfig.json` and
`vite.config.ts`; keep the two in sync.

## Notes and limitations

- **Fixed port list.** This is not a full port scanner; anything outside those six
  ports is invisible by design.
- **`/24` only.** Larger or multi-subnet networks are not covered.
- **150 ms connect timeout** is tuned for LAN. Over VPN or Wi-Fi it will produce
  false negatives.
- **Stop granularity.** Pending tasks abort immediately, but a host task already
  mid-probe runs to completion (worst case ~400 ms: connect + banner timeouts).
- Banner grabbing is best-effort and depends on the service announcing itself.

## Ideas for improvement

- Write `network_state.json` to the OS app-data directory instead of the working
  directory, which may not be writable in a packaged build.
- Configurable port ranges and concurrency limit.
- TLS-aware probing (ALPN/SNI) for 443 and 8443.
- Export results (CSV/JSON) and host naming via reverse DNS or mDNS.
