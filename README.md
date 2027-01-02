# Network Scanner

<p align="center">
  <img src="img/network-overview.svg" alt="Network Scanner overview showing a scanner connected to computers, servers and smart devices" width="100%" />
</p>

<p align="center">
  <strong>Discover devices. Understand services. Keep track of what changes.</strong><br />
  A local-first desktop network inventory and monitoring tool built with Tauri 2, React 19, TypeScript and Rust.
</p>

<p align="center">
  <a href="https://github.com/mwbreur/network-scanner-ui/releases/latest"><strong>Download the desktop app</strong></a> ·
  <a href="https://mwbreur.github.io/network-scanner-ui/">Try the browser demo</a> ·
  <a href="https://github.com/mwbreur/network-scanner-ui/issues">Report a bug or request a feature</a>
</p>

<!-- Screenshot placement for issue #208: once the captures described in
     docs/assets/README.md exist, delete this comment wrapper and keep the
     two image lines. Do not embed img/hostlist.png — it shows the old UI.
<p align="center">
  <img src="docs/assets/screenshot-inventory.png" alt="Network Scanner device inventory with demo data: a table of discovered devices with addresses, vendors, open ports and last-seen times" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screenshot-topology.png" alt="Network Scanner topology view with demo data: devices grouped by subnet in an interactive map" width="100%" />
</p>
-->

Network Scanner scans networks you are authorised to assess and turns the results into a searchable device inventory. The desktop app uses a native Rust scanning engine. The hosted browser demo uses simulated data because browsers cannot open arbitrary TCP sockets.

## At a glance

- **IPv4 discovery:** configurable CIDR targets, bounded concurrency, custom ports and timeouts.
- **IPv6 discovery:** local interface-prefix discovery, scoped link-local addresses and reverse-DNS lookups.
- **Device intelligence:** service banners, reverse DNS, MAC/OUI data where available, latency, TLS certificates and passive fingerprints.
- **Topology:** interactive layer-3 inventory view grouped by subnet.
- **History:** scan comparisons, immutable snapshots and per-device appearance timelines.
- **Monitoring:** alerts for new devices, offline devices, service changes and expiring TLS certificates.
- **Automation:** reusable scan profiles and optional in-app recurring schedules.
- **Export:** CSV, JSON and self-contained HTML reports; scan profiles can be imported/exported as JSON.

## Download

Installers for each release are on the
[GitHub Releases page](https://github.com/mwbreur/network-scanner-ui/releases/latest):
Windows and Linux bundles are built for every `v*` tag, and a macOS `.dmg`
is built best-effort (a release can occasionally ship without it). Pick the
asset for your platform from the latest release — no Node, Rust or build
tools needed.

Two things to expect:

- **Builds are currently unsigned** (no code-signing/notarization yet), so
  Windows SmartScreen and macOS Gatekeeper will warn on first launch. That
  warning is expected for now; only continue if you downloaded from this
  repo's Releases page.
- Each release includes a `SHA256SUMS.txt` manifest. Verify your download
  against it (`sha256sum -c SHA256SUMS.txt` on Linux/macOS,
  `Get-FileHash` on Windows) if you want to confirm the file is untampered.

Note: the latest published release is `v0.1.7`. The OS credential-store
changes for the SNMP community and alert webhook URL described below are
on `main` but not in `v0.1.7` yet; cutting `v0.1.8` is tracked in
issue #217.

Prefer containers or scheduled scans? See
[Headless scans (cron / Docker)](#headless-scans-cron--docker). Building
from source is covered under [Running locally](#running-locally).

## Demo

The [hosted browser demo](https://mwbreur.github.io/network-scanner-ui/) lets you explore the interface without installing the desktop app. It runs a simulated network and displays a **Demo mode** indicator. It does not scan the network of the device viewing the page.

Use the native desktop build for real network discovery. Desktop scan results and history are stored locally in the application's data directory.

## Features

### Network discovery

**IPv4**
- Scan one or more IPv4 CIDR targets. Prefix lengths /16 through /30 are accepted, with a combined maximum of 4,096 target addresses per profile (so a single /16 is rejected by the cap; the largest single CIDR that fits is /20).
- Probe up to 256 unique TCP ports using bounded host concurrency.
- Configure connection timeouts from 50 ms to 10 seconds and tune concurrency within the backend's safety limit.
- Stream scan progress to the interface and stop an active IPv4 scan.
- On supported systems, use ARP-table observations to include responding devices that have no open TCP ports.

**IPv6**
- Discover local IPv6 prefixes from operating-system network interfaces.
- Scan selected prefixes with a hard cap of 512 enumerated addresses per prefix.
- Handle link-local addresses with the selected interface scope and perform IPv6 reverse-DNS lookups.
- IPv6 probing runs with bounded parallel probes; stopping a scan cancels in-flight work and returns the partial results gathered so far (#68).
- Stopping a scan halts the WHOLE pipeline (#117): remaining IPv6 prefix sweeps and post-scan
  multicast discovery are skipped, and the partial result is still recorded as "cancelled"
  so the inventory baseline stays intact.

**Passive discovery**
- Read-only mDNS and SSDP listeners surface local devices that do not answer TCP probes (#46).

### Device details and identification

For discovered hosts, the scanner can collect:
- Open TCP ports and best-effort service banners.
- Hostnames from the local hosts file or reverse DNS.
- MAC addresses from the system ARP table where supported, plus vendor attribution from built-in OUI data.
- Minimum observed TCP connect latency.
- TLS certificate details for discovered HTTPS listeners, including expiry information.
- Device fingerprint evidence inferred from available network information.

The inventory can associate observations across changing IP addresses when a usable unicast MAC address is available. Randomized, invalid or unsuitable MAC addresses are not treated as stable hardware identities. Devices without a reliable MAC fall back to IP-based identity. User annotations can add a friendly name, device type and tags.

The identity management tab supports merging and splitting device records with an audit trail of every change, plus exporting and importing the inventory (#54, #66). Multicast MAC addresses are rejected as identity keys.

### Topology

The topology view groups discovered devices by subnet and draws an interactive layer-3 inventory map. It supports search by IP, hostname or vendor; filtering by scan-change status; zooming, panning and fitting; selecting a device to open its details; and a keyboard-accessible grouped-list fallback.

The diagram represents inferred inventory relationships and subnet grouping. It is not a physical wiring map or a verified switch/router topology.

### History, snapshots and schedules

- Scan history tracks added, modified, unchanged and removed hosts.
- Immutable snapshots preserve scan results for later comparison.
- Snapshot retention is configurable (default 20, maximum 200).
- The Devices history view aggregates first-seen, last-seen and appearance counts without retaining every full snapshot in memory.
- Optional in-app schedules can run scans on a recurring basis while the application is running, with an opt-in UI toggle and last-run display (#71).
- Each schedule keeps a run ledger of its past runs (#40).
- A headless `--scan` companion mode lets OS-native schedulers (cron, Task Scheduler, launchd) run scans while the desktop app is closed (#69).

Cancelled or failed scans are distinguished from complete snapshots so an interrupted scan is not mistaken for proof that every missing device went offline.

### Headless scans (cron / Docker)

The companion CLI runs ONE scan and exits — JSON report on stdout, exit 0/1, so cron or systemd timers own the scheduling:

```bash
network-scanner-ui --scan --subnet 192.168.1.0/24 --ports 22,80,443
```

Every release also publishes a container image to GitHub Container Registry for scheduled headless scans on the network you want to survey:

```bash
docker run --rm --network=host --cap-add=NET_RAW \
  ghcr.io/mwbreur/network-scanner-ui:latest \
  --scan --subnet 192.168.1.0/24
```

Scanning uses the host network stack (ARP tables, local interfaces, resolver), so run with `--network=host` and the `NET_RAW` capability on the box you want surveyed. The GUI itself is not containerized; installers cover the desktop app.

### Monitoring alerts

The alert timeline can report new devices, devices missing for a configurable number of consecutive scans, changes to observed services, and TLS certificates approaching expiry. Alerts can be acknowledged or cleared. Configurable cooldowns reduce repeated notifications, and desktop notifications are optional subject to operating-system permission.

### Alert rules, channels and diff reports (#171)

- **Configurable rules**: subnet prefix, device tag, open port, service banner substring, TLS expiry window (days) and consecutive-missed-scans threshold. Each rule carries a severity (info/warning/critical), cooldown and optional quiet-hours respect; dedup keys suppress repeat firings inside the cooldown window.
- **Channels**: desktop notifications (Tauri notifier, OS permission required), in-app toasts as fallback, and an optional generic webhook JSON POST. Every channel has an independent test action in the Monitoring Alerts panel.
- **Delivery history**: every attempt is recorded with redacted target, attempt count and status (`delivered`/`retrying`/`failed`); failed deliveries are retryable without duplicating alert spam (one record per firing+channel).
- **Scan comparison screen**: snapshot pairs show added/removed devices and changed ports/services/certificates. Incomplete (cancelled/failed) scans never imply device removals — the diff marks data incomplete instead.
- **Diff reports**: export any comparison as HTML, CSV or JSON; each report documents generation timestamp, both scan scopes and incomplete-data status.
- **Security & privacy**: local-first default — nothing is sent anywhere until a webhook URL is explicitly configured. Secret-bearing values (`token=`, `password=`, userinfo passwords) are redacted from logs, delivery history and exports. On desktop, the webhook URL is stored in the operating system's credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service), the same place as the SNMP community; app storage keeps only a reference and the host name, and the settings field is write-only. A URL saved by an older version is migrated automatically on first launch. Only the browser demo — or a desktop system where no credential store is available — falls back to local storage, and the alerts panel says so when that happens.

### Export and configuration

- Export inventory results as CSV, JSON or a self-contained HTML report.
- Create, edit, duplicate and delete scan profiles.
- Import and export scan profiles as JSON.
- Start from Quick Discovery and Standard Inventory presets.

## How a scan works

1. Choose a scan profile or configure the target network, ports, timeout and concurrency.
2. The native backend validates the requested limits.
3. IPv4 targets are probed concurrently with TCP connection attempts. Successful connections are recorded as open ports and may be followed by best-effort banner reads.
4. HTTP ports use an HTTP request to solicit response headers. HTTPS listeners are inspected separately with a TLS handshake.
5. The backend enriches results with available local network information such as ARP/MAC data, hostnames, vendor attribution and latency. DNS and TLS enrichment use bounded worker pools.
6. Results are returned to the UI, compared with prior inventory and made available to history, topology and alert views.

The desktop scanning path does not require a cloud service. Reverse lookups use the machine's configured local resolver; a public DNS resolver is not substituted when local resolver information is unavailable.

## Running locally

### Requirements

- Node.js `^20.19.0` or `>=22.12.0` (required by Vite 8).
- Rust stable toolchain.
- Platform prerequisites for Tauri 2 and its WebView:
  - **Linux:** WebKitGTK 4.1 and the GTK development packages required by Tauri. See the [Tauri Linux prerequisites](https://v2.tauri.app/start/prerequisites/#linux).
  - **Windows:** Microsoft C++ Build Tools and WebView2 Runtime.
  - **macOS:** Xcode Command Line Tools.

### Install dependencies

```bash
npm ci
```

### Run the desktop app in development

```bash
npm run tauri dev
```

### Build a production desktop bundle

```bash
npm run tauri build
```

### Run frontend checks

```bash
npm run build
npm test
```

The build command runs the TypeScript compiler and Vite production build. The test command runs the repository's TypeScript test suite.

## Project structure

```
src/
  App.tsx                  Main UI and scan orchestration
  components/              Device details, topology, history, alerts and settings
  hooks/                   In-app schedule runner and alert-related hooks
  lib/                     Frontend domain logic and tests
  types.ts                 Shared frontend/backend data types

src-tauri/
  src/lib.rs               Tauri commands and IPv4 scan orchestration
  src/main.rs              Entry point; dispatches companion vs. GUI mode
  src/companion.rs         Headless --scan mode for OS-native schedulers
  src/scheduler.rs         Schedule definitions and run ledger
  src/ipv4_discover.rs     Local IPv4 adapter enumeration without a public route
  src/ipv6_discover.rs     Cross-platform interface discovery (BSD/Windows variants)
  src/discovery.rs         Hostname, ARP, MAC and vendor enrichment
  src/dns.rs               DNS packet parsing and resolver helpers
  src/ipv6.rs              IPv6 prefix discovery and scanning
  src/profiles.rs          Profile validation and target expansion
  src/snapshots.rs         Snapshot persistence, retention and timelines
  src/fingerprint.rs       Device fingerprinting
  src/advanced.rs          Advanced Scan validation (timeouts, concurrency, UDP probes)
  src/snmp.rs              Read-only SNMP inventory + credential-store community
  src/webhook.rs           Alert webhook delivery (credential-store URL)
  src/mdns.rs / ssdp.rs    Passive multicast discovery listeners
  src/tls.rs               TLS certificate inspection
  capabilities/            Tauri permissions
  icons/                   Application icons

img/
  network-overview.svg     README network illustration
  hero.png                 Existing project hero image (check freshness, #208)
  hostlist.png             Legacy host-list screenshot — stale, do not embed (#208)
  pipeline.png             Scan pipeline illustration (check freshness, #208)

docs/assets/               Screenshot capture guide + future README screenshots (#208)
```

## Current limitations and roadmap

Network Scanner is actively evolving. The following capabilities are not currently provided or have known limitations:

- **Multicast discovery depth:** mDNS/SSDP discovery shipped as read-only listeners (#46); actively interrogating discovered services is not implemented.
- **No built-in background daemon:** scheduled scans run while the app is open or via the `--scan` companion mode under an OS-native scheduler; there is no bundled service/daemon of its own.

Other practical boundaries:
- TCP probing is not a full vulnerability assessment and does not prove that a host is secure.
- ARP-based host discovery depends on platform and network conditions; it is not a universal substitute for ICMP or multicast discovery.
- Banner and fingerprint results are best-effort. Services may not announce themselves, and inferred device roles/vendors can be incomplete.
- IPv6 prefix scans are intentionally capped to avoid accidentally expanding enormous address spaces.

## Contributing

Bug reports, reproducible findings and focused pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites and development checks, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community standards. For security-sensitive reports, do not post exploit details or sensitive network/device data publicly; follow [SECURITY.md](SECURITY.md) for private reporting guidance.

Before submitting a change, run:

```bash
npm run build
npm test
```

For Rust-side changes, also run the Rust tests from src-tauri:

```bash
cd src-tauri
cargo test
```

The CI pipeline executes this Rust suite on Windows and macOS runners as well (#118),
so platform-specific adapter enumeration and scheduling code is verified by running,
not merely compiled.

The macOS lane is intentionally advisory: it runs as its own workflow and is excluded
from the required status checks, so its outcome never gates a merge or a release.
The macOS interface-walk SIGSEGV (tracked under #140) is resolved: production reads are
bounded by declared sa_len, and the live-walk tests are opt-in via NSUI_LIVE_IFDISCOVER=1
because some runners deliver malformed interface chains.

## Support

Network Scanner is a hobby project and free to use. If you enjoy it and would like to chip in towards development time and hosting, you can [donate via PayPal](https://paypal.me/MichielBreur) — entirely optional, and much appreciated.

## License

This project is released under the MIT License — see [LICENSE](LICENSE). You may use,
copy, modify, merge, publish, distribute, sublicense and sell the software, provided the
copyright and permission notice are retained. The software is provided "as is", without
warranty of any kind.
