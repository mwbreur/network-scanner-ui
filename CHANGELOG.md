# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- feat(alerts) #209 — the webhook URL is stored in the OS credential store instead of plaintext local storage (mirroring the SNMP community #199), with automatic migration of existing URLs, a write-only settings field, and delivery that never exposes the URL to the renderer. Local storage remains only as a labelled fallback (browser demo / no credential store available).
- feat(snmp) #199 — the SNMPv2c community string is stored in the OS credential store instead of plaintext app storage, with hardened persistence. (#199, PR #204, PR #205)
- docs — README Download section, issue/PR templates, and `npm ci` in the
  README install steps (#207); screenshot capture pack and README
  placement prepared for #208 (#210); PayPal donation link (#213).
- docs — `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) and an
  issue-template config linking private security reporting; CONTRIBUTING
  now describes the branch/PR flow, where to ask questions, and the
  spare-time review pace. README Download notes that `v0.1.7` predates
  the credential-store changes above (release tracked in #217).

### Fixed
- SECURITY.md credential-storage section updated for the shipped OS
  credential store (SNMP community #199, webhook URL #209) — it still
  described the pre-#199 plaintext-file storage as current. README project
  structure now lists `advanced.rs`, `snmp.rs`, `webhook.rs`, `mdns.rs`
  and `ssdp.rs`. Dependabot now also covers npm and Cargo dependencies
  (grouped minor/patch, weekly); previously only workflow actions were
  watched. (#216)
- fix(snmp) — the UDP socket is bound by the target's address family, so IPv6 SNMP targets no longer fail against an IPv4-bound socket. (PR #203)
- fix(snmp) — `allow(dead_code)` on `PduKind::GetNext` so the strict clippy gate passes. (PR #202)
- fix — hardened network parsers and persistence, and stabilised the macOS CI lane. (PR #187)

### Changed
- docs — added `SECURITY.md` and `CONTRIBUTING.md` guides. (PR #196)
- docs — README declares the actual Node.js minimum required by Vite 8 (`^20.19.0` or `>=22.12.0`). (PR #189)
- ci(deps) — bumped GitHub Actions: docker/login-action 3.7.0 → 4.8.0 (#185), docker/setup-buildx-action 3.12.0 → 4.4.1 (#181), actions/deploy-pages 4.0.5 → 5.0.1 (#184), actions/configure-pages 5.0.0 → 6.0.0 (#183), actions/setup-node 4.4.0 → 7.2.0 (#182).

## [0.1.7] - 2026-12-22

- feat(inventory) #170 — administration-grade device table alongside the host cards: dense sortable view with configurable columns (IP, hostname, alias, MAC, vendor, type, OS/fingerprint, ports, latency, first/last seen, status, subnet, discovery source), cross-field search plus AND/OR filters, saved views persisted locally and exportable, bulk selection actions (tag, type, export, rescan, acknowledge), keyboard-accessible details pane. Filter composition and migration covered by tests. (#170, PR #176)
- feat(ipv6) #172 — large-prefix discovery no longer relies on the first 512 addresses: candidates enriched from the OS IPv6 neighbour cache and interface address tables, explicit address lists importable via profiles, per-source provenance counts and an honest coverage report that never presents a capped sample as complete. The MAX_PREFIX_ADDRS safety cap stays. (#172, PR #177)
- feat(discovery) #169 — opt-in read-only SNMP inventory: hand-rolled BER codec (no new runtime dependency), curated system-OID catalogue plus custom read-only OIDs, timeout/retry policy, and explicit unsupported/unauthenticated/timed-out/empty states. SNMPv3 sits behind an OS credential-store hook (reports unsupported until wired; never plaintext); every enriched field shows source, timestamp and confidence. (#169, PR #178)
- feat(monitoring) #171 — configurable alert rules (subnet/device-tag, service/port, TLS expiry window, missed-scan streaks) with severity, cooldown and dedup; desktop + generic webhook channels with a test action and redacted secrets; scan-comparison screen for added/removed/changed devices, ports and certificates; HTML/CSV/JSON diff reports stamped with scope and incomplete-data status; delivery history with visible failures. Local-first by default. (#171, PR #179)
- feat(scan) #168 — Advanced Scan configuration: TCP connect/banner timeouts with presets, bounded host and per-host probe concurrency validated in Rust, UDP probes for common services distinguishing open/closed/filtered-unknown (silence is never reported as closed), port presets with import/export, exclusion ranges and scope confirmation; everything round-trips through profiles. (#168, PR #180)
- fix(ui) #166 — Scan Settings dialog scrolls internally so footer buttons stay reachable on small screens. (#166, PR #174)
- feat(scheduler) #167 — schedule time, cadence and scan profile exposed in the settings panel. (#167, PR #175)

## [0.1.6] - 2026-12-20

- fix(rustls) #167 — the process-wide crypto provider is pinned to ring at startup (`CryptoProvider::install_default`); feature unification had left aws-lc-rs compiled alongside ring and rustls' auto-pick panicked, killing the app when any scanned host had port 443 open (the field crash log caught it). (#167)
- fix(profile-scan) #167 — black screen after clicking Scan on a saved profile: the Rust `PreflightSummary` arrives snake_case while the confirm dialog reads camelCase, so a mid-render TypeError unmounted React. A tolerant wire mapper normalizes both casings; regression tests cover it. (#167)
- feat(profile-scan) #167 — port lists accept ranges alongside singles (`1-2000` now works), with the expanded set capped at 4096 ports counted after expansion. (#167)
- feat(host-detail) #167 — an open button appears on hosts with port 80/443 and hands `http://host:port` to the OS default browser via tauri-plugin-opener; a copy-IP button sits beside the address. (#167)
- audit — backend panic-surface audit confirmed zero unwinding panic sites reachable from UI clicks beyond the rustls one fixed here.

## [0.1.5] - 2026-12-20

- fix(windows) #164 — console-window storm gone: every external tool spawn (ipconfig, arp, scutil, schtasks, ping) runs with CREATE_NO_WINDOW via a hide_console() wrapper, and system resolvers are read once per app run behind an OnceLock instead of re-spawning ipconfig /all per DNS lookup (~250 hidden spawns eliminated per scan). (#164)
- fix(host-detail) #163 — the port list is one scroll pane again: nested per-row/per-banner scrollers are removed so hosts with many ports scroll fully; regression test drives the exact reported case (9+ ports, banner open) headless. (#163)
- fix(nsis) #162 — the Windows adapter-chain walk bounds its pointer increments to the allocated buffer, killing the intermittent segfault on long adapter chains in the installer/uninstaller path. (#162, #160)
- feat(diagnostics) — panics now append location + payload to `network-scanner-ui-crash.log` in the temp dir and stderr, so field crashes leave a trail instead of vanishing.

## [0.1.4] - 2026-12-19

- fix(release) — src-tauri default-run pins the app binary so `tauri dev/build` never picks ifdiag over the GUI.
- fix(scan-state) #159/#161 — persist scan state atomically (tmp file + rename), so a killed process can't leave a truncated inventory behind. (#161)
- ci(#149) — all GitHub Actions pinned to immutable SHAs plus dependabot upkeep. (#152)
- ci(#148) — SHA256SUMS integrity manifest attached to every release; signing prerequisites documented. (#158)
- docs(#147) — MIT LICENSE file, manifest license field, README redistribution terms. (#151)
- fix(#140) — bounded sa_len reads in ipv6_discover_bsd (macOS SIGSEGV hardening) + forensics notes + opt-in live-walk tests. (#150)
- deps — tauri-action 1.0.0, checkout 7.0.1, metadata-action 6.2.0, upload-pages-artifact 5.0.1, build-push-action 7.4.0 (#153-#157).

## [0.1.3] - 2026-12-19

### Fixed
- **Release version gate (#121)**: `release.yml` now fails the build when the pushed tag disagrees with any version field (`package.json`, `Cargo.toml`, `Cargo.lock`, `tauri.conf.json`). This prevents a repeat of **v0.1.2, whose bundles shipped labeled 0.1.1** — the tag bumped only `package.json`, while tauri-action derives the bundle label from the Rust-side versions. All version fields are now aligned for the next release.
- **macOS getifaddrs memory safety — mitigated, root cause still tracked (#140, #142, #143)**: raw sockaddr reads in the BSD IPv6 discovery backend are now bounded by each entry's declared `sa_len`, entries whose allocation is too small for their address family are skipped instead of over-read, and caller-chosen lifetimes were repaired so the module compiles on macOS runners. A diagnostic test walks the chain and reports each interface's name/`sa_len`/family. The macOS `cargo test` SIGSEGV nevertheless persists and stays open under **#140**; the macOS lane is advisory (see *Changed*), so it blocks neither merges nor releases.
- **Frontend hardening cluster (#126, #128)**: scan-target libraries now validate CIDRs strictly before any network call is issued; persisted snapshot/history payloads tolerate camelCase↔snake_case drift and salvage readable rows from corrupted files instead of emptying the inventory; CSV imports accept a leading UTF-8 BOM; monitoring-alert pruning is bounded by the retention window; and demo-mode data flows through an injected adapter so browser demos can never touch the persistent store.
- **Backend hardening cluster (#127)**: `libc_getuid` returns `Result` everywhere — the misleading `unsafe` wrapper is gone and the four macOS scheduler call sites propagate errors instead of silently falling back to uid 0; the unused `tauri-plugin-shell` attack surface was dropped entirely; Linux scheduled-scan unregister now surfaces `systemctl disable`/`daemon-reload` failures matching macOS parity; a corrupt state file is reported loudly instead of being silently replaced by an empty inventory (regression test included); and one shared `persistent_base_dir()` replaces three silent working-directory fallbacks with a loud warning.

### Changed
- **Docker image hardened (#130)**: base images are digest-pinned, manifests are copied before `npm ci` so the dependency layer caches, the Rust toolchain is pinned, the image runs unprivileged (`USER scanner`), and `.dockerignore` gaps are closed.
- **CI pipelines hardened (#131)**: concurrency groups and `timeout-minutes` added across ci/release/docker workflows; rustfmt enforcement plus clippy quality gates; `tauri-action` pinned to v0.6.2; the best-effort macOS bundle outcome is surfaced through a release-summary job instead of disappearing silently.
- **macOS runner lane made advisory**: the macOS Rust check/tests run as a separate workflow and were removed from the branch-protection required contexts; the required gates remain *Frontend build*, *Rust tests* and *Rust check & tests (windows-latest)*. An advisory macOS failure therefore no longer impedes merging or release builds.

## [0.1.2] - 2026-12-18

### Fixed
- Stop now cancels the WHOLE scan pipeline (#117): once the user stops, the remaining IPv6 prefix sweeps and post-scan multicast discovery are skipped, while the partial result is still recorded as "cancelled" preserving the inventory baseline. The backend gains a whole-scan `user_stopped` token that later prefix invocations cannot clear (they reject with an immediately-cancelled result); a fresh IPv4 launch resets it. Regression tests on both sides (frontend stop-policy scenarios, Rust start-gate matrix).
- CI now EXECUTES the Rust test suite on Windows and macOS runners instead of compile-checking only (#118) — platform-specific adapter enumeration and scheduler code is verified by running. Results surface as workflow pass/fail status only; no per-platform result artifacts are uploaded or published.
- First execution of the suite on Windows runners surfaced a test-side mismatch — the
  wide-name matcher assertions now pass mutable pointers matching the Windows API shape.

### Docs
- Clarified the effective CIDR size under the profile target cap in the README (#116): /16–/30 accepted, combined maximum 4,096 addresses per profile (largest single CIDR that fits is /20).

## [0.1.1] - 2026-12-17

Promoted from the 2026-12-16 prerelease (`v0.1.1-beta`); installers attach automatically via the release workflow for plain `vX.Y.Z` tags.

### Added

- **Docker image published to GitHub Container Registry with every release tag**: a slim headless image running the `--scan` companion mode (JSON report on stdout, exit 0/1) for cron/systemd-timer scheduled scans — `ghcr.io/mwbreur/network-scanner-ui:<tag>`; stable tags additionally get `:latest`. See README "Headless scans (cron / Docker)".
- **Read-only mDNS + SSDP device discovery** (#46): passive listeners surface local devices that provide no useful TCP responses.

### Changed

- **Automated release workflow**: any `v*` tag now builds Tauri installers (Linux `.deb`/AppImage, Windows `.msi`, macOS `.dmg`) and attaches them to the GitHub release; prereleases are marked automatically for tags containing `-`.

### Fixed

- **IPv6 decode robustness** (#103): BSD `sockaddr` decoding, alignment-free Windows interface reads and subnet-mask clamping above /128 (#80, #81, #82).
- **Rust parser hardening** (#104): OID length/overflow guards, TLS SNI and certificate-day parsing, scheduler quoting.
- **Identity** (#105, #106): MAC-key normalization on inventory import; registry reconciliation unions evidence instead of overwriting (#86, #87).
- **API/export** (#107): shared wire-case mappers and a CSV `lastSeen` guard (#88, #89).
- **Profiles/alerts** (#108): validate-on-import and per-bucket TLS cooldown tests (#90, #91).
- **UI** (#109): rename-by-id profiles, fingerprint state reset on host switch, topology click-vs-drag gating (#92, #93, #94).
- **Scan lifecycle** (#102, #98): App.tsx generation/cancellation race guards (#79) and a symmetric IPv4/IPv6 busy gate (#73).
- **Scheduler** (#96, #97): stored-schedule validation and bounded weekly weekday loop; launchctl failures surfaced and registration derived from launchd state itself (#74).
- **Companion CLI** (#100): malformed arguments error out instead of silently launching the GUI (#75).
- **Settings** (#101): settings-reset behavior and scheduler-panel layout (#77).
- **Discovery** (#99): `all_targets_local` uses true CIDR containment instead of first-three-octets matching.
- **Release tooling**: Tauri npm/Cargo version alignment so the release gate passes (7c78536).
- **systemd scheduling** (#111): ExecStart values containing `%` are refused — percent-specifier hazard in unit files.
- **Profile targets** (#112): CIDR prefixes must be canonical digits; signed or leading-zero forms are rejected like the frontend validator.
- **History display** (#113): baseline classification moved from a ref to React state so status badges re-render immediately.

## [0.1.0] - 2026-12-16 (beta)

First public beta of the Tauri network scanner: inventory, scanning, monitoring and identity management across IPv4 and IPv6. Desktop bundles are built manually with `npm run tauri build`; the GitHub prerelease carries source-level artifacts while packaging is finalized.

### Added

- Stable MAC-keyed device identities with aliases and IP history (#53, closes #48).
- Identity management tab: merge/split of device records with an audit trail, plus inventory export/import (#66, closes #54).
- Cross-platform IPv6 interface discovery for Windows and macOS (#38, closes #36) with real DNS PTR lookups.
- Bounded parallel IPv6 probing; stopping a scan cancels in-flight work and returns partial results (#68, closes #56).
- Per-schedule run ledger for scheduled scans (#40).
- Headless `--scan` companion mode so OS-native schedulers (cron, Task Scheduler, launchd) can run scans while the app is closed (#69).
- Opt-in UI toggle and last-run display for scheduled scans (#71).
- Web demo deployed to GitHub Pages via CI (#49), with demo CIDR targets (#44).

### Fixed

- Enumerate the local IPv4 adapter even when no public route exists (#67).
- Annotation editor resets when the selected device identity changes (#60).
- DNS handling of compressed names and IPv6 resolvers (#58).
- Bounded concurrency for DNS/TLS enrichment with cancellable pools (#52/#43).

### Security

- Reject multicast MAC addresses as device identity keys (#62).
- Validate snapshot IDs and paths before deletion (#57).
- OS-resolver resolution and DNS pointer-decode hardening (#51).

[Unreleased]: https://github.com/mwbreur/network-scanner-ui/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/mwbreur/network-scanner-ui/releases/tag/v0.1.2
[0.1.1]: https://github.com/mwbreur/network-scanner-ui/releases/tag/v0.1.1
[0.1.0]: https://github.com/mwbreur/network-scanner-ui/releases/tag/v0.1.0
