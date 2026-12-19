# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **Release version gate (#121)**: `release.yml` now fails the build when the pushed tag disagrees with any version field (`package.json`, `Cargo.toml`, `Cargo.lock`, `tauri.conf.json`). This prevents a repeat of **v0.1.2, whose bundles shipped labeled 0.1.1** — the tag bumped only `package.json`, while tauri-action derives the bundle label from the Rust-side versions. All version fields are now aligned for the next release.
- **macOS getifaddrs memory safety (#140)**: every raw sockaddr read in the BSD IPv6 discovery backend is now bounded by the entry's declared `sa_len`, so private runner interfaces (awdl0/llw0/utun*) whose allocations are smaller than `sizeof(sockaddr_in6)` are skipped instead of over-read — this was the SIGSEGV that killed the macOS `cargo test` run. A diagnostic test walks the chain and prints each entry's name/sa_len/family so CI can see runner oddities.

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
