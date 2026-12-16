# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-16 (beta)

### Added

- **Docker image published to GitHub Container Registry with every release tag**: a slim headless image running the `--scan` companion mode (JSON report on stdout, exit 0/1) for cron/systemd-timer scheduled scans — `ghcr.io/mwbreur/network-scanner-ui:<tag>`; stable tags additionally get `:latest`. See README "Headless scans (cron / Docker)".

### Changed

- **Automated release workflow**: any `v*` tag now builds Tauri installers (Linux `.deb`/AppImage, Windows `.msi`, macOS `.dmg`) and attaches them to the GitHub release; prereleases are marked automatically for tags containing `-`.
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

[Unreleased]: https://github.com/mwbreur/network-scanner-ui/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mwbreur/network-scanner-ui/releases/tag/v0.1.0