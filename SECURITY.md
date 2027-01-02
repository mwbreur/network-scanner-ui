# Security Policy

## Supported versions

Only the latest published release is supported for security fixes. Older releases should be upgraded before reporting an issue that may already be fixed.

The `main` branch may contain unreleased changes and should not be treated as a supported production release.

## Local data and credentials

Scan settings, profiles, and snapshots live in the per-user app-data directory; the app never falls back to the working directory for persistent data. On desktop, the SNMP v2c community string (#199) and the alert webhook URL (#209) are stored in the operating system's credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service); app storage keeps only a reference, the values are never returned to the UI, logged, or included in exported profiles/snapshots, and plaintext values saved by older versions are migrated automatically on first launch. Only the browser demo — or a desktop system where no credential store is available — falls back to local storage, and the UI labels that fallback when it happens. Treat the app-data directory as sensitive local storage regardless: it holds your device inventory.

## Reporting a vulnerability

Please do not publish exploit details, sensitive network data, credentials, packet captures, or affected device information in a public issue.

If GitHub's private vulnerability reporting is enabled for this repository, use the **Report a vulnerability** option on the repository's Security tab. If that option is unavailable, contact the maintainer privately through GitHub and request a private reporting channel.

Please include:
- affected release/commit and operating system;
- a concise impact description;
- safe reproduction steps that do not expose third-party networks or devices;
- any relevant logs with credentials, IP-sensitive details, and secrets redacted.

There is no guaranteed response SLA. Please allow reasonable time for triage before following up.
