# Security Policy

## Supported versions

Only the latest published release is supported for security fixes. Older releases should be upgraded before reporting an issue that may already be fixed.

The `main` branch may contain unreleased changes and should not be treated as a supported production release.

## Local data and credentials

Scan settings, profiles, and snapshots live in the per-user app-data directory; the app never falls back to the working directory for persistent data. The SNMP v2c community string is stored only in that directory (`snmp-settings.json`), written atomically with `0600` permissions on Unix (per-user ACLs on Windows). It is never returned to the UI, logged, or included in exported profiles/snapshots. An OS credential-store integration (Keychain / Credential Manager / Secret Service) is planned as a follow-up; until then, treat the app-data directory as sensitive local storage.

## Reporting a vulnerability

Please do not publish exploit details, sensitive network data, credentials, packet captures, or affected device information in a public issue.

If GitHub's private vulnerability reporting is enabled for this repository, use the **Report a vulnerability** option on the repository's Security tab. If that option is unavailable, contact the maintainer privately through GitHub and request a private reporting channel.

Please include:
- affected release/commit and operating system;
- a concise impact description;
- safe reproduction steps that do not expose third-party networks or devices;
- any relevant logs with credentials, IP-sensitive details, and secrets redacted.

There is no guaranteed response SLA. Please allow reasonable time for triage before following up.
