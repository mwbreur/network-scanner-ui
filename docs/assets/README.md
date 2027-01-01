# README screenshots — capture guide (issue #208)

This folder will hold fresh screenshots of the current UI. Until the captures
below exist, the README keeps its illustration hero and a commented-out
placement block (search `README.md` for `#208`) ready to switch on.

**Do not embed `img/hostlist.png`.** It shows the old, much simpler UI.
`img/hero.png` and `img/pipeline.png` need the same freshness check before
any reuse; if they no longer match the app, replace or remove them in the
same change that adds the new screenshots.

## Golden rule: demo data only

Never screenshot a real network. Real hostnames, MAC addresses, IP layouts
and service banners are exactly what this tool exists to keep local.

Use the hosted browser demo — it runs a simulated network and shows a
**Demo mode** indicator:
<https://mwbreur.github.io/network-scanner-ui/>

- Keep the Demo mode indicator visible in at least the main screenshot, and
  say "demo data" in the alt text (ready-made below), so nobody mistakes the
  simulated devices for a real scan.
- Before committing, zoom in and check: no real hostname, username, webhook
  URL, notification, or OS taskbar/dock content in frame. Crop to the app
  window only.

## What to capture

Window size **1440×900** (or 1600×1000), browser zoom 100%, PNG.
Run a demo scan first so every view is populated.

| File | View | Notes |
| --- | --- | --- |
| `screenshot-inventory.png` | Device inventory table after a scan | The main README image. Sort so a mix of device types/vendors/ports is visible; Demo mode indicator in frame. |
| `screenshot-topology.png` | Topology view | Second README image. Expand one subnet group so the grouping reads clearly. |
| `screenshot-device-details.png` | Device details for one demo host | Optional third image (features section). Pick a host with services/TLS data. |
| `social-preview.png` | Crop of the inventory shot | Exactly **1280×640**. Keep the app title + a few device rows readable; this is uploaded in repo Settings → General → Social preview, not embedded in the README. |

Optional: a short GIF of a demo scan running (≤ 5 MB, same demo-data rule)
can replace the topology still if it stays legible at README width.

## Alt text (copy exactly)

- Inventory: `Network Scanner device inventory with demo data: a table of discovered devices with addresses, vendors, open ports and last-seen times`
- Topology: `Network Scanner topology view with demo data: devices grouped by subnet in an interactive map`
- Device details: `Network Scanner device details with demo data: services, banners and TLS certificate information for one simulated host`

## Switching the README on

1. Add the PNG files to this folder.
2. In `README.md`, find the `#208` comment block near the top, remove the
   comment wrapper, and keep the two `<img>` lines (they already point at
   the filenames and alt text above).
3. Remove or replace the stale `img/hostlist.png` (and `img/hero.png` /
   `img/pipeline.png` if stale), and update the project-structure listing.
4. Upload `social-preview.png` via Settings → General → Social preview.
5. Close #208.
