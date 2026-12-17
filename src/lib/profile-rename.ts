// Rename-by-stable-identity for scan profiles (issue #92).
//
// The panel used to locate the edited profile by its CURRENT name, so renaming
// missed the entry entirely and pushed a second profile for the same targets -
// duplicate device/subnet coverage instead of an update. Rename now keys on
// the profile's ORIGINAL name (captured when editing opens) and refuses to
// collide with any other profile's name. Pure + unit-tested; the panel just
// wires it in.

import type { ScanProfile } from "./profiles";

export type RenameResult =
  | { ok: true; profiles: ScanProfile[] }
  | { ok: false; error: string };

export function renameProfile(
  profiles: ScanProfile[],
  originalName: string,
  renamed: ScanProfile,
): RenameResult {
  const idx = profiles.findIndex((p) => p.name === originalName);

  if (idx >= 0) {
    // Renaming onto someone else's name is a collision - refuse it.
    if (renamed.name !== originalName &&
        profiles.some((p, i) => i !== idx && p.name === renamed.name)) {
      return { ok: false, error: `A profile named "${renamed.name}" already exists.` };
    }
    const next = [...profiles];
    next[idx] = renamed;
    return { ok: true, profiles: next };
  }

  // Defensive: original vanished (edited externally). Treat as an add, still
  // blocking exact-name duplicates.
  if (profiles.some((p) => p.name === renamed.name)) {
    return { ok: false, error: `A profile named "${renamed.name}" already exists.` };
  }
  return { ok: true, profiles: [...profiles, renamed] };
}
