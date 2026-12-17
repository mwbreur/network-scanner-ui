// Rename-by-stable-identity rules (issue #92).
import { test } from "node:test";
import assert from "node:assert/strict";
import { renameProfile } from "../profile-rename";
import type { ScanProfile } from "../profiles";

const p = (name: string, targets: string[]): ScanProfile => ({
  name, targets, ports: [80], timeoutMs: 1000, concurrency: 8,
});

test("renaming updates the entry in place - no duplicate profile", () => {
  const profiles = [p("home", ["192.168.1.0/24"]), p("office", ["10.0.0.0/24"])];
  const result = renameProfile(profiles, "home", p("homelab", ["192.168.1.0/24"]));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.profiles.length, 2); // updated, not re-added
  assert.equal(result.profiles[0].name, "homelab");
  assert.deepEqual(result.profiles[0].targets, ["192.168.1.0/24"]);
  assert.equal(result.profiles[1].name, "office");
});

test("renaming onto another profile's name is refused", () => {
  const profiles = [p("home", ["192.168.1.0/24"]), p("office", ["10.0.0.0/24"])];
  const result = renameProfile(profiles, "home", p("office", ["192.168.1.0/24"]));
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.ok(result.error.includes("already exists"));
});

test("same-name save is an update of that same profile", () => {
  const profiles = [p("home", ["192.168.1.0/24"])];
  const result = renameProfile(profiles, "home", p("home", ["192.168.2.0/24"]));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.profiles.length, 1);
  assert.deepEqual(result.profiles[0].targets, ["192.168.2.0/24"]);
});

test("vanished original falls back to add, still blocking exact duplicates", () => {
  const profiles = [p("home", ["192.168.1.0/24"])];
  const dup = renameProfile(profiles, "ghost", p("home", ["10.0.0.0/24"]));
  assert.equal(dup.ok, false);
  const fresh = renameProfile(profiles, "ghost", p("newnet", ["10.0.0.0/24"]));
  assert.equal(fresh.ok, true);
  if (!fresh.ok) return;
  assert.equal(fresh.profiles.length, 2);
});
