// Regression tests for scan-profile validation and import/export (issue #16/#17).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  validateProfile,
  exportProfilesJson,
  importProfilesJson,
  presetQuickDiscovery,
  presetStandardInventory,
  type ScanProfile,
} from "../profiles";

function profile(overrides: Partial<ScanProfile> = {}): ScanProfile {
  return {
    name: "home",
    targets: ["192.168.1.0/24"],
    ports: [22, 80, 443],
    timeoutMs: 1000,
    concurrency: 16,
    ...overrides,
  };
}

test("valid profiles normalize ports and trim names", () => {
  const check = validateProfile(profile({ name: "  home  ", ports: [443, 80, 443] }));
  assert.ok(!("error" in check));
  assert.equal(check.profile.name, "home");
  assert.deepEqual(check.profile.ports, [80, 443]);
});

test("rejects ambiguous and oversized targets", () => {
  assert.ok("error" in validateProfile(profile({ targets: ["192.168.1.5/24"] }))); // host bits set
  assert.ok("error" in validateProfile(profile({ targets: ["10.0.0.0/16", "10.1.0.0/16"] }))); // > 4096
  assert.ok("error" in validateProfile(profile({ targets: ["192.168.1.0/12"] }))); // too wide
  assert.ok("error" in validateProfile(profile({ targets: ["nope/24"] })));
  assert.ok("error" in validateProfile(profile({ targets: [] })));
});

test("rejects bad names, ports and limits", () => {
  assert.ok("error" in validateProfile(profile({ name: "  " })));
  assert.ok("error" in validateProfile(profile({ name: "x".repeat(41) })));
  assert.ok("error" in validateProfile(profile({ ports: [0, 80] })));
  assert.ok("error" in validateProfile(profile({ ports: [] })));
  assert.ok("error" in validateProfile(profile({ timeoutMs: 1 })));
  assert.ok("error" in validateProfile(profile({ concurrency: 999 })));
});

test("import/export round-trips and rejects bad files", () => {
  const profiles = [presetQuickDiscovery(["192.168.1.0/24"]), presetStandardInventory(["192.168.1.0/24"])];
  const json = exportProfilesJson(profiles);
  const back = importProfilesJson(json);
  assert.ok(!("error" in back));
  assert.equal(back.profiles.length, 2);
  assert.equal(back.profiles[0].name, "Quick discovery");
  assert.ok("error" in importProfilesJson("{not json"));
  assert.ok("error" in importProfilesJson(JSON.stringify({ schemaVersion: 99, profiles: [] })));
  assert.ok("error" in importProfilesJson(JSON.stringify({ schemaVersion: 1, profiles: [] })));
});

test("presets validate against the same rules", () => {
  for (const p of [presetQuickDiscovery(["192.168.1.0/24"]), presetStandardInventory(["192.168.1.0/24"])]) {
    assert.ok(!("error" in validateProfile(p)), p.name);
  }
});
