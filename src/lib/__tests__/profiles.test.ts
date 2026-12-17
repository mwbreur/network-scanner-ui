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

test("import rejects invalid targets and ports instead of accepting them (issue #90)", () => {
  const badTarget = JSON.stringify({
    schemaVersion: 1,
    profiles: [{ name: "bad-target", targets: ["192.168.1.5/24"], ports: [80] }],
  });
  const res = importProfilesJson(badTarget);
  assert.ok("error" in res);
  assert.ok(res.error.includes("ambiguous") || res.error.includes("valid IPv4"));

  const badPort = JSON.stringify({
    schemaVersion: 1,
    profiles: [{ name: "bad-port", targets: ["192.168.1.0/24"], ports: [70000] }],
  });
  const res2 = importProfilesJson(badPort);
  assert.ok("error" in res2);
  assert.ok(res2.error.includes("1-65535"));
});

test("import normalizes accepted profiles and round-trips exported settings", () => {
  const ok = JSON.stringify({
    schemaVersion: 1,
    profiles: [{ name: " good ", targets: ["192.168.1.0/24", " 10.1.0.0/24 "], ports: [80, 443, 80], timeout_ms: 500 }],
  });
  const res = importProfilesJson(ok);
  assert.ok(!("error" in res));
  const p = res.profiles[0];
  assert.equal(p.name, "good");
  assert.deepEqual(p.targets, ["192.168.1.0/24", "10.1.0.0/24"]);
  assert.deepEqual(p.ports, [80, 443]);
  assert.equal(p.timeoutMs, 500);

  // exportProfilesJson emits camelCase keys - importing its own output must
  // keep timeoutMs/concurrency instead of silently dropping them.
  const rt = importProfilesJson(
    exportProfilesJson([{ name: "rt", targets: ["192.168.1.0/24"], ports: [22], timeoutMs: 300, concurrency: 4 }]),
  );
  assert.ok(!("error" in rt));
  assert.equal(rt.profiles[0].timeoutMs, 300);
  assert.equal(rt.profiles[0].concurrency, 4);
});
