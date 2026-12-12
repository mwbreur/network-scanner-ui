// Regression tests for localStorage-backed scan history (issue #17).
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadHistory, recordScan, clearHistory } from "../history";

// Minimal window.localStorage stand-in so the module behaves as in a browser.
class FakeStorage {
  private map = new Map<string, string>();
  getItem(k: string) { return this.map.get(k) ?? null; }
  setItem(k: string, v: string) { this.map.set(k, v); }
  removeItem(k: string) { this.map.delete(k); }
}

beforeEach(() => {
  (globalThis as any).window = { localStorage: new FakeStorage() };
});

test("loadHistory returns [] when nothing is stored", () => {
  assert.deepEqual(loadHistory(), []);
});

test("recordScan prepends and persists entries", () => {
  const first = recordScan({ timestamp: 100, subnet: "192.168.1.0/24", hostCount: 3, durationMs: 900, added: 3, modified: 0, unchanged: 0, removed: 0 });
  assert.equal(first.length, 1);
  assert.equal(first[0].hostCount, 3);
  const second = recordScan({ timestamp: 200, subnet: "192.168.1.0/24", hostCount: 5, durationMs: 1200, added: 2, modified: 0, unchanged: 3, removed: 0 });
  assert.equal(second.length, 2);
  assert.equal(second[0].timestamp, 200, "newest first");
  assert.deepEqual(loadHistory(), second, "round-trips through storage");
});

test("history is capped at the newest entries", () => {
  for (let i = 1; i <= 30; i++) {
    recordScan({ timestamp: i, subnet: "s", hostCount: i, durationMs: 1, added: i, modified: 0, unchanged: 0, removed: 0 });
  }
  const all = loadHistory();
  assert.equal(all.length, 20);
  assert.equal(all[0].timestamp, 30, "keeps newest");
});

test("clearHistory empties the store", () => {
  recordScan({ timestamp: 1, subnet: "s", hostCount: 1, durationMs: 1, added: 1, modified: 0, unchanged: 0, removed: 0 });
  clearHistory();
  assert.deepEqual(loadHistory(), []);
});
