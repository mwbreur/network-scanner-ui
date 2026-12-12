// Regression tests for export escaping (issue #17): CSV formula injection
// and HTML escaping of untrusted device names/banners.
import { test } from "node:test";
import assert from "node:assert/strict";
import { csvEscape, escapeHtml } from "../export";

test("csvEscape neutralizes spreadsheet formula prefixes", () => {
  assert.equal(csvEscape("plain"), "plain");
  assert.equal(csvEscape("=1+1"), "'=1+1");
  assert.equal(csvEscape("+cmd"), "'+cmd");
  assert.equal(csvEscape("-2"), "'-2");
  assert.equal(csvEscape("@SUM(A1)"), "'@SUM(A1)");
  // Even with leading whitespace/control characters before the prefix.
  assert.equal(csvEscape("  =HYPERLINK()"), "'  =HYPERLINK()");
});

test("csvEscape quotes fields with commas, quotes or newlines", () => {
  assert.equal(csvEscape('a,b'), '"a,b"');
  assert.equal(csvEscape('say "hi"'), '"say ""hi"""');
  assert.equal(csvEscape("line1\nline2"), '"line1\nline2"');
});

test("escapeHtml covers the full injection surface", () => {
  assert.equal(
    escapeHtml(`<script>alert("x" & 'y')</script>`),
    "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
  );
  assert.equal(escapeHtml("a&b"), "a&amp;b");
  assert.equal(escapeHtml("plain text"), "plain text");
});
