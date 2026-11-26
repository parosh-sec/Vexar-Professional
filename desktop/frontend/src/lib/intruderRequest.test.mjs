import test from "node:test";
import assert from "node:assert/strict";
import {
  autoMarkIntruderTemplate,
  detectValueRangeAtCursor,
  findEnclosingMarkerRange,
  resolveIntruderRequest,
  stripIntruderMarkersWithSelection,
} from "./intruderRequest.js";

test("routes to the edited Host and preserves the explicit port and request bytes", () => {
  const raw = "POST /items HTTP/1.1\r\nhOsT: [::1]:8443\r\n\r\nHost: ignored";
  assert.deepEqual(resolveIntruderRequest(raw, "§"), { host: "[::1]:8443", raw });
});

test("uses the header authority even if the pasted request line contains an absolute URL", () => {
  assert.deepEqual(
    resolveIntruderRequest("GET https://old.test?x=%2F HTTP/1.1\r\nHost: new.test:8080\r\n\r\n", "§"),
    { host: "new.test:8080", raw: "GET /?x=%2F HTTP/1.1\r\nHost: new.test:8080\r\n\r\n" },
  );
});

test("rejects missing, duplicate, dynamic, and invalid Host values", () => {
  for (const headers of ["", "Host: a.test\nHost: b.test", "Host: §a.test§", "Host: FUZZ.test", "Host: user@a.test", "Host: a.test:65536", "Host: [xyz]"]) {
    assert.ok(resolveIntruderRequest("GET / HTTP/1.1\n" + headers + "\n\n", "§").error, headers);
  }
});

test("allows marked payload positions containing spaces in the request target", () => {
  const raw = "GET /§a b§ HTTP/1.1\r\nHost: www.rootsec.in\r\n\r\n";
  assert.deepEqual(resolveIntruderRequest(raw, "§"), { host: "www.rootsec.in", raw });
});

test("stripIntruderMarkersWithSelection preserves exact logical cursor without right-shift", () => {
  const raw = "GET /?a=§foo§&b=§bar§ HTTP/1.1\nHost: example.com\n\n";
  // Cursor placed immediately after closing '§' of §bar§ (before ' HTTP/1.1')
  const posAfterBar = raw.indexOf(" HTTP/1.1");
  const stripped = stripIntruderMarkersWithSelection(raw, "§", posAfterBar, posAfterBar);
  assert.equal(stripped.text, "GET /?a=foo&b=bar HTTP/1.1\nHost: example.com\n\n");
  assert.equal(stripped.text.slice(stripped.start, stripped.start + 9), " HTTP/1.1");

  // Cursor inside 'b=§b|ar§' keeps resting between 'b' and 'a'
  const insideBar = raw.indexOf("bar") + 1;
  const insideRes = stripIntruderMarkersWithSelection(raw, "§", insideBar, insideBar + 1);
  assert.equal(insideRes.text.slice(insideRes.start, insideRes.end), "a");
});

test("detectValueRangeAtCursor detects query, cookie, auth, json, and form values", () => {
  const req = [
    "POST /api/users/42/profile?tab=settings&role=admin HTTP/1.1",
    "Host: app.example.com",
    "Cookie: session=abc123; theme=dark",
    "Authorization: Bearer tok999",
    "X-Custom-Header: val1",
    "",
    '{"name":"alice","count":7}',
  ].join("\n");

  const detQuery = detectValueRangeAtCursor(req, req.indexOf("admin") + 2);
  assert.equal(req.slice(detQuery.start, detQuery.end), "admin");

  const detPath = detectValueRangeAtCursor(req, req.indexOf("42") + 1);
  assert.equal(req.slice(detPath.start, detPath.end), "42");

  const detCookie = detectValueRangeAtCursor(req, req.indexOf("abc123") + 3);
  assert.equal(req.slice(detCookie.start, detCookie.end), "abc123");

  const detAuth = detectValueRangeAtCursor(req, req.indexOf("tok999") + 2);
  assert.equal(req.slice(detAuth.start, detAuth.end), "tok999");

  const detJsonStr = detectValueRangeAtCursor(req, req.indexOf("alice") + 2);
  assert.equal(req.slice(detJsonStr.start, detJsonStr.end), "alice");

  const detJsonNum = detectValueRangeAtCursor(req, req.indexOf("7"));
  assert.equal(req.slice(detJsonNum.start, detJsonNum.end), "7");

  // Host header must never be auto-marked
  assert.equal(detectValueRangeAtCursor(req, req.indexOf("app.example.com") + 2), null);

  // Enclosing marker lookup
  const marked = "GET /?q=§test§ HTTP/1.1";
  const enc = findEnclosingMarkerRange(marked, marked.indexOf("est"), "§");
  assert.ok(enc);
  assert.equal(marked.slice(enc.innerStart, enc.innerEnd), "test");
});

test("autoMarkIntruderTemplate auto-positions query, JSON, cookies, custom headers while skipping Host/ETag", () => {
  const req = [
    "POST /v1/orders/987?filter=open HTTP/1.1",
    "Host: api.example.com",
    "If-None-Match: W/\"3dec98c646\"",
    "User-Agent: Mozilla/5.0",
    "Cookie: sid=xyz789; pref=light",
    "X-Api-Key: key123",
    "Content-Type: application/json",
    "",
    '{"user":"bob","limit":25,"active":true}',
  ].join("\r\n");

  const { raw, count } = autoMarkIntruderTemplate(req, "§");
  assert.equal(count, 8);
  assert.ok(raw.includes("/v1/orders/§987§?filter=§open§"));
  assert.ok(raw.includes("Host: api.example.com\r\n"));
  assert.ok(raw.includes("If-None-Match: W/\"3dec98c646\"\r\n"));
  assert.ok(raw.includes("Cookie: sid=§xyz789§; pref=§light§"));
  assert.ok(raw.includes("X-Api-Key: §key123§"));
  assert.ok(raw.includes('{"user":"§bob§","limit":§25§,"active":§true§}'));
  assert.equal(resolveIntruderRequest(raw, "§").host, "api.example.com");
});
