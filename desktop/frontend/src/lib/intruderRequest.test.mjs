import test from "node:test";
import assert from "node:assert/strict";
import { resolveIntruderRequest } from "./intruderRequest.js";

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
