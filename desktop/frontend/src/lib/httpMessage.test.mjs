import test from "node:test";
import assert from "node:assert/strict";
import {
  parseRawHttp,
  applyInspectorEdits,
  updateRawContentLength,
  convertHttpMethod,
  convertBodyFormat,
  requestToCurl,
  requestToPython,
  requestToFetch,
  requestToGo,
} from "./httpMessage.js";

test("parseRawHttp parses request line, headers, cookies, query, and json body", () => {
  const raw =
    "POST /api/users?page=2&role=admin HTTP/1.1\r\n" +
    "Host: api.example.com\r\n" +
    "Cookie: sid=abc; theme=dark\r\n" +
    "Content-Type: application/json\r\n" +
    "Content-Length: 2\r\n\r\n" +
    '{"name":"alice"}';

  const parsed = parseRawHttp(raw);
  assert.equal(parsed.method, "POST");
  assert.equal(parsed.path, "/api/users");
  assert.deepEqual(parsed.queryParams, [
    { name: "page", value: "2" },
    { name: "role", value: "admin" },
  ]);
  assert.deepEqual(parsed.cookies, [
    { name: "sid", value: "abc" },
    { name: "theme", value: "dark" },
  ]);
  assert.equal(parsed.bodyFormat, "json");
  assert.deepEqual(parsed.bodyParams, [{ name: "name", value: "alice" }]);

  const updated = updateRawContentLength(raw);
  assert.match(updated, /Content-Length: 16\r\n/);
});

test("convertHttpMethod converts GET <-> POST and preserves parameters", () => {
  const getReq = "GET /login?user=alice&code=42 HTTP/1.1\r\nHost: example.com\r\n\r\n";
  const postReq = convertHttpMethod(getReq);
  assert.match(postReq, /^POST \/login HTTP\/1\.1\r\n/);
  assert.match(postReq, /Content-Type: application\/x-www-form-urlencoded\r\n/);
  assert.match(postReq, /Content-Length: 18\r\n/);
  assert.ok(postReq.endsWith("\r\n\r\nuser=alice&code=42"));

  const backToGet = convertHttpMethod(postReq);
  assert.match(backToGet, /^GET \/login\?user=alice&code=42 HTTP\/1\.1\r\n/);
  assert.doesNotMatch(backToGet, /Content-Length:/);
});

test("convertBodyFormat converts urlencoded <-> json and updates inspector edits", () => {
  const formReq =
    "POST /items HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncount=3&active=true";
  const jsonReq = convertBodyFormat(formReq, "json");
  assert.match(jsonReq, /Content-Type: application\/json\r\n/);
  assert.match(jsonReq, /"count": 3/);
  assert.match(jsonReq, /"active": true/);

  const edited = applyInspectorEdits(jsonReq, {
    cookies: [{ name: "session", value: "xyz" }],
    queryParams: [{ name: "v", value: "2" }],
  });
  assert.match(edited, /^POST \/items\?v=2 HTTP\/1\.1\r\n/);
  assert.match(edited, /Cookie: session=xyz\r\n/);
});

test("code generators produce curl, python, fetch, and go snippets", () => {
  const req = "POST /submit HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer tok\r\n\r\na=1";
  assert.match(requestToCurl(req), /curl -i -k -X 'POST'/);
  assert.match(requestToPython(req), /requests\.request\("POST"/);
  assert.match(requestToFetch(req), /fetch\("https:\/\/api\.example\.com\/submit"/);
  assert.match(requestToGo(req), /http\.NewRequest\("POST"/);
});
