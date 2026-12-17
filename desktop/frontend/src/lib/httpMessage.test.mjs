import test from "node:test";
import assert from "node:assert/strict";
import {
  parseRawHttp,
  buildRequestUrl,
  applyInspectorEdits,
  updateRawContentLength,
  convertHttpMethod,
  setHttpMethod,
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
  assert.equal(buildRequestUrl(req), "https://api.example.com/submit");
});

test("multipart/form-data parsing, editing, and urlencoded/json/multipart conversion preserve data", () => {
  const mpReq =
    "POST /upload HTTP/1.1\r\n" +
    "Host: app.example.com\r\n" +
    "Content-Type: multipart/form-data; boundary=----B123\r\n" +
    "Content-Length: 10\r\n\r\n" +
    "------B123\r\n" +
    'Content-Disposition: form-data; name="username"\r\n\r\n' +
    "alice\r\n" +
    "------B123\r\n" +
    'Content-Disposition: form-data; name="role"\r\n\r\n' +
    "admin\r\n" +
    "------B123--\r\n";

  const parsed = parseRawHttp(mpReq);
  assert.equal(parsed.bodyFormat, "multipart");
  assert.deepEqual(parsed.bodyParams, [
    { name: "username", value: "alice" },
    { name: "role", value: "admin" },
  ]);

  const updated = applyInspectorEdits(mpReq, {
    bodyParams: [
      { name: "username", value: "bob" },
      { name: "role", value: "superadmin" },
    ],
  });
  assert.match(updated, /name="username"\r\n\r\nbob\r\n/);
  assert.match(updated, /name="role"\r\n\r\nsuperadmin\r\n/);

  const asJson = convertBodyFormat(updated, "json");
  assert.match(asJson, /Content-Type: application\/json\r\n/);
  assert.match(asJson, /"username": "bob"/);
  assert.match(asJson, /"role": "superadmin"/);

  const asGetFromJson = convertHttpMethod(asJson);
  assert.match(asGetFromJson, /^GET \/upload\?username=bob&role=superadmin HTTP\/1\.1\r\n/);
  assert.doesNotMatch(asGetFromJson, /Content-Type:/);

  const backToMultipart = convertBodyFormat(convertHttpMethod(asGetFromJson), "multipart");
  assert.match(backToMultipart, /Content-Type: multipart\/form-data; boundary=/);
  assert.match(backToMultipart, /name="username"\r\n\r\nbob\r\n/);
});

test("convertBodyFormat preserves whitespace/leading-zero strings rather than coercing to numbers", () => {
  const form = "POST /num HTTP/1.1\r\nHost: ex.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npin=007&blank=%20&num=42";
  const json = convertBodyFormat(form, "json");
  assert.match(json, /"pin": "007"/);
  assert.match(json, /"blank": " "/);
  assert.match(json, /"num": 42/);
});

test("setHttpMethod and convertBodyFormat support XML, GraphQL, Plain, and arbitrary HTTP methods", () => {
  const getReq = "GET /api/user?id=1 HTTP/1.1\r\nHost: ex.com\r\n\r\n";
  const putReq = setHttpMethod(getReq, "PUT");
  assert.match(putReq, /^PUT \/api\/user HTTP\/1\.1\r\n/);
  assert.match(putReq, /\r\n\r\nid=1$/);

  const xmlReq = convertBodyFormat(putReq, "xml");
  assert.match(xmlReq, /Content-Type: application\/xml\r\n/);
  assert.match(xmlReq, /<request>\n  <id>1<\/id>\n<\/request>/);

  const gqlReq = convertBodyFormat(putReq, "graphql");
  assert.match(gqlReq, /Content-Type: application\/json\r\n/);
  assert.match(gqlReq, /"variables":/);

  const plainReq = convertBodyFormat(putReq, "plain");
  assert.match(plainReq, /Content-Type: text\/plain\r\n/);
  assert.match(plainReq, /id=1$/);
});
