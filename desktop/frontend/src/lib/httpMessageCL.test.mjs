import test from "node:test";
import assert from "node:assert/strict";
import { analyzeContentLength, applyAutoContentLength, setRequestHttpVersion, updateRawContentLength } from "./httpMessage.js";

test("applyAutoContentLength never adds Content-Length: 0 onto empty GET or HEAD", () => {
  const getReq = "GET /api/items HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
  assert.equal(applyAutoContentLength(getReq), getReq);

  const headReq = "HEAD /health HTTP/1.1\r\nHost: example.com\r\n\r\n";
  assert.equal(applyAutoContentLength(headReq), headReq);

  const getWithZeroCL = "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
  assert.equal(
    applyAutoContentLength(getWithZeroCL),
    "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
  );
});

test("applyAutoContentLength updates POST Content-Length in-place without reformatting headers", () => {
  const raw = "POST /submit HTTP/1.1\r\nHost: example.com\r\nX-Custom:   keep-spacing\r\nContent-Length: 2\r\n\r\nhello";
  const updated = applyAutoContentLength(raw);
  assert.equal(
    updated,
    "POST /submit HTTP/1.1\r\nHost: example.com\r\nX-Custom:   keep-spacing\r\nContent-Length: 5\r\n\r\nhello",
  );
  assert.equal(updateRawContentLength(raw), updated);
});

test("applyAutoContentLength adds Content-Length when non-empty body has none", () => {
  const raw = "POST /api HTTP/1.1\nHost: example.com\n\n{\"ok\":true}";
  const updated = applyAutoContentLength(raw);
  assert.equal(
    updated,
    "POST /api HTTP/1.1\nHost: example.com\nContent-Length: 11\n\n{\"ok\":true}",
  );
});

test("applyAutoContentLength preserves duplicate Content-Length and Transfer-Encoding smuggling headers untouched", () => {
  const dupCL = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nContent-Length: 99\r\n\r\nabc";
  const dupInfo = analyzeContentLength(dupCL);
  assert.equal(dupInfo.clCount, 2);
  assert.equal(dupInfo.hasConflict, true);
  assert.equal(applyAutoContentLength(dupCL), dupCL);

  const clTe = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
  const teInfo = analyzeContentLength(clTe);
  assert.equal(teInfo.hasTransferEncoding, true);
  assert.equal(teInfo.hasConflict, true);
  assert.equal(applyAutoContentLength(clTe), clTe);
});

test("setRequestHttpVersion switches HTTP version on request line cleanly", () => {
  const getEmpty = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  assert.equal(setRequestHttpVersion(getEmpty, "HTTP/2"), "GET / HTTP/2\r\nHost: example.com\r\n\r\n");
  assert.equal(setRequestHttpVersion("GET / HTTP/2\nHost: example.com\n\n", "HTTP/1.1"), "GET / HTTP/1.1\nHost: example.com\n\n");
  const respRaw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  assert.equal(setRequestHttpVersion(respRaw, "HTTP/2"), respRaw);
});
