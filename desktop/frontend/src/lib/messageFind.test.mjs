import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { findMessageMatches } from "./messageFind.js";

describe("findMessageMatches", () => {
  it("finds literal text across headers and body without changing offsets", () => {
    const source = "GET /x HTTP/1.1\r\nCookie: SID=abc\r\n\r\nSID=abc";
    const result = findMessageMatches(source, "SID=abc");
    assert.deepEqual(result.matches.map((m) => source.slice(m.start, m.end)), ["SID=abc", "SID=abc"]);
    assert.equal(result.error, "");
  });

  it("supports case-sensitive and regular-expression searches", () => {
    const source = "Token=abc token=XYZ";
    assert.equal(findMessageMatches(source, "token=").matches.length, 2);
    assert.equal(findMessageMatches(source, "token=", true).matches.length, 1);
    assert.deepEqual(findMessageMatches(source, "token=[A-Z]+", true, true).matches, [{ start: 10, end: 19 }]);
  });

  it("treats literal metacharacters as text and reports invalid regex", () => {
    assert.deepEqual(findMessageMatches("a.b a-b", "a.b").matches, [{ start: 0, end: 3 }]);
    assert.notEqual(findMessageMatches("abc", "[", false, true).error, "");
  });

  it("skips zero-width regex matches and preserves Unicode offsets", () => {
    const source = "😀abc 😀abc";
    assert.deepEqual(findMessageMatches(source, "abc").matches, [{ start: 2, end: 5 }, { start: 8, end: 11 }]);
    assert.deepEqual(findMessageMatches("abc", "(?=b)", false, true).matches, []);
  });
});
