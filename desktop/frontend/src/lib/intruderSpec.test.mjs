import assert from "node:assert/strict";
import test from "node:test";
import { specToPSet } from "./intruderSpec.js";

const makeDefault = (list = "") => ({
  mode: "list",
  list,
  from: 1,
  to: 100,
  step: 1,
  pad: 0,
  nullCount: 50,
  charBase: "A",
  charFrom: 10,
  charTo: 200,
  charStep: 10,
  bruteCharset: "abcdefghijklmnopqrstuvwxyz",
  bruteMin: 1,
  bruteMax: 3,
  dateFrom: "2026-01-01",
  dateTo: "2026-01-10",
  dateFormat: "YYYY-MM-DD",
  dateStepDays: 1,
  iterSeparator: ":",
  iterSet1: "admin",
  iterSet2: "1234",
  frobberSource: "session",
  userFirst: "jane",
  userLast: "doe",
  processors: [],
  processorSteps: [],
});

test("specToPSet round-trips all 9 generator modes and ordered processorSteps", () => {
  const steps = [{ op: "prefix", arg1: "v1_", arg2: "" }, { op: "base64", arg1: "", arg2: "" }];
  const processors = ["url"];

  const cases = [
    {
      spec: { list: ["a", "b"], processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "list");
        assert.equal(out.list, "a\nb");
      },
    },
    {
      spec: { list: [], numbers: { from: 5, to: 25, step: 5, pad: 3 }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "numbers");
        assert.equal(out.from, 5);
        assert.equal(out.to, 25);
        assert.equal(out.step, 5);
        assert.equal(out.pad, 3);
      },
    },
    {
      spec: { list: [], iterator: { separator: "::", sets: [["u1", "u2"], ["p1", "p2"]] }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "custom_iterator");
        assert.equal(out.iterSeparator, "::");
        assert.equal(out.iterSet1, "u1\nu2");
        assert.equal(out.iterSet2, "p1\np2");
      },
    },
    {
      spec: { list: [], frobberSource: "token123", processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "char_frobber");
        assert.equal(out.frobberSource, "token123");
      },
    },
    {
      spec: { list: [], usernameGen: { first: "alice", last: "smith" }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "username_gen");
        assert.equal(out.userFirst, "alice");
        assert.equal(out.userLast, "smith");
      },
    },
    {
      spec: { list: [], nullCount: 250, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "null_payloads");
        assert.equal(out.nullCount, 250);
      },
    },
    {
      spec: { list: [], charBlocks: { char: "B", start: 4, end: 64, step: 4 }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "char_blocks");
        assert.equal(out.charBase, "B");
        assert.equal(out.charFrom, 4);
        assert.equal(out.charTo, 64);
        assert.equal(out.charStep, 4);
      },
    },
    {
      spec: { list: [], bruteForce: { charset: "0123", minLen: 2, maxLen: 4 }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "bruteforce");
        assert.equal(out.bruteCharset, "0123");
        assert.equal(out.bruteMin, 2);
        assert.equal(out.bruteMax, 4);
      },
    },
    {
      spec: { list: [], dates: { from: "2026-02-01", to: "2026-02-28", format: "DD/MM/YYYY", stepDays: 7 }, processors, processorSteps: steps },
      check: (out) => {
        assert.equal(out.mode, "dates");
        assert.equal(out.dateFrom, "2026-02-01");
        assert.equal(out.dateTo, "2026-02-28");
        assert.equal(out.dateFormat, "DD/MM/YYYY");
        assert.equal(out.dateStepDays, 7);
      },
    },
  ];

  for (const tc of cases) {
    const out = specToPSet(tc.spec, makeDefault);
    tc.check(out);
    assert.deepEqual(out.processors, processors);
    assert.deepEqual(out.processorSteps, steps);
  }
});
