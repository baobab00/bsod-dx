import test from "node:test";
import assert from "node:assert/strict";
import { toArray, normalizeBugcheckCode, parseBugcheckCode } from "../dist/lib/util.js";

test("toArray coerces PowerShell single-object / null into arrays", () => {
  assert.deepEqual(toArray([1, 2]), [1, 2]);
  assert.deepEqual(toArray({ a: 1 }), [{ a: 1 }]);
  assert.deepEqual(toArray(null), []);
  assert.deepEqual(toArray(undefined), []);
});

test("normalizeBugcheckCode -> 0x + 8 lowercase hex", () => {
  assert.equal(normalizeBugcheckCode("0x124"), "0x00000124");
  assert.equal(normalizeBugcheckCode("0x00020001"), "0x00020001");
  assert.equal(normalizeBugcheckCode("0xA"), "0x0000000a");
  assert.equal(normalizeBugcheckCode("0x000000d1"), "0x000000d1");
  assert.equal(normalizeBugcheckCode("124"), "0x00000124", "bare value is hex, not decimal");
  assert.equal(normalizeBugcheckCode("  0xD1  "), "0x000000d1", "trims whitespace");
  assert.equal(normalizeBugcheckCode(null), null);
});

test("normalizeBugcheckCode does NOT truncate >32-bit values to a wrong name", () => {
  // The old `>>>0` would map 0x100000000 -> 0x00000000 (wrong bugcheck). Now the
  // out-of-range value is returned verbatim so it can't mis-match the table.
  assert.equal(normalizeBugcheckCode("0x100000000"), "0x100000000");
  assert.equal(normalizeBugcheckCode("0xffffffff"), "0xffffffff");
  assert.equal(normalizeBugcheckCode("0x100000001"), "0x100000001");
});

test("normalizeBugcheckCode returns malformed input verbatim (no lenient parse)", () => {
  // "124xyz" must NOT be silently parsed as 0x124 (lenient parseInt's behavior).
  assert.equal(normalizeBugcheckCode("124xyz"), "124xyz");
  assert.equal(normalizeBugcheckCode("not-a-code"), "not-a-code");
  assert.equal(normalizeBugcheckCode("0x"), "0x");
});

test("parseBugcheckCode: strict hex, rejects malformed and unsafe values", () => {
  assert.equal(parseBugcheckCode("0x124"), 0x124);
  assert.equal(parseBugcheckCode("124"), 0x124); // bare = hex
  assert.equal(parseBugcheckCode("0xD1"), 0xd1);
  assert.equal(parseBugcheckCode("0x100000000"), 0x100000000); // safe integer, parsed
  assert.equal(parseBugcheckCode("124xyz"), null); // not lenient
  assert.equal(parseBugcheckCode("0xFFFFFFFFFFFFFFFF"), null); // 16 hex digits exceed Number.MAX_SAFE_INTEGER
  assert.equal(parseBugcheckCode("0x1FFFFFFFFFFFFFFFF"), null); // 17 digits -> rejected by the format regex
  assert.equal(parseBugcheckCode(""), null);
  assert.equal(parseBugcheckCode(null), null);
});
