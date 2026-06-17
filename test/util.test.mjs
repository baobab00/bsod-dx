import test from "node:test";
import assert from "node:assert/strict";
import { toArray, normalizeBugcheckCode } from "../dist/lib/util.js";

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
  assert.equal(normalizeBugcheckCode(null), null);
});
