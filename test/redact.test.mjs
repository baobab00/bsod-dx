import test from "node:test";
import assert from "node:assert/strict";
import { redactObject, redactToolResult } from "../dist/lib/redact.js";

test("masks PII; leaves version numbers and GUIDs intact", () => {
  const ctx = { pcName: "HQ-DT-HNPARK", userName: "jdoe", domain: "CORP" };
  const { value, report } = redactObject(
    {
      note: String.raw`jane.doe@corp.com on \\FILESRV01\share from 10.20.30.40`,
      path: String.raw`C:\Users\jdoe\Desktop\x.txt`,
      mac: "AA-BB-CC-DD-EE-FF",
      build: "26200.8655",
      guid: "9876ccad-47b4-4bdb-b65e-16f193c4f3db",
      pc: "HQ-DT-HNPARK",
      serial: "SN-XYZ",
    },
    ctx,
  );
  assert.ok(value.note.includes("[REDACTED:email]"));
  assert.ok(value.note.includes("[REDACTED:ipv4]"));
  assert.ok(value.note.includes("\\\\[REDACTED:host]"));
  assert.ok(value.path.includes("C:\\Users\\[REDACTED:user]\\"));
  assert.ok(value.mac.includes("[REDACTED:mac]"));
  assert.equal(value.build, "26200.8655", "version number must not be masked");
  assert.equal(value.guid, "9876ccad-47b4-4bdb-b65e-16f193c4f3db", "GUID must not be masked");
  assert.equal(value.pc, "[REDACTED:pcname]");
  assert.equal(value.serial, "[REDACTED]");
  assert.ok(report.categories.email >= 1);
  assert.equal(report.redacted, true);
  // identifiers_masked reflects what was ACTUALLY matched.
  assert.ok(report.identifiers_masked.includes("pc_name"));
});

test("masks compressed IPv6 but preserves ISO timestamps and version numbers", () => {
  const { value } = redactObject(
    {
      v6a: "fe80::1",
      v6b: "::1",
      v6c: "2001:db8::1",
      ts: "2026-06-15T11:35:08.000+09:00",
      ver: "26200.8655",
    },
    {},
  );
  assert.ok(value.v6a.includes("[REDACTED:ipv6]"), "fe80::1 should be masked");
  assert.ok(value.v6b.includes("[REDACTED:ipv6]"), "::1 should be masked");
  assert.ok(value.v6c.includes("[REDACTED:ipv6]"), "2001:db8::1 should be masked");
  assert.equal(value.ts, "2026-06-15T11:35:08.000+09:00", "timestamp must be preserved");
  assert.equal(value.ver, "26200.8655", "version must be preserved");
});

test("EMAIL regex does not blow up on a long dotted run (ReDoS guard)", () => {
  const evil = "a".repeat(40000) + "." + "b".repeat(40000) + "!";
  const start = Date.now();
  redactObject({ x: evil }, {});
  assert.ok(Date.now() - start < 1000, "redaction should complete quickly");
});

test("masks volume-relative (device) user paths with no drive letter", () => {
  const { value } = redactObject(
    { msg: String.raw`\Device\HarddiskVolume3\Users\jdoe\AppData\Local\bad.sys blocked` },
    {},
  );
  assert.ok(value.msg.includes(String.raw`\Users\[REDACTED:user]`), "device user path should be masked");
  assert.ok(!value.msg.includes("jdoe"), "username must not survive");
});

test("redactToolResult: off = passthrough, on = masks + reports", () => {
  const obj = { path: String.raw`C:\Users\jdoe\x.dmp`, driver: "nvlddmkm.sys" };
  const off = redactToolResult(obj, false);
  assert.equal(off.redaction, null);
  assert.equal(off.value.path, String.raw`C:\Users\jdoe\x.dmp`, "raw kept when off");

  const on = redactToolResult(obj, true);
  assert.ok(on.redaction, "report present when on");
  assert.ok(on.value.path.includes("[REDACTED:user]"), "user path masked");
  assert.equal(on.value.driver, "nvlddmkm.sys", "diagnostic driver name kept");
});
