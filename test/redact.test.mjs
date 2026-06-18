import test from "node:test";
import assert from "node:assert/strict";
import { redactObject, redactToolResult, verifyNoLeak } from "../dist/lib/redact.js";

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

// --- T2-12 leak closures ----------------------------------------------------

test("UNC share masks the host AND the trailing \\Users\\<name>", () => {
  const { value } = redactObject(
    { p: String.raw`\\FILESRV01\Users\jdoe\Documents\report.docx` },
    {},
  );
  assert.ok(value.p.includes("\\\\[REDACTED:host]"), "UNC host masked");
  assert.ok(value.p.includes("\\Users\\[REDACTED:user]"), "trailing username masked");
  assert.ok(!value.p.includes("jdoe"), "username must not survive");
});

test("bare drive-relative \\Users\\<name> is masked", () => {
  const { value } = redactObject({ p: String.raw`\Users\jdoe\AppData\x` }, {});
  assert.ok(value.p.includes("\\Users\\[REDACTED:user]"));
  assert.ok(!value.p.includes("jdoe"));
});

test("user-path matching is case-insensitive (USERS / users)", () => {
  const a = redactObject({ p: String.raw`C:\USERS\jdoe\x` }, {}).value;
  const b = redactObject({ p: String.raw`c:\users\jdoe\x` }, {}).value;
  assert.ok(!a.p.includes("jdoe"), "C:\\USERS\\ uppercase masked");
  assert.ok(!b.p.includes("jdoe"), "c:\\users\\ lowercase masked");
  // The original separator/case of the "Users" segment is preserved.
  assert.ok(a.p.includes("USERS\\[REDACTED:user]"));
});

test("snake_case sensitive keys (ip_address / mac_address) are masked regardless of value format", () => {
  const { value } = redactObject(
    { ip_address: "10.0.0.5", mac_address: "AABBCCDDEEFF", "mac-address": "00:11:22:33:44:55" },
    {},
  );
  assert.equal(value.ip_address, "[REDACTED]");
  assert.equal(value.mac_address, "[REDACTED]", "bare-hex MAC in a keyed field still masked");
  assert.equal(value["mac-address"], "[REDACTED]");
});

test("hostname / username / account keyed fields are masked", () => {
  const { value } = redactObject(
    { host_name: "WS-12345", userName: "someoneelse", account: "DOMAIN\\bob" },
    {},
  );
  assert.equal(value.host_name, "[REDACTED]");
  assert.equal(value.userName, "[REDACTED]");
  assert.equal(value.account, "[REDACTED]");
});

test("Cisco dotted MAC (aabb.ccdd.eeff) is masked", () => {
  const { value } = redactObject({ s: "link aabb.ccdd.eeff up" }, {});
  assert.ok(value.s.includes("[REDACTED:mac]"));
  assert.ok(!value.s.toLowerCase().includes("aabb.ccdd.eeff"));
});

test("Unicode and intranet email addresses are masked", () => {
  const uni = redactObject({ s: "from 사용자@example.com today" }, {}).value;
  assert.ok(uni.s.includes("[REDACTED:email]"), "unicode local-part email masked");
  assert.ok(!uni.s.includes("사용자@"), "unicode local part must not survive");

  const intra = redactObject({ s: "logged in as jdoe@FILESRV01 ok" }, {}).value;
  assert.ok(intra.s.includes("[REDACTED:email]"), "intranet single-label email masked");
  assert.ok(!intra.s.includes("jdoe@FILESRV01"));
});

// --- over-masking guards (the redaction must keep diagnostic value) ----------

test("does NOT over-mask diagnostic strings, versions, GUIDs, registry paths", () => {
  const { value } = redactObject(
    {
      driver: "nvlddmkm.sys",
      build: "26200.8655",
      triple: "1.2.3",
      guid: "9876ccad-47b4-4bdb-b65e-16f193c4f3db",
      reg: String.raw`HKLM\SYSTEM\CurrentControlSet\Services\nvlddmkm`,
      code: "0x0000007e",
      desc: "scription of the ripped group_name", // 'rip'/'upn' substrings must not trip keys
    },
    {},
  );
  assert.equal(value.driver, "nvlddmkm.sys");
  assert.equal(value.build, "26200.8655");
  assert.equal(value.triple, "1.2.3");
  assert.equal(value.guid, "9876ccad-47b4-4bdb-b65e-16f193c4f3db");
  assert.equal(value.reg, String.raw`HKLM\SYSTEM\CurrentControlSet\Services\nvlddmkm`);
  assert.equal(value.code, "0x0000007e");
  assert.equal(value.desc, "scription of the ripped group_name");
});

test("does NOT over-mask x86 stdcall stack symbols (symbol@N) but still masks real intranet emails", () => {
  const { value } = redactObject(
    {
      stack: ["nt!_KeBugCheckEx@20+0x1f4", "win32k!_NtUserCallOneParam@8+0xab"],
      note: "reported by jdoe@FILESRV01",
    },
    {},
  );
  assert.equal(value.stack[0], "nt!_KeBugCheckEx@20+0x1f4", "digits-only @N decoration must survive");
  assert.equal(value.stack[1], "win32k!_NtUserCallOneParam@8+0xab");
  assert.ok(value.note.includes("[REDACTED:email]"), "a real single-label intranet email is still masked");
  assert.ok(!value.note.includes("jdoe@FILESRV01"));
});

test("a short (<3 char) NetBIOS domain is NOT masked across prose", () => {
  const { value } = redactObject(
    { s: "IT department reports IT IS down" },
    { domain: "IT" },
  );
  assert.equal(value.s, "IT department reports IT IS down", "2-char domain must not over-mask prose");
});

test("PII non-appearance invariant: no seed identifier survives in the output", () => {
  const ctx = { pcName: "HQ-DT-HNPARK", userName: "jdoe", domain: "CORP", dnsDomain: "corp.example.com" };
  const payload = {
    a: String.raw`C:\Users\jdoe\app.log`,
    b: "ping 192.168.1.50 from HQ-DT-HNPARK.corp.example.com",
    c: "alice@corp.example.com / bob@FILESRV01",
    d: "nic aa:bb:cc:dd:ee:ff and aabb.ccdd.eeff",
    e: { serial: "SN-PRIVATE-123", nested: String.raw`\\NAS\Users\jdoe\secret` },
  };
  const json = JSON.stringify(redactObject(payload, ctx).value);
  for (const leak of [
    "jdoe",
    "HQ-DT-HNPARK",
    "192.168.1.50",
    "alice@corp.example.com",
    "bob@FILESRV01",
    "aa:bb:cc:dd:ee:ff",
    "aabb.ccdd.eeff",
    "SN-PRIVATE-123",
    "corp.example.com",
  ]) {
    assert.ok(!json.includes(leak), `leak survived redaction: ${leak}`);
  }
});

test("masks Windows SIDs in free text but keeps diagnostic GUIDs", () => {
  const { value } = redactObject(
    { msg: "Faulting user S-1-5-21-3623811015-3361044348-30300820-1013 on host", guid: "9876ccad-47b4-4bdb-b65e-16f193c4f3db" },
    {},
  );
  assert.ok(value.msg.includes("[REDACTED:sid]"), "SID should be masked");
  assert.ok(!value.msg.includes("S-1-5-21-3623811015"));
  assert.equal(value.guid, "9876ccad-47b4-4bdb-b65e-16f193c4f3db", "diagnostic GUID must be preserved");
});

// --- verifyNoLeak (post-redaction self-check) -------------------------------

test("verifyNoLeak: passes on a properly redacted object", () => {
  const ctx = { pcName: "HQ-DT-HNPARK", userName: "jdoe", domain: "CORP", dnsDomain: "corp.example.com" };
  const { value } = redactObject(
    { a: String.raw`C:\Users\jdoe\x`, b: "ping 10.0.0.5 from HQ-DT-HNPARK", c: "jane@corp.example.com", d: "nvlddmkm.sys" },
    ctx,
  );
  const r = verifyNoLeak(value, ctx);
  assert.equal(r.ok, true, `unexpected leaks: ${r.leaks.join(", ")}`);
});

test("verifyNoLeak: catches a surviving seed identifier", () => {
  const ctx = { pcName: "HQ-DT-HNPARK", userName: "jdoe", domain: "CORP" };
  const r = verifyNoLeak({ note: "machine HQ-DT-HNPARK is still named here" }, ctx); // intentionally NOT redacted
  assert.equal(r.ok, false);
  assert.ok(r.leaks.some((l) => l.includes("HQ-DT-HNPARK")));
});

test("verifyNoLeak: catches residual structural PII (raw email/IP/MAC/SID)", () => {
  const r = verifyNoLeak({ a: "x@y.com", b: "10.20.30.40", c: "aa:bb:cc:dd:ee:ff", d: "S-1-5-21-1-2-3-1000" }, {});
  assert.equal(r.ok, false);
  assert.ok(r.leaks.some((l) => /email/i.test(l)));
  assert.ok(r.leaks.some((l) => /IPv4/.test(l)));
  assert.ok(r.leaks.some((l) => /MAC/.test(l)));
  assert.ok(r.leaks.some((l) => /SID/.test(l)));
});

test("verifyNoLeak fuzz: redaction leaves no PII across randomized inputs (and keeps driver names)", () => {
  // Deterministic PRNG so this is reproducible, not flaky.
  let seed = 1234567;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const n = (max) => Math.floor(rnd() * max);
  const ctx = { pcName: "HOSTBOX42", userName: "alice", domain: "ACME", dnsDomain: "ad.acme.example" };
  for (let i = 0; i < 200; i++) {
    const ip = `${1 + n(254)}.${n(256)}.${n(256)}.${1 + n(254)}`;
    const obj = {
      path: `C:\\Users\\alice\\f${i}.log`,
      net: `${ip} via aa:bb:cc:${n(10)}${n(10)}:ee:ff`,
      mail: `user${i}@ad.acme.example and bob@HOSTBOX42`,
      unc: `\\\\HOSTBOX42\\Users\\alice\\share`,
      pc: "HOSTBOX42 / ACME",
      driver: "nvlddmkm.sys",
    };
    const { value } = redactObject(obj, ctx);
    const r = verifyNoLeak(value, ctx);
    assert.ok(r.ok, `iteration ${i} leaked: ${r.leaks.join(", ")} | ${JSON.stringify(value)}`);
    assert.ok(JSON.stringify(value).includes("nvlddmkm.sys"), "diagnostic driver name must be preserved");
  }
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
