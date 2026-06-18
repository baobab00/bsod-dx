// Redaction. Masks PII in text/JSON artifacts: email, IP, MAC,
// UNC hosts, user paths, and the machine's own PC name / account / domain.
// Produces a report listing what was masked so the recipient knows.
//
// IMPORTANT: this only redacts *text*. Binary artifacts (.evtx, .dmp, .nfo)
// cannot be text-masked and still contain internal identifiers — callers must
// say so in the bundle's redaction report.

export interface RedactionContext {
  pcName?: string | null;
  userName?: string | null;
  domain?: string | null;
  /** DNS/AD domain suffix (e.g. corp.example.com) — masks FQDN forms. */
  dnsDomain?: string | null;
}

export interface RedactionReport {
  redacted: boolean;
  categories: Record<string, number>;
  identifiers_masked: string[];
  note: string;
  /** Result of a post-redaction self-check (verifyNoLeak), when run. */
  leak_check?: LeakReport;
}

export interface LeakReport {
  ok: boolean;
  leaks: string[];
}

// Bounded quantifiers everywhere — unbounded `+` over a dot-containing class
// backtracks quadratically (ReDoS) on long dotted/path-like runs. The local part
// and domain labels accept Unicode letters/digits (\p{L}\p{N}, `u` flag) so
// internationalized addresses are masked too; the lookbehind/lookahead replace
// `\b` (which is ASCII-only and unreliable next to Unicode).
const EMAIL =
  /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,64}@[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){0,8}\.[\p{L}]{2,24}(?![\p{L}\p{N}-])/gu;
// Intranet / single-label address with no dotted TLD (e.g. jdoe@FILESRV01),
// applied AFTER the TLD form above so a real foo@bar.com is already masked. The
// lookahead forbids a following `.` (that would be a TLD address) and the
// lookbehind forbids a preceding `@`/local-part char so we never start mid-token.
// The host side must contain at least one letter ((?=[\p{L}\p{N}-]*\p{L})): this
// masks real single-label hosts (jdoe@FILESRV01) while NOT eating x86 stdcall-
// decorated stack symbols like `_KeBugCheckEx@20` (a digits-only suffix), which
// are diagnostic data that appears in redactable cdb stack frames.
const EMAIL_INTRANET =
  /(?<![\p{L}\p{N}._%+@-])[\p{L}\p{N}._%+-]{1,64}@(?=[\p{L}\p{N}-]*\p{L})[\p{L}\p{N}-]{2,63}(?![\p{L}\p{N}.@-])/gu;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
// IPv6 including compressed `::` forms. Avoids matching HH:MM:SS timestamps:
// the full form requires >=6 colons, and the compressed forms require a literal
// `::`. All quantifiers bounded.
const IPV6 =
  /\b(?:[A-Fa-f0-9]{1,4}:){6,7}[A-Fa-f0-9]{1,4}\b|(?<![\w:])(?:[A-Fa-f0-9]{1,4}:){0,7}[A-Fa-f0-9]{1,4}::(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){0,7})?|(?<![\w:])::(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){0,7})?/g;
// MAC: colon/hyphen-separated (AA:BB:.. / AA-BB-..) and Cisco dotted (aabb.ccdd.eeff).
const MAC = /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g;
const MAC_DOTTED = /\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b/g;
// Windows SID (S-1-<auth>-<sub>...). Distinctive enough to mask in free text (event/WER
// prose embeds account SIDs) without colliding with diagnostic data. NOTE: GUIDs/UUIDs
// are intentionally NOT masked — they identify drivers/components (diagnostic), and a
// machine's SMBIOS UUID is indistinguishable by shape, so masking all GUIDs would
// destroy diagnostic value. GUIDs are a documented residual the recipient must review.
const SID = /\bS-1-(?:\d{1,10}-){1,14}\d{1,10}\b/g;
const UNC = /\\\\[A-Za-z0-9._$-]+/g;
// A single case-insensitive matcher for every "...\Users\<name>" / ".../Users/<name>"
// form: drive-letter (C:\Users\), forward-slash (/Users/), volume-relative
// (\Device\HarddiskVolume3\Users\), bare drive-relative (\Users\), and — because
// it runs AFTER the UNC host mask — the trailing share path \\HOST\Users\<name>.
// The leading separator means it never fires on the bare word "Users" in prose.
const USER_PATH = /([\\/][Uu][Ss][Ee][Rr][Ss][\\/])([^\\/"<>|:*?\r\n]+)/g;

// Object keys whose VALUE is sensitive regardless of its format — so a raw serial
// / SID / bare-hex MAC that no value-regex would catch is still masked. Keys are
// normalized (separators stripped, lowercased) so snake_case `ip_address`,
// kebab `mac-address`, and camelCase `ipAddress` are all treated the same. Long
// unambiguous tokens match as a substring; short/ambiguous ones (ip, mac, sid,
// account, upn) must equal the whole normalized key, so innocent keys like
// `description` ("...rip...") or `group_name` ("...upn...") are never eaten.
// Note: bare `ip`/`mac` keys are deliberately NOT here — their values flow through
// the typed IPv4/IPv6/MAC value-regexes, which emit a more informative token
// ([REDACTED:ipv4]) than a blanket [REDACTED]. The flagged snake_case leak
// (ip_address / mac_address) is covered by the ipaddress/macaddress substrings.
const SENSITIVE_KEY_SUBSTRINGS = [
  "serial",
  "uuid",
  "macaddress",
  "ipaddress",
  "ipv4address",
  "ipv6address",
  "hostname",
  "computername",
  "username",
  "accountname",
  "useraccount",
  "machineid",
  "machineguid",
  "biosguid",
  "emailaddress",
  "email",
];
const SENSITIVE_KEY_EXACT = new Set(["sid", "account", "upn"]);
function isSensitiveKey(key: string): boolean {
  const k = key.replace(/[_-]/g, "").toLowerCase();
  if (SENSITIVE_KEY_EXACT.has(k)) return true;
  return SENSITIVE_KEY_SUBSTRINGS.some((t) => k.includes(t));
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

class Counter {
  categories: Record<string, number> = {};
  identifiers = new Set<string>();
  bump(cat: string, n = 1): void {
    this.categories[cat] = (this.categories[cat] ?? 0) + n;
  }
}

function redactString(input: string, ctx: RedactionContext, counter: Counter): string {
  let out = input;

  out = out.replace(EMAIL, () => {
    counter.bump("email");
    return "[REDACTED:email]";
  });
  out = out.replace(EMAIL_INTRANET, () => {
    counter.bump("email");
    return "[REDACTED:email]";
  });
  out = out.replace(UNC, () => {
    counter.bump("unc_host");
    return "\\\\[REDACTED:host]";
  });
  // Runs AFTER UNC so the trailing \\HOST\Users\<name> username is also masked.
  out = out.replace(USER_PATH, (_m, p1: string) => {
    counter.bump("user_path");
    return `${p1}[REDACTED:user]`;
  });
  out = out.replace(MAC, () => {
    counter.bump("mac");
    return "[REDACTED:mac]";
  });
  out = out.replace(MAC_DOTTED, () => {
    counter.bump("mac");
    return "[REDACTED:mac]";
  });
  out = out.replace(SID, () => {
    counter.bump("sid");
    return "[REDACTED:sid]";
  });
  out = out.replace(IPV6, () => {
    counter.bump("ipv6");
    return "[REDACTED:ipv6]";
  });
  out = out.replace(IPV4, () => {
    counter.bump("ipv4");
    return "[REDACTED:ipv4]";
  });

  // Known machine identifiers (whole-word, case-insensitive).
  // Mask DNS domain before the short labels so the FQDN suffix goes first.
  for (const [key, token, cat] of [
    [ctx.dnsDomain, "[REDACTED:domain]", "domain"],
    [ctx.pcName, "[REDACTED:pcname]", "pc_name"],
    [ctx.userName, "[REDACTED:user]", "account"],
    [ctx.domain, "[REDACTED:domain]", "domain"],
  ] as const) {
    // Whole-word, but require >=3 chars: a 2-char NetBIOS domain like "IT" matched
    // as a bare word would mask every "IT" in prose. Short identifiers are still
    // caught when they appear in a sensitive keyed field (isSensitiveKey).
    if (key && key.length >= 3) {
      const re = new RegExp(`\\b${escapeRegExp(key)}\\b`, "gi");
      out = out.replace(re, () => {
        counter.bump(cat);
        counter.identifiers.add(cat);
        return token;
      });
    }
  }

  return out;
}

function redactValue(value: unknown, ctx: RedactionContext, counter: Counter, key?: string): unknown {
  if (typeof value === "string") {
    if (key && isSensitiveKey(key)) {
      counter.bump("sensitive_field");
      return "[REDACTED]";
    }
    return redactString(value, ctx, counter);
  }
  if (Array.isArray(value)) {
    return value.map((v) => redactValue(v, ctx, counter));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactValue(v, ctx, counter, k);
    }
    return out;
  }
  return value;
}

export function redactText(input: string, ctx: RedactionContext): { text: string; report: RedactionReport } {
  const counter = new Counter();
  const text = redactString(input, ctx, counter);
  return { text, report: buildReport(true, counter) };
}

export function redactObject<T>(obj: T, ctx: RedactionContext): { value: T; report: RedactionReport } {
  const counter = new Counter();
  const value = redactValue(obj, ctx, counter) as T;
  return { value, report: buildReport(true, counter) };
}

function buildReport(redacted: boolean, counter: Counter): RedactionReport {
  return {
    redacted,
    // Report what was ACTUALLY masked in this artifact, not merely what was
    // available in the context.
    identifiers_masked: [...counter.identifiers],
    categories: counter.categories,
    note:
      "Text fields were masked for PII (email, IP, MAC, UNC host, user paths, SID, " +
      "PC name, account, domain). NOT masked (review before sharing): GUID/UUIDs " +
      "(kept for diagnostics), peer hostnames, other users' accounts, and serials in " +
      "free-text event/error prose — automatic masking covers known + structurally " +
      "recognizable identifiers only. Binary artifacts (.evtx, .dmp, .nfo) are NOT " +
      "redactable and still carry internal identifiers — share only via a trusted " +
      "IT/support channel.",
  };
}

/**
 * Optionally redact a tool's output object for safe sharing. Masks PII (user
 * paths, PC name, account, domain, email/IP/MAC) while leaving diagnostic
 * identifiers (driver/device names, GUIDs, addresses) intact. Off by default —
 * in-session analysis needs the raw identifiers; turn on when the transcript or
 * result will be shared.
 */
export function redactToolResult<T>(
  obj: T,
  on: boolean,
): { value: T; redaction: RedactionReport | null } {
  if (!on) return { value: obj, redaction: null };
  const { value, report } = redactObject(obj, contextFromEnv());
  return { value, redaction: report };
}

/**
 * Merge an optional redaction report into a tool's result object under a RESERVED
 * key (`redaction_report`) so it can never collide with a collector data field —
 * unlike spreading a bare `redaction` key into the data namespace. Returns the
 * value unchanged when redaction is off. Shared by every detail tool for a
 * consistent output shape.
 */
export function withRedaction<T extends object>(
  value: T,
  redaction: RedactionReport | null,
): T | (T & { redaction_report: RedactionReport }) {
  return redaction ? { ...value, redaction_report: redaction } : value;
}

/**
 * Post-redaction self-check used by build_support_bundle. It is a BOUNDED guard, not
 * a clearance to share — `ok:true` means only "the checks below found nothing", NOT
 * "no PII remains". It verifies:
 *  1. None of the KNOWN local identifiers (pc name / account / domain / DNS domain),
 *     at >=3 chars, survive as a substring. (<3-char identifiers are the redactor's
 *     documented precision tradeoff and are not checked.)
 *  2. No raw email / IPv4 / IPv6 / MAC / Windows SID pattern remains (mask tokens do
 *     not match these, so a hit is genuine residue). The email/IP/MAC scan mostly
 *     re-confirms the redactor on its own output; the SID scan adds genuinely new
 *     coverage (the redactor only masks SIDs it sees as values, this catches prose).
 * It CANNOT detect: arbitrary serials/product keys, GUID/UUIDs (kept for diagnostics),
 * PEER hostnames, or OTHER users' accounts embedded in free-text event prose — the
 * caller must still review the text summary before sharing.
 */
export function verifyNoLeak(value: unknown, ctx: RedactionContext): LeakReport {
  const json = JSON.stringify(value) ?? "";
  const hay = json.toLowerCase();
  const leaks: string[] = [];
  for (const [label, id] of [
    ["pc_name", ctx.pcName],
    ["account", ctx.userName],
    ["domain", ctx.domain],
    ["dns_domain", ctx.dnsDomain],
  ] as const) {
    if (id && id.length >= 3 && hay.includes(id.toLowerCase())) leaks.push(`${label} '${id}' survived`);
  }
  for (const [label, re] of [
    ["email", EMAIL],
    ["intranet email", EMAIL_INTRANET],
    ["IPv4", IPV4],
    ["IPv6", IPV6],
    ["MAC", MAC],
    ["dotted MAC", MAC_DOTTED],
    ["SID", SID],
  ] as const) {
    re.lastIndex = 0; // these are global regexes; reset before each scan
    if (re.test(json)) leaks.push(`residual ${label}`);
  }
  return { ok: leaks.length === 0, leaks };
}

/** Gather the local machine identifiers used to seed redaction. */
export function contextFromEnv(pcNameFromCollection?: string | null): RedactionContext {
  return {
    pcName: pcNameFromCollection ?? process.env.COMPUTERNAME ?? null,
    userName: process.env.USERNAME ?? null,
    domain: process.env.USERDOMAIN ?? null,
    dnsDomain: process.env.USERDNSDOMAIN ?? null,
  };
}
