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
}

// Bounded quantifiers everywhere — unbounded `+` over a dot-containing class
// backtracks quadratically (ReDoS) on long dotted/path-like runs.
const EMAIL = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b/g;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
// IPv6 including compressed `::` forms. Avoids matching HH:MM:SS timestamps:
// the full form requires >=6 colons, and the compressed forms require a literal
// `::`. All quantifiers bounded.
const IPV6 =
  /\b(?:[A-Fa-f0-9]{1,4}:){6,7}[A-Fa-f0-9]{1,4}\b|(?<![\w:])(?:[A-Fa-f0-9]{1,4}:){0,7}[A-Fa-f0-9]{1,4}::(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){0,7})?|(?<![\w:])::(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){0,7})?/g;
const MAC = /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g;
const UNC = /\\\\[A-Za-z0-9._$-]+/g;
const USER_PATH_BACK = /([A-Za-z]:\\Users\\)([^\\/"<>|:*?\r\n]+)/g;
const USER_PATH_FWD = /(\/Users\/)([^/"<>|:*?\r\n]+)/g;
// Volume-relative user paths that have no drive letter, e.g.
// \Device\HarddiskVolume3\Users\jdoe\... — common in CodeIntegrity / kernel logs.
const USER_PATH_DEVICE = /(\\Device\\[A-Za-z0-9.]+\\Users\\)([^\\/"<>|:*?\r\n]+)/g;

const SENSITIVE_KEY = /serial|serialnumber|uuid|macaddress|ipaddress/i;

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
  out = out.replace(UNC, () => {
    counter.bump("unc_host");
    return "\\\\[REDACTED:host]";
  });
  out = out.replace(USER_PATH_BACK, (_m, p1: string) => {
    counter.bump("user_path");
    return `${p1}[REDACTED:user]`;
  });
  out = out.replace(USER_PATH_FWD, (_m, p1: string) => {
    counter.bump("user_path");
    return `${p1}[REDACTED:user]`;
  });
  out = out.replace(USER_PATH_DEVICE, (_m, p1: string) => {
    counter.bump("user_path");
    return `${p1}[REDACTED:user]`;
  });
  out = out.replace(MAC, () => {
    counter.bump("mac");
    return "[REDACTED:mac]";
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
    if (key && key.length >= 2) {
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
    if (key && SENSITIVE_KEY.test(key)) {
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
      "Text fields were masked for PII (email, IP, MAC, UNC host, user paths, " +
      "PC name, account, domain). Binary artifacts (.evtx, .dmp, .nfo) are NOT " +
      "redactable and still contain internal identifiers — share only via a " +
      "trusted IT/support channel.",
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

/** Gather the local machine identifiers used to seed redaction. */
export function contextFromEnv(pcNameFromCollection?: string | null): RedactionContext {
  return {
    pcName: pcNameFromCollection ?? process.env.COMPUTERNAME ?? null,
    userName: process.env.USERNAME ?? null,
    domain: process.env.USERDOMAIN ?? null,
    dnsDomain: process.env.USERDNSDOMAIN ?? null,
  };
}
