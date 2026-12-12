/**
 * Stage 4 of the inbound typestate pipeline (`AuthRead`) & strict RFC 8601
 * `Authentication-Results` parser (R-I4).
 *
 * Security invariants (R-I4, Lean `dkim_tier_requires_first_ar` & `later_ar_irrelevant`):
 * - Reads ONLY index 0 (the first `Authentication-Results` header in wire order,
 *   prepended by Cloudflare Email Routing). NEVER scans later fields!
 * - Accepts that first header ONLY when `authserv-id === "mx.cloudflare.net"`;
 *   otherwise records `cf: "unavailable"`.
 * - Records SPF, DKIM (per signature with `d=` and algorithm), and DMARC with
 *   explicit `From`-domain alignment.
 * - Every transport signal is explicitly labelled `signal_class: "classical"` (Q5).
 */

import type { MimeParsed } from "../mime/tree.ts";
import { asciiLowerCase, trimAsciiSpHtab } from "../proof/bytes.ts";
import type { OrderedHeader } from "../proof/mm-proof.ts";
import type { AddrSpec } from "../shared/brand.ts";

export const CLOUDFLARE_AUTHSERV_ID = "mx.cloudflare.net";

export type AuthMethodResult =
  | "pass"
  | "fail"
  | "softfail"
  | "neutral"
  | "none"
  | "temperror"
  | "permerror"
  | "policy"
  | "unknown";

export interface SpfAuthResult {
  readonly result: AuthMethodResult;
  readonly domain?: string | undefined;
  readonly signal_class: "classical";
}

export interface DkimAuthResult {
  readonly result: AuthMethodResult;
  readonly domain?: string | undefined;
  readonly selector?: string | undefined;
  readonly algorithm: string;
  readonly signal_class: "classical";
}

export interface DmarcAuthResult {
  readonly result: AuthMethodResult;
  readonly from_domain?: string | undefined;
  readonly aligned_with_from: boolean;
  readonly signal_class: "classical";
}

export interface CfAuthResults {
  readonly authserv_id: typeof CLOUDFLARE_AUTHSERV_ID;
  readonly signal_class: "classical";
  readonly spf: SpfAuthResult | null;
  readonly dkim: readonly DkimAuthResult[];
  readonly dmarc: DmarcAuthResult | null;
}

function normalizeAuthResult(raw: string): AuthMethodResult {
  const lower = asciiLowerCase(trimAsciiSpHtab(raw));
  switch (lower) {
    case "pass":
    case "fail":
    case "softfail":
    case "neutral":
    case "none":
    case "temperror":
    case "permerror":
    case "policy":
      return lower;
    default:
      return "unknown";
  }
}

/**
 * Strip RFC 5322/8601 parenthesized comments `(...)` outside quoted strings,
 * replacing each comment with a single space so adjacent tokens remain separated.
 */
function stripCommentsOutsideQuotes(input: string): string {
  let out = "";
  let inQuotes = false;
  let commentDepth = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === undefined) break;

    if (commentDepth > 0) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "(") {
        commentDepth += 1;
      } else if (ch === ")") {
        commentDepth -= 1;
        if (commentDepth === 0) {
          out += " ";
        }
      }
      continue;
    }

    if (inQuotes) {
      out += ch;
      if (ch === "\\") {
        const next = input[i + 1];
        if (next !== undefined) {
          out += next;
          i += 1;
        }
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      out += ch;
    } else if (ch === "(") {
      commentDepth = 1;
    } else {
      out += ch;
    }
  }

  return out;
}

/**
 * Split RFC 8601 header value on `;` outside quoted strings.
 */
function splitSemicolonsOutsideQuotes(input: string): readonly string[] {
  const parts: string[] = [];
  let inQuotes = false;
  let start = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ";") {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

/**
 * Tokenize a single RFC 8601 `resinfo` segment into whitespace-delimited tokens
 * while keeping quoted values intact.
 */
function tokenizeResinfo(segment: string): readonly string[] {
  const tokens: string[] = [];
  let i = 0;

  while (i < segment.length) {
    while (i < segment.length && (segment[i] === " " || segment[i] === "\t")) {
      i += 1;
    }
    if (i >= segment.length) break;

    let tok = "";
    let inQuotes = false;
    while (i < segment.length) {
      const ch = segment[i];
      if (ch === undefined) break;
      if (inQuotes) {
        if (ch === "\\") {
          const next = segment[i + 1];
          if (next !== undefined) {
            tok += next;
            i += 2;
            continue;
          }
        }
        if (ch === '"') {
          inQuotes = false;
          i += 1;
          continue;
        }
        tok += ch;
        i += 1;
      } else if (ch === '"') {
        inQuotes = true;
        i += 1;
      } else if (ch === " " || ch === "\t") {
        break;
      } else {
        tok += ch;
        i += 1;
      }
    }
    if (tok.length > 0) {
      tokens.push(tok);
    }
  }

  return tokens;
}

/**
 * Extract the domain portion from either an `addr-spec` (`user@domain`) or a bare domain.
 */
function extractDomain(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  let cleaned = asciiLowerCase(trimAsciiSpHtab(raw));
  if (cleaned.startsWith("<") && cleaned.endsWith(">")) {
    cleaned = cleaned.slice(1, -1);
  }
  const atIdx = cleaned.lastIndexOf("@");
  const domain = atIdx >= 0 ? cleaned.slice(atIdx + 1) : cleaned;
  if (domain.length === 0 || !domain.includes(".")) {
    return undefined;
  }
  return domain;
}

/**
 * Check DMARC domain alignment between `From` domain and an authenticated domain.
 * Requires exact match or valid organizational subdomain alignment (at least 2 DNS labels
 * on the shared parent so a bare TLD can never align).
 */
export function domainsAlign(fromDomain: string, authDomain: string): boolean {
  const f = asciiLowerCase(fromDomain);
  const a = asciiLowerCase(authDomain);
  if (f.length === 0 || a.length === 0) {
    return false;
  }
  if (f === a) {
    return true;
  }
  // Subdomain alignment only when the shorter domain has >= 2 labels (e.g. `example.com`).
  if (f.endsWith(`.${a}`) && a.split(".").length >= 2) {
    return true;
  }
  if (a.endsWith(`.${f}`) && f.split(".").length >= 2) {
    return true;
  }
  return false;
}

/**
 * Extract the `From` header's normalized domain from a branded `AddrSpec`.
 */
export function getAddrDomain(addr: AddrSpec): string {
  const at = addr.lastIndexOf("@");
  return at >= 0 ? asciiLowerCase(addr.slice(at + 1)) : "";
}

/**
 * Parse a single RFC 8601 `Authentication-Results` header value.
 * Returns `"unavailable"` if `authserv-id !== "mx.cloudflare.net"`.
 */
export function parseSingleAuthenticationResults(
  headerValue: string,
  fromAddr: AddrSpec,
): CfAuthResults | "unavailable" {
  const stripped = stripCommentsOutsideQuotes(headerValue);
  const segments = splitSemicolonsOutsideQuotes(stripped);
  const firstSeg = segments[0];
  if (firstSeg === undefined) {
    return "unavailable";
  }

  // Extract `authserv-id` (optional RFC 8601 version integer after whitespace is ignored).
  const authservTokens = tokenizeResinfo(firstSeg);
  const authservId = authservTokens[0] !== undefined ? asciiLowerCase(authservTokens[0]) : "";
  if (authservId !== CLOUDFLARE_AUTHSERV_ID) {
    return "unavailable";
  }

  const fromDomain = getAddrDomain(fromAddr);
  let spf: SpfAuthResult | null = null;
  const dkim: DkimAuthResult[] = [];
  let rawDmarc: { readonly result: AuthMethodResult; readonly headerFrom?: string | undefined } | null =
    null;

  for (let i = 1; i < segments.length; i += 1) {
    const seg = trimAsciiSpHtab(segments[i] ?? "");
    if (seg.length === 0 || asciiLowerCase(seg) === "none") {
      continue;
    }
    const tokens = tokenizeResinfo(seg);
    const head = tokens[0];
    if (head === undefined) {
      continue;
    }
    const eqIdx = head.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    // Strip optional method version (`/1`) per RFC 8601 §2.2
    const rawMethod = asciiLowerCase(head.slice(0, eqIdx));
    const slashIdx = rawMethod.indexOf("/");
    const method = slashIdx >= 0 ? rawMethod.slice(0, slashIdx) : rawMethod;
    const result = normalizeAuthResult(head.slice(eqIdx + 1));

    const props = new Map<string, string>();
    for (let t = 1; t < tokens.length; t += 1) {
      const tok = tokens[t];
      if (tok === undefined) continue;
      const peq = tok.indexOf("=");
      if (peq <= 0) continue;
      const pk = asciiLowerCase(tok.slice(0, peq));
      const pv = tok.slice(peq + 1);
      if (!props.has(pk)) {
        props.set(pk, pv);
      }
    }

    if (method === "spf") {
      const domain = extractDomain(props.get("smtp.mailfrom") ?? props.get("smtp.helo"));
      spf = {
        result,
        ...(domain !== undefined ? { domain } : {}),
        signal_class: "classical",
      };
    } else if (method === "dkim") {
      const domain = extractDomain(props.get("header.d"));
      const selector = props.get("header.s");
      const algorithm = asciiLowerCase(props.get("header.a") ?? "unknown");
      dkim.push({
        result,
        ...(domain !== undefined ? { domain } : {}),
        ...(selector !== undefined ? { selector } : {}),
        algorithm,
        signal_class: "classical",
      });
    } else if (method === "dmarc") {
      const headerFrom = extractDomain(props.get("header.from"));
      rawDmarc = {
        result,
        ...(headerFrom !== undefined ? { headerFrom } : {}),
      };
    }
  }

  let dmarc: DmarcAuthResult | null = null;
  if (rawDmarc !== null) {
    let aligned = false;
    if (rawDmarc.result === "pass") {
      if (rawDmarc.headerFrom !== undefined) {
        aligned = domainsAlign(fromDomain, rawDmarc.headerFrom);
      } else if (dkim.some((sig) => sig.result === "pass" && sig.domain !== undefined && domainsAlign(fromDomain, sig.domain))) {
        aligned = true;
      } else if (spf !== null && spf.result === "pass" && spf.domain !== undefined && domainsAlign(fromDomain, spf.domain)) {
        aligned = true;
      }
    }
    dmarc = {
      result: rawDmarc.result,
      ...(rawDmarc.headerFrom !== undefined ? { from_domain: rawDmarc.headerFrom } : {}),
      aligned_with_from: aligned,
      signal_class: "classical",
    };
  }

  return {
    authserv_id: CLOUDFLARE_AUTHSERV_ID,
    signal_class: "classical",
    spf,
    dkim: Object.freeze(dkim),
    dmarc,
  };
}

/**
 * Inspect **ONLY index 0** of all `Authentication-Results` headers in wire order.
 * Any subsequent `Authentication-Results` header (e.g. attacker-injected below
 * Cloudflare's prepended field) is NEVER read or scanned (R-I4).
 */
export function parseFirstAuthenticationResults(
  orderedHeaders: readonly OrderedHeader[],
  fromAddr: AddrSpec,
): CfAuthResults | "unavailable" {
  // Find ONLY the first `Authentication-Results` header (index 0) and stop immediately.
  let firstArValue: string | undefined;
  for (const h of orderedHeaders) {
    if (asciiLowerCase(h.name) === "authentication-results") {
      firstArValue = h.value;
      break;
    }
  }
  if (firstArValue === undefined) {
    return "unavailable";
  }
  return parseSingleAuthenticationResults(firstArValue, fromAddr);
}

// ---------------------------------------------------------------------------
// Stage 4 Typestate: `AuthRead` (constructible ONLY from `MimeParsed`)
// ---------------------------------------------------------------------------

const AUTH_READ_SEAL = Symbol("AuthRead");

export class AuthRead {
  private readonly _stageTag: typeof AUTH_READ_SEAL;
  readonly stage = "AuthRead";
  readonly mimeStage: MimeParsed;
  readonly cfAuth: CfAuthResults | "unavailable";

  constructor(
    seal: typeof AUTH_READ_SEAL,
    mimeStage: MimeParsed,
    cfAuth: CfAuthResults | "unavailable",
  ) {
    if (seal !== AUTH_READ_SEAL) {
      throw new Error("AuthRead can only be constructed by readAuthStage");
    }
    this._stageTag = seal;
    this.mimeStage = mimeStage;
    this.cfAuth = cfAuth;
  }

  get isSealedAuthRead(): boolean {
    return this._stageTag === AUTH_READ_SEAL;
  }
}

/**
 * Typestate transition `MimeParsed → AuthRead`.
 */
export function readAuthStage(mimeStage: MimeParsed): AuthRead {
  if (!mimeStage.isSealedMimeParsed) {
    throw new Error("invalid MimeParsed typestate");
  }
  const cfAuth = parseFirstAuthenticationResults(
    mimeStage.headersStage.orderedHeaders,
    mimeStage.headersStage.parsedHeaders.from,
  );
  return new AuthRead(AUTH_READ_SEAL, mimeStage, cfAuth);
}
