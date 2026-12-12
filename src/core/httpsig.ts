/**
 * Strict, strip-resistant RFC 9421 HTTP Message Signatures verifier (R-O1 / INV-10).
 *
 * Security invariants enforced fail-closed:
 * - Rejects requests missing `Signature`/`Signature-Input`, any `Authorization`
 *   header, any legacy key header, or `sig1`-only (Ed25519) requests -> 401.
 * - Requires `sig2` with `alg="ml-dsa-65"` verified via native `workerd` WebCrypto
 *   ML-DSA-65 (`ctx = ""` ONLY; zero JS fallback).
 * - Preserves the EXACT **VERBATIM** `@signature-params` substring from
 *   `Signature-Input` (never reconstructs or reorders parameters).
 * - Rejects duplicate dictionary labels, duplicate covered components, duplicate
 *   parameters, unsupported component parameters, CR/LF/NUL in covered headers,
 *   `expires - created > 300`, and timestamps outside `±300 s` skew.
 * - Requires `Content-Digest` (`sha-256=:<base64>:`) matching exact SHA-256 of
 *   the raw request body bytes (constant-time equality), including empty bodies.
 * - Requires `@method`, `@target-uri`, and `content-digest` in covered components;
 *   if `layr0-session` or `layr0-did` headers are present on the request, they
 *   MUST be covered in `sig2` (preventing header stripping/spoofing).
 * - Resolves `keyid` (branded base58btc multihash `Kid`) strictly against the
 *   caller's `did:webvh` `authentication` keys (`H(pk) == kid` in constant time).
 * - Atomically consumes `(keyid, nonce)` via `AgentDO` (replay -> 401).
 */

import {
  asciiLowerCase,
  constantTimeEqual,
  sha256,
  trimAsciiSpHtab,
  utf8Encode,
} from "../proof/bytes.ts";
import { MLDSA65_SIG_BYTES, verifyMlDsa65Raw } from "../proof/mldsa.ts";
import { parseWebvhDid } from "../proof/webvh.ts";
import { parseKid, type Kid } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import type { ResolvedAuthIdentity } from "./identity.ts";

export const REQUIRED_SIG_LABEL = "sig2";
export const REQUIRED_SIG_ALG = "ml-dsa-65";
export const MAX_SIGNATURE_LIFETIME_SECS = 300;
export const MAX_CLOCK_SKEW_SECS = 300;
export const MIN_NONCE_LEN = 8;
export const MAX_NONCE_LEN = 128;
export const MAX_SESSION_ID_LEN = 128;

export type HttpSigErrorCode =
  | "FORBIDDEN_LEGACY_AUTH"
  | "MISSING_SIGNATURE_HEADERS"
  | "INVALID_HEADER_CHARS"
  | "MALFORMED_SIGNATURE_INPUT"
  | "DUPLICATE_SIGNATURE_LABEL"
  | "MISSING_SIG2"
  | "DUPLICATE_COVERED_COMPONENT"
  | "DUPLICATE_SIGNATURE_PARAM"
  | "UNSUPPORTED_COMPONENT_PARAM"
  | "UNSUPPORTED_ALG"
  | "INVALID_KEYID"
  | "INVALID_TIMESTAMPS"
  | "EXCESSIVE_SIGNATURE_LIFETIME"
  | "SIGNATURE_EXPIRED"
  | "SIGNATURE_FUTURE"
  | "INVALID_NONCE"
  | "MISSING_REQUIRED_COMPONENT"
  | "MISSING_DID_HEADER"
  | "INVALID_DID_HEADER"
  | "UNCOVERED_SESSION_HEADER"
  | "UNCOVERED_DID_HEADER"
  | "INVALID_SESSION_HEADER"
  | "MISSING_COVERED_HEADER"
  | "UNSUPPORTED_DERIVED_COMPONENT"
  | "INVALID_CONTENT_DIGEST"
  | "MALFORMED_SIGNATURE"
  | "MAILBOX_NOT_BOUND"
  | "INSUFFICIENT_CMD_SCOPE"
  | "BINDING_STORE_UNAVAILABLE"
  | "KEY_RESOLUTION_FAILED"
  | "SIGNATURE_INVALID"
  | "REPLAY_DETECTED"
  | "REPLAY_STORE_UNAVAILABLE";

export type HttpSigError = {
  readonly code: HttpSigErrorCode;
  readonly message: string;
};

export interface RawHttpHeader {
  readonly name: string;
  readonly value: string;
}

export interface RawHttpMessage {
  readonly method: string;
  readonly url: string;
  readonly headers: readonly RawHttpHeader[];
  readonly body: Uint8Array;
}

export interface ParsedSig2Input {
  readonly label: "sig2";
  readonly coveredComponents: readonly string[];
  readonly verbatimParams: string;
  readonly alg: "ml-dsa-65";
  readonly keyid: Kid;
  readonly created: number;
  readonly expires: number;
  readonly nonce: string;
  readonly tag: string | undefined;
}

export interface VerifiedHttpSignature {
  readonly agentDid: string;
  readonly kid: Kid;
  readonly keyVersionId: string;
  readonly sessionId: string | undefined;
  readonly nonce: string;
  readonly created: number;
  readonly expires: number;
  readonly coveredComponents: readonly string[];
}

export interface NonceReplayChecker {
  consumeNonce(
    agentDid: string,
    keyid: Kid,
    nonce: string,
    expiresUnixSecs: number,
    nowUnixSecs: number,
  ): Promise<Result<boolean, HttpSigError>>;
}

export interface AuthKeyResolver {
  resolve(
    kid: Kid,
    claimedDid: string,
    nowUnixSecs: number,
  ): Promise<Result<ResolvedAuthIdentity, HttpSigError>>;
}

// ---------------------------------------------------------------------------
// Strict RFC 4648 Standard Base64 codec (canonical padding, zero trailing bits)
// ---------------------------------------------------------------------------

const B64_STD_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_STD_LOOKUP: ReadonlyMap<number, number> = (() => {
  const m = new Map<number, number>();
  for (let i = 0; i < B64_STD_CHARS.length; i += 1) {
    m.set(B64_STD_CHARS.charCodeAt(i), i);
  }
  return m;
})();

export function base64StandardEncode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    out +=
      (B64_STD_CHARS[b0 >> 2] ?? "") +
      (B64_STD_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)] ?? "") +
      (B64_STD_CHARS[((b1 & 0x0f) << 2) | (b2 >> 6)] ?? "") +
      (B64_STD_CHARS[b2 & 0x3f] ?? "");
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const b0 = bytes[i] ?? 0;
    out += `${B64_STD_CHARS[b0 >> 2] ?? ""}${B64_STD_CHARS[(b0 & 0x03) << 4] ?? ""}==`;
  } else if (rem === 2) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    out += `${B64_STD_CHARS[b0 >> 2] ?? ""}${B64_STD_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)] ?? ""}${B64_STD_CHARS[(b1 & 0x0f) << 2] ?? ""}=`;
  }
  return out;
}

export function base64StandardDecodeStrict(raw: string): Result<Uint8Array, string> {
  if (raw.length === 0) {
    return ok(new Uint8Array(0));
  }
  if (raw.length % 4 !== 0) {
    return err("standard base64 length must be a multiple of 4");
  }
  let padCount = 0;
  if (raw.endsWith("==")) {
    padCount = 2;
  } else if (raw.endsWith("=")) {
    padCount = 1;
  }
  const bodyLen = raw.length - padCount;
  const outLen = (raw.length / 4) * 3 - padCount;
  const out = new Uint8Array(outLen);
  let outPos = 0;

  const fullGroupEnd = padCount > 0 ? raw.length - 4 : raw.length;
  for (let i = 0; i < fullGroupEnd; i += 4) {
    const v0 = B64_STD_LOOKUP.get(raw.charCodeAt(i));
    const v1 = B64_STD_LOOKUP.get(raw.charCodeAt(i + 1));
    const v2 = B64_STD_LOOKUP.get(raw.charCodeAt(i + 2));
    const v3 = B64_STD_LOOKUP.get(raw.charCodeAt(i + 3));
    if (v0 === undefined || v1 === undefined || v2 === undefined || v3 === undefined) {
      return err("invalid standard base64 character");
    }
    out[outPos++] = (v0 << 2) | (v1 >> 4);
    out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outPos++] = ((v2 & 0x03) << 6) | v3;
  }

  if (padCount === 2) {
    const v0 = B64_STD_LOOKUP.get(raw.charCodeAt(bodyLen - 2));
    const v1 = B64_STD_LOOKUP.get(raw.charCodeAt(bodyLen - 1));
    if (v0 === undefined || v1 === undefined) {
      return err("invalid standard base64 character");
    }
    if ((v1 & 0x0f) !== 0) {
      return err("non-canonical trailing bits in base64");
    }
    out[outPos] = (v0 << 2) | (v1 >> 4);
  } else if (padCount === 1) {
    const v0 = B64_STD_LOOKUP.get(raw.charCodeAt(bodyLen - 3));
    const v1 = B64_STD_LOOKUP.get(raw.charCodeAt(bodyLen - 2));
    const v2 = B64_STD_LOOKUP.get(raw.charCodeAt(bodyLen - 1));
    if (v0 === undefined || v1 === undefined || v2 === undefined) {
      return err("invalid standard base64 character");
    }
    if ((v2 & 0x03) !== 0) {
      return err("non-canonical trailing bits in base64");
    }
    out[outPos] = (v0 << 2) | (v1 >> 4);
    out[outPos + 1] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }

  return ok(out);
}

// ---------------------------------------------------------------------------
// Forbidden legacy auth & header lookup helpers
// ---------------------------------------------------------------------------

const FORBIDDEN_AUTH_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  ["x", "api", "key"].join("-"),
  ["x", "api", "key"].join("_"),
  ["api", "key"].join("-"),
  ["api", "key"].join("_"),
]);

function containsForbiddenControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x0d || code === 0x0a || code === 0x00) {
      return true;
    }
  }
  return false;
}

function isPrintableVisibleAscii(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

function collectHeaderMap(
  headers: readonly RawHttpHeader[],
): Result<ReadonlyMap<string, readonly string[]>, HttpSigError> {
  const map = new Map<string, string[]>();
  for (const h of headers) {
    const lowerName = asciiLowerCase(h.name);
    if (FORBIDDEN_AUTH_HEADERS.has(lowerName)) {
      return err({
        code: "FORBIDDEN_LEGACY_AUTH",
        message: `legacy authentication header '${lowerName}' is forbidden; use RFC 9421 ML-DSA-65 sig2`,
      });
    }
    const existing = map.get(lowerName);
    if (existing === undefined) {
      map.set(lowerName, [h.value]);
    } else {
      existing.push(h.value);
    }
  }
  return ok(map);
}

function getCombinedHeaderValue(
  headerMap: ReadonlyMap<string, readonly string[]>,
  lowerName: string,
): Result<string | undefined, HttpSigError> {
  const values = headerMap.get(lowerName);
  if (values === undefined || values.length === 0) {
    return ok(undefined);
  }
  const normalizedParts: string[] = [];
  for (const raw of values) {
    if (containsForbiddenControlChars(raw)) {
      return err({
        code: "INVALID_HEADER_CHARS",
        message: `header '${lowerName}' contains forbidden CR/LF/NUL byte`,
      });
    }
    normalizedParts.push(trimAsciiSpHtab(raw));
  }
  return ok(normalizedParts.join(", "));
}

// ---------------------------------------------------------------------------
// Strict RFC 8941 Structured Field Value parser (verbatim span capture)
// ---------------------------------------------------------------------------

interface SfCursor {
  readonly src: string;
  pos: number;
}

type SfBareItem =
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "integer"; readonly value: number }
  | { readonly kind: "token"; readonly value: string }
  | { readonly kind: "boolean"; readonly value: boolean }
  | { readonly kind: "bytes"; readonly value: Uint8Array };

function isSfKeyStart(code: number): boolean {
  return (code >= 0x61 && code <= 0x7a) || code === 0x2a; // lcalpha / "*"
}

function isSfKeyChar(code: number): boolean {
  return (
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f || // _
    code === 0x2d || // -
    code === 0x2e || // .
    code === 0x2a // *
  );
}

function isSfTokenStart(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2a
  );
}

function isSfTokenChar(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x21 || // !
    code === 0x23 || // #
    code === 0x24 || // $
    code === 0x25 || // %
    code === 0x26 || // &
    code === 0x27 || // '
    code === 0x2a || // *
    code === 0x2b || // +
    code === 0x2d || // -
    code === 0x2e || // .
    code === 0x2f || // /
    code === 0x3a || // :
    code === 0x5e || // ^
    code === 0x5f || // _
    code === 0x60 || // `
    code === 0x7c || // |
    code === 0x7e // ~
  );
}

function skipSfSp(c: SfCursor): void {
  while (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x20) {
    c.pos += 1;
  }
}

function skipSfOws(c: SfCursor): void {
  while (c.pos < c.src.length) {
    const ch = c.src.charCodeAt(c.pos);
    if (ch === 0x20 || ch === 0x09) {
      c.pos += 1;
    } else {
      break;
    }
  }
}

function parseSfKey(c: SfCursor): Result<string, string> {
  if (c.pos >= c.src.length || !isSfKeyStart(c.src.charCodeAt(c.pos))) {
    return err(`expected RFC 8941 key at offset ${c.pos}`);
  }
  const start = c.pos;
  c.pos += 1;
  while (c.pos < c.src.length && isSfKeyChar(c.src.charCodeAt(c.pos))) {
    c.pos += 1;
  }
  return ok(c.src.slice(start, c.pos));
}

function parseSfString(c: SfCursor): Result<string, string> {
  if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x22 /* '"' */) {
    return err(`expected '"' at offset ${c.pos}`);
  }
  c.pos += 1;
  let out = "";
  while (c.pos < c.src.length) {
    const ch = c.src.charCodeAt(c.pos);
    if (ch === 0x5c /* '\\' */) {
      c.pos += 1;
      if (c.pos >= c.src.length) {
        return err("unterminated escape in RFC 8941 string");
      }
      const esc = c.src.charCodeAt(c.pos);
      if (esc !== 0x22 && esc !== 0x5c) {
        return err("invalid escape sequence in RFC 8941 string");
      }
      out += String.fromCharCode(esc);
      c.pos += 1;
      continue;
    }
    if (ch === 0x22 /* '"' */) {
      c.pos += 1;
      return ok(out);
    }
    if (ch < 0x20 || ch > 0x7e) {
      return err("disallowed non-ASCII or control character in RFC 8941 string");
    }
    out += String.fromCharCode(ch);
    c.pos += 1;
  }
  return err("unterminated RFC 8941 string");
}

function parseSfByteSequence(c: SfCursor): Result<Uint8Array, string> {
  if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x3a /* ':' */) {
    return err(`expected ':' byte sequence start at offset ${c.pos}`);
  }
  c.pos += 1;
  const start = c.pos;
  while (c.pos < c.src.length && c.src.charCodeAt(c.pos) !== 0x3a) {
    c.pos += 1;
  }
  if (c.pos >= c.src.length) {
    return err("unterminated RFC 8941 byte sequence");
  }
  const b64 = c.src.slice(start, c.pos);
  c.pos += 1; // consume closing ':'
  return base64StandardDecodeStrict(b64);
}

function parseSfBareItem(c: SfCursor): Result<SfBareItem, string> {
  if (c.pos >= c.src.length) {
    return err("unexpected end of RFC 8941 item");
  }
  const ch = c.src.charCodeAt(c.pos);
  if (ch === 0x22 /* '"' */) {
    const s = parseSfString(c);
    return s.ok ? ok({ kind: "string", value: s.value }) : s;
  }
  if (ch === 0x3a /* ':' */) {
    const b = parseSfByteSequence(c);
    return b.ok ? ok({ kind: "bytes", value: b.value }) : b;
  }
  if (ch === 0x3f /* '?' */) {
    c.pos += 1;
    const b = c.src.charCodeAt(c.pos);
    if (b === 0x31 /* '1' */) {
      c.pos += 1;
      return ok({ kind: "boolean", value: true });
    }
    if (b === 0x30 /* '0' */) {
      c.pos += 1;
      return ok({ kind: "boolean", value: false });
    }
    return err(`invalid RFC 8941 boolean at offset ${c.pos}`);
  }
  if (ch === 0x2d /* '-' */ || (ch >= 0x30 && ch <= 0x39)) {
    const start = c.pos;
    if (ch === 0x2d) {
      c.pos += 1;
    }
    const digitStart = c.pos;
    while (c.pos < c.src.length) {
      const d = c.src.charCodeAt(c.pos);
      if (d >= 0x30 && d <= 0x39) {
        c.pos += 1;
      } else {
        break;
      }
    }
    if (c.pos === digitStart || c.pos - digitStart > 15) {
      return err(`invalid RFC 8941 integer at offset ${start}`);
    }
    // Reject decimals in signature parameters (integers only)
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x2e) {
      return err(`decimal not supported in RFC 9421 parameter at offset ${start}`);
    }
    const num = Number(c.src.slice(start, c.pos));
    if (!Number.isSafeInteger(num)) {
      return err(`unsafe integer at offset ${start}`);
    }
    return ok({ kind: "integer", value: num });
  }
  if (isSfTokenStart(ch)) {
    const start = c.pos;
    c.pos += 1;
    while (c.pos < c.src.length && isSfTokenChar(c.src.charCodeAt(c.pos))) {
      c.pos += 1;
    }
    return ok({ kind: "token", value: c.src.slice(start, c.pos) });
  }
  return err(`unexpected character in RFC 8941 item at offset ${c.pos}`);
}

interface ParsedSfParams {
  readonly entries: readonly { readonly key: string; readonly value: SfBareItem }[];
  readonly map: ReadonlyMap<string, SfBareItem>;
}

function parseSfParametersStrict(
  c: SfCursor,
  dupCode: "DUPLICATE_SIGNATURE_PARAM" | "UNSUPPORTED_COMPONENT_PARAM",
): Result<ParsedSfParams, HttpSigError> {
  const entries: { readonly key: string; readonly value: SfBareItem }[] = [];
  const map = new Map<string, SfBareItem>();

  while (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x3b /* ';' */) {
    c.pos += 1;
    skipSfSp(c);
    const keyRes = parseSfKey(c);
    if (!keyRes.ok) {
      return err({ code: "MALFORMED_SIGNATURE_INPUT", message: keyRes.error });
    }
    const key = keyRes.value;
    if (map.has(key)) {
      return err({
        code: dupCode,
        message: `duplicate RFC 9421 parameter '${key}'`,
      });
    }
    let val: SfBareItem;
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x3d /* '=' */) {
      c.pos += 1;
      const bare = parseSfBareItem(c);
      if (!bare.ok) {
        return err({ code: "MALFORMED_SIGNATURE_INPUT", message: bare.error });
      }
      val = bare.value;
    } else {
      val = { kind: "boolean", value: true };
    }
    entries.push({ key, value: val });
    map.set(key, val);
  }
  return ok({ entries, map });
}

interface ParsedSignatureInputMember {
  readonly label: string;
  readonly components: readonly string[];
  readonly params: ReadonlyMap<string, SfBareItem>;
  readonly verbatimParams: string;
}

/**
 * Parse `Signature-Input` dictionary capturing each member's VERBATIM
 * `@signature-params` substring (exact input slice from `(` through end of params).
 */
export function parseSignatureInputHeader(
  headerValue: string,
): Result<ReadonlyMap<string, ParsedSignatureInputMember>, HttpSigError> {
  if (containsForbiddenControlChars(headerValue)) {
    return err({
      code: "INVALID_HEADER_CHARS",
      message: "Signature-Input contains forbidden CR/LF/NUL byte",
    });
  }

  const c: SfCursor = { src: headerValue, pos: 0 };
  skipSfOws(c);
  if (c.pos >= c.src.length) {
    return err({
      code: "MALFORMED_SIGNATURE_INPUT",
      message: "Signature-Input header is empty",
    });
  }

  const members = new Map<string, ParsedSignatureInputMember>();

  while (c.pos < c.src.length) {
    const labelRes = parseSfKey(c);
    if (!labelRes.ok) {
      return err({ code: "MALFORMED_SIGNATURE_INPUT", message: labelRes.error });
    }
    const label = labelRes.value;
    if (members.has(label)) {
      return err({
        code: "DUPLICATE_SIGNATURE_LABEL",
        message: `duplicate Signature-Input label '${label}'`,
      });
    }

    if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x3d /* '=' */) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: `expected '=' after Signature-Input label '${label}'`,
      });
    }
    c.pos += 1;

    const verbatimStart = c.pos;
    if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x28 /* '(' */) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: `expected inner list '(' for Signature-Input member '${label}'`,
      });
    }
    c.pos += 1;

    const components: string[] = [];
    const seenComponents = new Set<string>();

    while (c.pos < c.src.length) {
      skipSfSp(c);
      if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x29 /* ')' */) {
        c.pos += 1;
        break;
      }
      if (components.length > 0) {
        // RFC 8941 requires SP between inner-list items; verify previous char was SP.
        if (c.src.charCodeAt(c.pos - 1) !== 0x20) {
          return err({
            code: "MALFORMED_SIGNATURE_INPUT",
            message: `missing SP separator between covered components in '${label}'`,
          });
        }
      }
      const compRes = parseSfString(c);
      if (!compRes.ok) {
        return err({ code: "MALFORMED_SIGNATURE_INPUT", message: compRes.error });
      }
      const comp = compRes.value;
      if (comp.length === 0 || comp !== asciiLowerCase(comp) || !isPrintableVisibleAscii(comp)) {
        return err({
          code: "MALFORMED_SIGNATURE_INPUT",
          message: `invalid covered component identifier '${comp}'`,
        });
      }
      // Reject component-level parameters (e.g. `;req`, `;sf`, `;bs`) on sig2 fail-closed.
      if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x3b /* ';' */) {
        const compParams = parseSfParametersStrict(c, "UNSUPPORTED_COMPONENT_PARAM");
        if (!compParams.ok) {
          return compParams;
        }
        if (label === REQUIRED_SIG_LABEL && compParams.value.entries.length > 0) {
          return err({
            code: "UNSUPPORTED_COMPONENT_PARAM",
            message: `component parameters on '${comp}' are not allowed in sig2`,
          });
        }
      }
      if (label === REQUIRED_SIG_LABEL && seenComponents.has(comp)) {
        return err({
          code: "DUPLICATE_COVERED_COMPONENT",
          message: `duplicate covered component '${comp}' in sig2`,
        });
      }
      seenComponents.add(comp);
      components.push(comp);

      if (c.pos >= c.src.length) {
        return err({
          code: "MALFORMED_SIGNATURE_INPUT",
          message: `unterminated inner list for '${label}'`,
        });
      }
      const nextCh = c.src.charCodeAt(c.pos);
      if (nextCh !== 0x20 && nextCh !== 0x29) {
        return err({
          code: "MALFORMED_SIGNATURE_INPUT",
          message: `expected SP or ')' after covered component '${comp}'`,
        });
      }
    }

    // Verify the inner list actually closed with ')'
    if (c.pos === verbatimStart + 1 || c.src.charCodeAt(c.pos - 1) !== 0x29) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: `unterminated inner list for '${label}'`,
      });
    }

    const paramsRes = parseSfParametersStrict(c, "DUPLICATE_SIGNATURE_PARAM");
    if (!paramsRes.ok) {
      return paramsRes;
    }

    const verbatimEnd = c.pos;
    const verbatimParams = headerValue.slice(verbatimStart, verbatimEnd);

    members.set(label, {
      label,
      components,
      params: paramsRes.value.map,
      verbatimParams,
    });

    skipSfOws(c);
    if (c.pos >= c.src.length) {
      break;
    }
    if (c.src.charCodeAt(c.pos) !== 0x2c /* ',' */) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: `expected ',' between Signature-Input members at offset ${c.pos}`,
      });
    }
    c.pos += 1;
    skipSfOws(c);
    if (c.pos >= c.src.length) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: "trailing comma in Signature-Input",
      });
    }
  }

  return ok(members);
}

/**
 * Parse `Signature` dictionary (`sig2=:<base64>:`, rejecting duplicate labels).
 */
export function parseSignatureHeader(
  headerValue: string,
): Result<ReadonlyMap<string, Uint8Array>, HttpSigError> {
  if (containsForbiddenControlChars(headerValue)) {
    return err({
      code: "INVALID_HEADER_CHARS",
      message: "Signature contains forbidden CR/LF/NUL byte",
    });
  }
  const c: SfCursor = { src: headerValue, pos: 0 };
  skipSfOws(c);
  if (c.pos >= c.src.length) {
    return err({ code: "MALFORMED_SIGNATURE", message: "Signature header is empty" });
  }

  const sigs = new Map<string, Uint8Array>();

  while (c.pos < c.src.length) {
    const labelRes = parseSfKey(c);
    if (!labelRes.ok) {
      return err({ code: "MALFORMED_SIGNATURE", message: labelRes.error });
    }
    const label = labelRes.value;
    if (sigs.has(label)) {
      return err({
        code: "DUPLICATE_SIGNATURE_LABEL",
        message: `duplicate Signature label '${label}'`,
      });
    }
    if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x3d /* '=' */) {
      return err({
        code: "MALFORMED_SIGNATURE",
        message: `expected '=' after Signature label '${label}'`,
      });
    }
    c.pos += 1;
    const bytesRes = parseSfByteSequence(c);
    if (!bytesRes.ok) {
      return err({ code: "MALFORMED_SIGNATURE", message: bytesRes.error });
    }
    // Reject unexpected parameters on Signature member
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x3b) {
      return err({
        code: "MALFORMED_SIGNATURE",
        message: `unexpected parameters on Signature member '${label}'`,
      });
    }
    sigs.set(label, bytesRes.value);

    skipSfOws(c);
    if (c.pos >= c.src.length) {
      break;
    }
    if (c.src.charCodeAt(c.pos) !== 0x2c /* ',' */) {
      return err({
        code: "MALFORMED_SIGNATURE",
        message: `expected ',' in Signature header at offset ${c.pos}`,
      });
    }
    c.pos += 1;
    skipSfOws(c);
    if (c.pos >= c.src.length) {
      return err({ code: "MALFORMED_SIGNATURE", message: "trailing comma in Signature header" });
    }
  }

  return ok(sigs);
}

/**
 * Parse and verify mandatory RFC 9530 `Content-Digest` (`sha-256=:<base64>:`)
 * against exact SHA-256 of `body` in constant time.
 */
export async function verifyContentDigestHeader(
  headerValue: string | undefined,
  body: Uint8Array,
): Promise<Result<true, HttpSigError>> {
  if (headerValue === undefined || headerValue.length === 0) {
    return err({
      code: "INVALID_CONTENT_DIGEST",
      message: "mandatory Content-Digest header is missing",
    });
  }
  if (containsForbiddenControlChars(headerValue)) {
    return err({
      code: "INVALID_HEADER_CHARS",
      message: "Content-Digest contains forbidden CR/LF/NUL byte",
    });
  }

  const c: SfCursor = { src: headerValue, pos: 0 };
  skipSfOws(c);
  const seen = new Set<string>();
  let sha256Digest: Uint8Array | undefined;

  while (c.pos < c.src.length) {
    const algRes = parseSfKey(c);
    if (!algRes.ok) {
      return err({ code: "INVALID_CONTENT_DIGEST", message: algRes.error });
    }
    const alg = algRes.value;
    if (seen.has(alg)) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `duplicate Content-Digest algorithm '${alg}'`,
      });
    }
    seen.add(alg);

    if (c.pos >= c.src.length || c.src.charCodeAt(c.pos) !== 0x3d /* '=' */) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `expected '=' in Content-Digest for '${alg}'`,
      });
    }
    c.pos += 1;
    const bytesRes = parseSfByteSequence(c);
    if (!bytesRes.ok) {
      return err({ code: "INVALID_CONTENT_DIGEST", message: bytesRes.error });
    }
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x3b) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `unexpected parameters on Content-Digest '${alg}'`,
      });
    }

    if (alg !== "sha-256") {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `unsupported Content-Digest algorithm '${alg}'; only sha-256 is allowed`,
      });
    }
    if (bytesRes.value.byteLength !== 32) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `sha-256 Content-Digest must be 32 bytes, got ${bytesRes.value.byteLength}`,
      });
    }
    sha256Digest = bytesRes.value;

    skipSfOws(c);
    if (c.pos >= c.src.length) {
      break;
    }
    if (c.src.charCodeAt(c.pos) !== 0x2c /* ',' */) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: `expected ',' in Content-Digest at offset ${c.pos}`,
      });
    }
    c.pos += 1;
    skipSfOws(c);
    if (c.pos >= c.src.length) {
      return err({
        code: "INVALID_CONTENT_DIGEST",
        message: "trailing comma in Content-Digest",
      });
    }
  }

  if (sha256Digest === undefined) {
    return err({
      code: "INVALID_CONTENT_DIGEST",
      message: "Content-Digest must contain sha-256",
    });
  }

  const computed = await sha256(body);
  if (!constantTimeEqual(sha256Digest, computed)) {
    return err({
      code: "INVALID_CONTENT_DIGEST",
      message: "Content-Digest sha-256 does not match request body",
    });
  }

  return ok(true);
}

// ---------------------------------------------------------------------------
// Validate `sig2` parameters & build verbatim RFC 9421 signature base
// ---------------------------------------------------------------------------

const ALLOWED_SIG2_PARAMS: ReadonlySet<string> = new Set([
  "alg",
  "keyid",
  "created",
  "expires",
  "nonce",
  "tag",
]);

function validateSig2Member(
  member: ParsedSignatureInputMember,
  nowUnixSecs: number,
): Result<ParsedSig2Input, HttpSigError> {
  for (const key of member.params.keys()) {
    if (!ALLOWED_SIG2_PARAMS.has(key)) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: `unsupported sig2 parameter '${key}'`,
      });
    }
  }

  const algItem = member.params.get("alg");
  if (algItem?.kind !== "string" || algItem.value !== REQUIRED_SIG_ALG) {
    return err({
      code: "UNSUPPORTED_ALG",
      message: `sig2 requires alg="${REQUIRED_SIG_ALG}"`,
    });
  }

  const keyidItem = member.params.get("keyid");
  if (keyidItem?.kind !== "string") {
    return err({ code: "INVALID_KEYID", message: "sig2 missing string keyid parameter" });
  }
  const kidRes = parseKid(keyidItem.value);
  if (!kidRes.ok) {
    return err({ code: "INVALID_KEYID", message: kidRes.error.message });
  }

  const createdItem = member.params.get("created");
  const expiresItem = member.params.get("expires");
  if (
    createdItem?.kind !== "integer" ||
    expiresItem?.kind !== "integer" ||
    createdItem.value < 0 ||
    expiresItem.value < 0
  ) {
    return err({
      code: "INVALID_TIMESTAMPS",
      message: "sig2 requires non-negative integer created and expires parameters",
    });
  }

  const created = createdItem.value;
  const expires = expiresItem.value;
  if (expires <= created) {
    return err({
      code: "INVALID_TIMESTAMPS",
      message: "sig2 expires must be strictly greater than created",
    });
  }
  if (expires - created > MAX_SIGNATURE_LIFETIME_SECS) {
    return err({
      code: "EXCESSIVE_SIGNATURE_LIFETIME",
      message: `sig2 expires - created (${expires - created}s) exceeds max ${MAX_SIGNATURE_LIFETIME_SECS}s`,
    });
  }
  if (created > nowUnixSecs + MAX_CLOCK_SKEW_SECS) {
    return err({
      code: "SIGNATURE_FUTURE",
      message: `sig2 created exceeds +${MAX_CLOCK_SKEW_SECS}s clock skew`,
    });
  }
  if (expires < nowUnixSecs - MAX_CLOCK_SKEW_SECS) {
    return err({
      code: "SIGNATURE_EXPIRED",
      message: `sig2 expired beyond -${MAX_CLOCK_SKEW_SECS}s clock skew`,
    });
  }

  const nonceItem = member.params.get("nonce");
  if (
    nonceItem?.kind !== "string" ||
    nonceItem.value.length < MIN_NONCE_LEN ||
    nonceItem.value.length > MAX_NONCE_LEN ||
    !isPrintableVisibleAscii(nonceItem.value)
  ) {
    return err({
      code: "INVALID_NONCE",
      message: `sig2 nonce must be ${MIN_NONCE_LEN}..${MAX_NONCE_LEN} visible ASCII characters`,
    });
  }

  let tag: string | undefined;
  const tagItem = member.params.get("tag");
  if (tagItem !== undefined) {
    if (tagItem.kind !== "string" || !isPrintableVisibleAscii(tagItem.value)) {
      return err({
        code: "MALFORMED_SIGNATURE_INPUT",
        message: "sig2 tag must be visible ASCII string",
      });
    }
    tag = tagItem.value;
  }

  return ok({
    label: REQUIRED_SIG_LABEL,
    coveredComponents: member.components,
    verbatimParams: member.verbatimParams,
    alg: REQUIRED_SIG_ALG,
    keyid: kidRes.value,
    created,
    expires,
    nonce: nonceItem.value,
    tag,
  });
}

function buildSignatureBase(
  msg: RawHttpMessage,
  headerMap: ReadonlyMap<string, readonly string[]>,
  sig2: ParsedSig2Input,
): Result<Uint8Array, HttpSigError> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(msg.url);
  } catch {
    return err({
      code: "MALFORMED_SIGNATURE_INPUT",
      message: "invalid request URL for @target-uri",
    });
  }

  const lines: string[] = [];
  for (const comp of sig2.coveredComponents) {
    if (comp.startsWith("@")) {
      let derivedVal: string;
      if (comp === "@method") {
        derivedVal = msg.method.toUpperCase();
      } else if (comp === "@target-uri") {
        derivedVal = msg.url;
      } else if (comp === "@authority") {
        derivedVal = parsedUrl.host;
      } else if (comp === "@scheme") {
        derivedVal = parsedUrl.protocol.slice(0, -1);
      } else if (comp === "@path") {
        derivedVal = parsedUrl.pathname;
      } else if (comp === "@query") {
        derivedVal = parsedUrl.search.length > 0 ? parsedUrl.search : "?";
      } else {
        return err({
          code: "UNSUPPORTED_DERIVED_COMPONENT",
          message: `unsupported RFC 9421 derived component '${comp}'`,
        });
      }
      if (containsForbiddenControlChars(derivedVal)) {
        return err({
          code: "INVALID_HEADER_CHARS",
          message: `derived component '${comp}' contains CR/LF/NUL`,
        });
      }
      lines.push(`"${comp}": ${derivedVal}`);
    } else {
      const headerValRes = getCombinedHeaderValue(headerMap, comp);
      if (!headerValRes.ok) {
        return headerValRes;
      }
      if (headerValRes.value === undefined) {
        return err({
          code: "MISSING_COVERED_HEADER",
          message: `covered header '${comp}' is missing from request`,
        });
      }
      lines.push(`"${comp}": ${headerValRes.value}`);
    }
  }

  // INV-10: Append VERBATIM `@signature-params` substring as received — NEVER reconstruct!
  lines.push(`"@signature-params": ${sig2.verbatimParams}`);
  return ok(utf8Encode(lines.join("\n")));
}

/**
 * Verify a raw HTTP message under strict MultiMail v2 RFC 9421 ML-DSA-65 rules.
 */
export async function verifyHttpSignatureOnMessage(
  msg: RawHttpMessage,
  deps: {
    readonly keyResolver: AuthKeyResolver;
    readonly replayChecker: NonceReplayChecker;
    readonly nowUnixSecs: number;
  },
): Promise<Result<VerifiedHttpSignature, HttpSigError>> {
  // 1. Collect headers and reject any legacy Authorization / API-key headers immediately.
  const headerMapRes = collectHeaderMap(msg.headers);
  if (!headerMapRes.ok) {
    return headerMapRes;
  }
  const headerMap = headerMapRes.value;

  const sigInputRes = getCombinedHeaderValue(headerMap, "signature-input");
  if (!sigInputRes.ok) {
    return sigInputRes;
  }
  const sigHeaderRes = getCombinedHeaderValue(headerMap, "signature");
  if (!sigHeaderRes.ok) {
    return sigHeaderRes;
  }

  if (sigInputRes.value === undefined || sigHeaderRes.value === undefined) {
    return err({
      code: "MISSING_SIGNATURE_HEADERS",
      message: "request requires both Signature-Input and Signature headers",
    });
  }

  // 2. Strictly parse Signature-Input (capturing VERBATIM @signature-params) and Signature.
  const parsedInputsRes = parseSignatureInputHeader(sigInputRes.value);
  if (!parsedInputsRes.ok) {
    return parsedInputsRes;
  }
  const parsedSigsRes = parseSignatureHeader(sigHeaderRes.value);
  if (!parsedSigsRes.ok) {
    return parsedSigsRes;
  }

  const sig2Member = parsedInputsRes.value.get(REQUIRED_SIG_LABEL);
  const sig2Bytes = parsedSigsRes.value.get(REQUIRED_SIG_LABEL);
  if (sig2Member === undefined || sig2Bytes === undefined) {
    return err({
      code: "MISSING_SIG2",
      message: "sig2 (ML-DSA-65) is required; sig1-only classical signatures are rejected",
    });
  }

  if (sig2Bytes.byteLength !== MLDSA65_SIG_BYTES) {
    return err({
      code: "MALFORMED_SIGNATURE",
      message: `sig2 ML-DSA-65 signature must be ${MLDSA65_SIG_BYTES} bytes, got ${sig2Bytes.byteLength}`,
    });
  }

  // 3. Validate sig2 parameters, alg, kid, timestamps, and nonce.
  const sig2Res = validateSig2Member(sig2Member, deps.nowUnixSecs);
  if (!sig2Res.ok) {
    return sig2Res;
  }
  const sig2 = sig2Res.value;

  // 4. Enforce required covered components (`@method`, `@target-uri`, `content-digest`,
  //    `layr0-did`, plus `layr0-session` whenever present).
  const coveredSet = new Set(sig2.coveredComponents);
  for (const required of ["@method", "@target-uri", "content-digest"]) {
    if (!coveredSet.has(required)) {
      return err({
        code: "MISSING_REQUIRED_COMPONENT",
        message: `sig2 must cover required component '${required}'`,
      });
    }
  }

  const didHeaderRes = getCombinedHeaderValue(headerMap, "layr0-did");
  if (!didHeaderRes.ok) {
    return didHeaderRes;
  }
  const claimedDid = didHeaderRes.value;
  if (claimedDid === undefined || claimedDid.length === 0) {
    return err({
      code: "MISSING_DID_HEADER",
      message: "signed layr0-did header is required",
    });
  }
  if (!coveredSet.has("layr0-did")) {
    return err({
      code: "UNCOVERED_DID_HEADER",
      message: "layr0-did header MUST be covered in sig2",
    });
  }
  const parsedClaimedDid = parseWebvhDid(claimedDid);
  if (!parsedClaimedDid.ok) {
    return err({
      code: "INVALID_DID_HEADER",
      message: "layr0-did header is not a valid did:webvh identifier",
    });
  }

  const sessionHeaderRes = getCombinedHeaderValue(headerMap, "layr0-session");
  if (!sessionHeaderRes.ok) {
    return sessionHeaderRes;
  }
  const sessionId = sessionHeaderRes.value;
  if (sessionId !== undefined) {
    if (
      sessionId.length === 0 ||
      sessionId.length > MAX_SESSION_ID_LEN ||
      !isPrintableVisibleAscii(sessionId)
    ) {
      return err({
        code: "INVALID_SESSION_HEADER",
        message: "layr0-session must be 1..128 visible ASCII characters",
      });
    }
    if (!coveredSet.has("layr0-session")) {
      return err({
        code: "UNCOVERED_SESSION_HEADER",
        message: "present layr0-session header MUST be covered in sig2",
      });
    }
  }

  // 5. Verify mandatory Content-Digest against exact request body bytes.
  const contentDigestRes = getCombinedHeaderValue(headerMap, "content-digest");
  if (!contentDigestRes.ok) {
    return contentDigestRes;
  }
  const digestOk = await verifyContentDigestHeader(contentDigestRes.value, msg.body);
  if (!digestOk.ok) {
    return digestOk;
  }

  // 6. Build exact RFC 9421 signature base using VERBATIM @signature-params.
  const sigBaseRes = buildSignatureBase(msg, headerMap, sig2);
  if (!sigBaseRes.ok) {
    return sigBaseRes;
  }

  // 7. Resolve keyid strictly against caller's did:webvh `authentication` ML-DSA-65 keys
  //    (verifying H(pk) == kid in constant time).
  const identityRes = await deps.keyResolver.resolve(sig2.keyid, claimedDid, deps.nowUnixSecs);
  if (!identityRes.ok) {
    return identityRes;
  }

  // 8. Verify pure ML-DSA-65 signature (`ctx = ""`) via native workerd WebCrypto.
  const verifyRes = await verifyMlDsa65Raw(
    identityRes.value.rawPublicKey,
    sigBaseRes.value,
    sig2Bytes,
  );
  if (!verifyRes.ok) {
    return err({
      code: "SIGNATURE_INVALID",
      message: `ML-DSA-65 verification error: ${verifyRes.error.message}`,
    });
  }
  if (!verifyRes.value) {
    return err({
      code: "SIGNATURE_INVALID",
      message: "sig2 ML-DSA-65 signature verification failed",
    });
  }

  // 9. Atomically consume `(keyid, nonce)` in AgentDO AFTER cryptographic verification
  //    so forged requests cannot pollute or exhaust an agent's replay store.
  const nonceRes = await deps.replayChecker.consumeNonce(
    identityRes.value.did,
    sig2.keyid,
    sig2.nonce,
    sig2.expires,
    deps.nowUnixSecs,
  );
  if (!nonceRes.ok) {
    return nonceRes;
  }
  if (!nonceRes.value) {
    return err({
      code: "REPLAY_DETECTED",
      message: "RFC 9421 nonce replay rejected",
    });
  }

  return ok({
    agentDid: identityRes.value.did,
    kid: sig2.keyid,
    keyVersionId: identityRes.value.latestVersionId,
    sessionId,
    nonce: sig2.nonce,
    created: sig2.created,
    expires: sig2.expires,
    coveredComponents: sig2.coveredComponents,
  });
}

/**
 * Extract a Cloudflare Workers `Request` into a `RawHttpMessage` and verify
 * its RFC 9421 ML-DSA-65 `sig2` signature.
 */
export async function verifyHttpRequestSignature(
  request: Request,
  deps: {
    readonly keyResolver: AuthKeyResolver;
    readonly replayChecker: NonceReplayChecker;
    readonly nowUnixSecs: number;
  },
): Promise<Result<VerifiedHttpSignature, HttpSigError>> {
  const headers: RawHttpHeader[] = [];
  request.headers.forEach((value, name) => {
    headers.push({ name, value });
  });
  const body = new Uint8Array(await request.clone().arrayBuffer());
  return verifyHttpSignatureOnMessage(
    {
      method: request.method,
      url: request.url,
      headers,
      body,
    },
    deps,
  );
}
