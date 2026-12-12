/**
 * `X-MM-Proof` v4 canonicalization (`mm-body-v1`, RFC 5322/2047 Subject decode,
 * addr-spec normalization, and `layr0-mm-msg-v2` message binding hash).
 *
 * Byte-exact mirror of Layr0 Agent Identity v2 §5.4–§5.6 (PR0).
 */

import { err, ok, type Result } from "../shared/result.ts";
import {
  asciiLowerCase,
  concatBytes,
  hexEncodeLower,
  sha256,
  trimAsciiSpHtab,
  utf8ByteLength,
  utf8DecodeStrict,
  utf8Encode,
} from "./bytes.ts";

export const MM_BODY_DOMAIN_LABEL_V1 = "layr0-mm-body-v1";
export const MM_MSG_DOMAIN_LABEL_V2 = "layr0-mm-msg-v2";

export const ALLOWED_CHARSETS = new Set<string>([
  "utf-8",
  "us-ascii",
  "iso-8859-1",
  "windows-1252",
]);

/**
 * Exact Microsoft/WHATWG CP1252 mapping for bytes `0x80..=0x9F`.
 * Unassigned slots `0x81, 0x8D, 0x8F, 0x90, 0x9D` preserve their C1 scalar values.
 */
const WINDOWS_1252_C1: readonly number[] = [
  0x20ac, // 0x80 €
  0x0081, // 0x81 unassigned
  0x201a, // 0x82 ‚
  0x0192, // 0x83 ƒ
  0x201e, // 0x84 „
  0x2026, // 0x85 …
  0x2020, // 0x86 †
  0x2021, // 0x87 ‡
  0x02c6, // 0x88 ˆ
  0x2030, // 0x89 ‰
  0x0160, // 0x8A Š
  0x2039, // 0x8B ‹
  0x0152, // 0x8C Œ
  0x008d, // 0x8D unassigned
  0x017d, // 0x8E Ž
  0x008f, // 0x8F unassigned
  0x0090, // 0x90 unassigned
  0x2018, // 0x91 ‘
  0x2019, // 0x92 ’
  0x201c, // 0x93 “
  0x201d, // 0x94 ”
  0x2022, // 0x95 •
  0x2013, // 0x96 –
  0x2014, // 0x97 —
  0x02dc, // 0x98 ˜
  0x2122, // 0x99 ™
  0x0161, // 0x9A š
  0x203a, // 0x9B ›
  0x0153, // 0x9C œ
  0x009d, // 0x9D unassigned
  0x017e, // 0x9E ž
  0x0178, // 0x9F Ÿ
];

const STD_BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const STD_BASE64_LOOKUP: ReadonlyMap<number, number> = (() => {
  const m = new Map<number, number>();
  for (let i = 0; i < STD_BASE64_CHARS.length; i += 1) {
    m.set(STD_BASE64_CHARS.charCodeAt(i), i);
  }
  return m;
})();

export type CanonError = {
  readonly code:
    | "EMPTY_BODY_LEAVES"
    | "INVALID_CONTENT_TYPE"
    | "UNSUPPORTED_CHARSET"
    | "INVALID_CHARSET_BYTES"
    | "MALFORMED_SUBJECT"
    | "MALFORMED_EMAIL_HEADERS";
  readonly message: string;
};

export interface CanonicalMimeLeaf {
  /** Declared `Content-Type` (`type/subtype`; optional `; params` stripped). */
  readonly contentType: string;
  /** Optional declared `charset` parameter (used when `contentType` starts with `text/`). */
  readonly charset?: string | undefined;
  /** CTE-decoded leaf bytes. */
  readonly content: Uint8Array;
}

export interface EmailMessageHeadersV4 {
  readonly mmMsgId: string;
  readonly from: string;
  readonly to: readonly string[];
  readonly cc: readonly string[];
  /** Raw or unfolded `Subject` header (decoded via §5.5 `decodeSubject`). */
  readonly subject: string;
  /** Service claim `iat` (UTC Unix seconds). */
  readonly iat: number;
  /** 32-byte `mm-body-v1` canonical body hash. */
  readonly bodySha256: Uint8Array;
}

export function trimSpHtab(s: string): string {
  return trimAsciiSpHtab(s);
}

function trimEndSpHtab(s: string): string {
  let end = s.length;
  while (end > 0 && (s.charCodeAt(end - 1) === 0x20 || s.charCodeAt(end - 1) === 0x09)) {
    end -= 1;
  }
  return s.slice(0, end);
}

function hasCrLfNul(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c === 0x0d || c === 0x0a || c === 0x00) {
      return true;
    }
  }
  return false;
}

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return true;
    }
  }
  return false;
}

function isRfc2045Token(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i += 1) {
    const b = s.charCodeAt(i);
    if (b < 0x21 || b > 0x7e) {
      return false;
    }
    if (
      b === 0x28 /* ( */ ||
      b === 0x29 /* ) */ ||
      b === 0x3c /* < */ ||
      b === 0x3e /* > */ ||
      b === 0x40 /* @ */ ||
      b === 0x2c /* , */ ||
      b === 0x3b /* ; */ ||
      b === 0x3a /* : */ ||
      b === 0x5c /* \ */ ||
      b === 0x22 /* " */ ||
      b === 0x2f /* / */ ||
      b === 0x5b /* [ */ ||
      b === 0x5d /* ] */ ||
      b === 0x3f /* ? */ ||
      b === 0x3d /* = */
    ) {
      return false;
    }
  }
  return true;
}

function canonicalizeContentType(raw: string): Result<string, CanonError> {
  if (hasControlChar(raw)) {
    return err({
      code: "INVALID_CONTENT_TYPE",
      message: "content-type contains control character",
    });
  }
  const semiIdx = raw.indexOf(";");
  const mediaPart = semiIdx >= 0 ? raw.slice(0, semiIdx) : raw;
  const media = asciiLowerCase(trimSpHtab(mediaPart));
  const slashIdx = media.indexOf("/");
  if (slashIdx < 0) {
    return err({
      code: "INVALID_CONTENT_TYPE",
      message: `missing '/' in content-type '${raw}'`,
    });
  }
  const ty = media.slice(0, slashIdx);
  const sub = media.slice(slashIdx + 1);
  if (sub.includes("/") || !isRfc2045Token(ty) || !isRfc2045Token(sub)) {
    return err({
      code: "INVALID_CONTENT_TYPE",
      message: `malformed type/subtype '${raw}'`,
    });
  }
  if (ty === "multipart") {
    return err({
      code: "INVALID_CONTENT_TYPE",
      message: "multipart/* containers must not be hashed as MIME leaf parts",
    });
  }
  return ok(`${ty}/${sub}`);
}

/**
 * Transcode bytes from an allowlisted charset (`utf-8`, `us-ascii`, `iso-8859-1`, `windows-1252`)
 * to a JS UTF-16 string (representing valid UTF-8 scalar values).
 *
 * NOTE: `iso-8859-1` maps `0x00..=0xFF -> U+0000..=U+00FF` directly and NEVER uses the
 * WHATWG `TextDecoder("iso-8859-1")` alias for `windows-1252` (§5.4).
 */
export function transcodeCharsetToString(
  charset: string,
  bytes: Uint8Array,
): Result<string, CanonError> {
  if (!ALLOWED_CHARSETS.has(charset)) {
    return err({
      code: "UNSUPPORTED_CHARSET",
      message: `unsupported charset '${charset}'`,
    });
  }
  switch (charset) {
    case "utf-8": {
      const decoded = utf8DecodeStrict(bytes);
      if (!decoded.ok) {
        return err({
          code: "INVALID_CHARSET_BYTES",
          message: `invalid utf-8 bytes: ${decoded.error}`,
        });
      }
      return ok(decoded.value);
    }
    case "us-ascii": {
      let out = "";
      for (let i = 0; i < bytes.byteLength; i += 1) {
        const b = bytes[i] ?? 0;
        if (b > 0x7f) {
          return err({
            code: "INVALID_CHARSET_BYTES",
            message: `non-ASCII byte 0x${b.toString(16)} at offset ${i} for us-ascii`,
          });
        }
        out += String.fromCharCode(b);
      }
      return ok(out);
    }
    case "iso-8859-1": {
      let out = "";
      for (let i = 0; i < bytes.byteLength; i += 1) {
        out += String.fromCharCode(bytes[i] ?? 0);
      }
      return ok(out);
    }
    case "windows-1252": {
      let out = "";
      for (let i = 0; i < bytes.byteLength; i += 1) {
        const b = bytes[i] ?? 0;
        if (b >= 0x80 && b <= 0x9f) {
          const mapped = WINDOWS_1252_C1[b - 0x80] ?? b;
          out += String.fromCharCode(mapped);
        } else {
          out += String.fromCharCode(b);
        }
      }
      return ok(out);
    }
    default:
      return err({
        code: "UNSUPPORTED_CHARSET",
        message: `unsupported charset '${charset}'`,
      });
  }
}

/**
 * Canonicalize decoded `text/*` body string per §5.4:
 * - Normalize `\r\n`, `\r`, `\n` to `\r\n`
 * - Strip trailing SP/HTAB on each line
 * - Drop trailing empty lines
 * - If zero lines remain -> empty bytes; else join with `\r\n` + single terminating `\r\n`
 */
export function canonicalizeTextBody(text: string): Uint8Array {
  // Normalize all line endings to `\n` first for clean splitting.
  const normalizedLf = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rawLines = normalizedLf.split("\n");
  const lines: string[] = rawLines.map((line) => trimEndSpHtab(line));

  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  if (lines.length === 0) {
    return new Uint8Array(0);
  }
  return utf8Encode(`${lines.join("\r\n")}\r\n`);
}

/**
 * Compute `mm-body-v1` canonical body hash over CTE-decoded MIME leaves (§5.4).
 *
 * `leaf_i = SHA-256("layr0-mm-body-v1\n" || ct || "\n" || bytes)`
 * `body_hash = SHA-256(leaf_1 || leaf_2 || ... || leaf_n)`
 */
export async function computeMmBodyV1Hash(
  leaves: readonly CanonicalMimeLeaf[],
): Promise<Result<Uint8Array, CanonError>> {
  if (leaves.length === 0) {
    return err({
      code: "EMPTY_BODY_LEAVES",
      message: "mm-body-v1 requires at least one MIME leaf part",
    });
  }

  const leafDigests: Uint8Array[] = [];
  const prefixBytes = utf8Encode(`${MM_BODY_DOMAIN_LABEL_V1}\n`);
  const nlBytes = Uint8Array.of(0x0a);

  for (const leaf of leaves) {
    const ctRes = canonicalizeContentType(leaf.contentType);
    if (!ctRes.ok) {
      return ctRes;
    }
    const ct = ctRes.value;

    let bodyBytes: Uint8Array;
    if (ct.startsWith("text/")) {
      let charset: string;
      if (leaf.charset === undefined) {
        charset = "utf-8";
      } else {
        if (hasControlChar(leaf.charset)) {
          return err({
            code: "UNSUPPORTED_CHARSET",
            message: `charset contains control characters`,
          });
        }
        charset = asciiLowerCase(trimSpHtab(leaf.charset));
      }
      const decoded = transcodeCharsetToString(charset, leaf.content);
      if (!decoded.ok) {
        return decoded;
      }
      bodyBytes = canonicalizeTextBody(decoded.value);
    } else {
      bodyBytes = leaf.content;
    }

    const leafPreimage = concatBytes([prefixBytes, utf8Encode(ct), nlBytes, bodyBytes]);
    leafDigests.push(await sha256(leafPreimage));
  }

  return ok(await sha256(concatBytes(leafDigests)));
}

function decodeStandardBase64Strict(text: string): Result<Uint8Array, CanonError> {
  if (text.length === 0) {
    return ok(new Uint8Array(0));
  }
  if (text.length % 4 !== 0) {
    return err({
      code: "MALFORMED_SUBJECT",
      message: "RFC 2047 B-encoding base64 length must be a multiple of 4",
    });
  }
  let pad = 0;
  if (text.endsWith("==")) {
    pad = 2;
  } else if (text.endsWith("=")) {
    pad = 1;
  }
  const outLen = (text.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outPos = 0;

  const groups = text.length / 4;
  for (let g = 0; g < groups; g += 1) {
    const base = g * 4;
    const isLast = g === groups - 1;
    const c0 = text.charCodeAt(base);
    const c1 = text.charCodeAt(base + 1);
    const c2 = text.charCodeAt(base + 2);
    const c3 = text.charCodeAt(base + 3);

    const v0 = STD_BASE64_LOOKUP.get(c0);
    const v1 = STD_BASE64_LOOKUP.get(c1);
    if (v0 === undefined || v1 === undefined) {
      return err({
        code: "MALFORMED_SUBJECT",
        message: "invalid RFC 2047 B-encoding base64 character",
      });
    }

    if (isLast && pad === 2) {
      if (c2 !== 0x3d /* '=' */ || c3 !== 0x3d /* '=' */) {
        return err({ code: "MALFORMED_SUBJECT", message: "invalid base64 padding" });
      }
      if ((v1 & 0x0f) !== 0) {
        return err({
          code: "MALFORMED_SUBJECT",
          message: "non-canonical trailing bits in RFC 2047 B-encoding",
        });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
    } else if (isLast && pad === 1) {
      const v2 = STD_BASE64_LOOKUP.get(c2);
      if (v2 === undefined || c3 !== 0x3d /* '=' */) {
        return err({ code: "MALFORMED_SUBJECT", message: "invalid base64 padding" });
      }
      if ((v2 & 0x03) !== 0) {
        return err({
          code: "MALFORMED_SUBJECT",
          message: "non-canonical trailing bits in RFC 2047 B-encoding",
        });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    } else {
      const v2 = STD_BASE64_LOOKUP.get(c2);
      const v3 = STD_BASE64_LOOKUP.get(c3);
      if (v2 === undefined || v3 === undefined) {
        return err({
          code: "MALFORMED_SUBJECT",
          message: "invalid RFC 2047 B-encoding base64 character",
        });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      out[outPos++] = ((v2 & 0x03) << 6) | v3;
    }
  }
  return ok(out);
}

function hexNibble(code: number): number | undefined {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return undefined;
}

function decodeRfc2047Q(text: string): Result<Uint8Array, CanonError> {
  const bytes: number[] = [];
  let i = 0;
  while (i < text.length) {
    const b = text.charCodeAt(i);
    if (b === 0x5f /* '_' */) {
      bytes.push(0x20);
      i += 1;
    } else if (b === 0x3d /* '=' */) {
      if (i + 2 >= text.length) {
        return err({
          code: "MALFORMED_SUBJECT",
          message: "truncated '=' escape in RFC 2047 Q-encoding",
        });
      }
      const hi = hexNibble(text.charCodeAt(i + 1));
      const lo = hexNibble(text.charCodeAt(i + 2));
      if (hi === undefined || lo === undefined) {
        return err({
          code: "MALFORMED_SUBJECT",
          message: "invalid hex digit in RFC 2047 Q-encoding",
        });
      }
      bytes.push((hi << 4) | lo);
      i += 3;
    } else {
      bytes.push(b);
      i += 1;
    }
  }
  return ok(Uint8Array.from(bytes));
}

function decodeEncodedWord(token: string): Result<string, CanonError> {
  const inner = token.slice(2, -2);
  const firstQ = inner.indexOf("?");
  if (firstQ <= 0) {
    return err({ code: "MALFORMED_SUBJECT", message: "malformed RFC 2047 encoded-word" });
  }
  const secondQ = inner.indexOf("?", firstQ + 1);
  if (secondQ <= firstQ + 1) {
    return err({ code: "MALFORMED_SUBJECT", message: "malformed RFC 2047 encoded-word" });
  }
  const charsetRaw = inner.slice(0, firstQ);
  const encoding = inner.slice(firstQ + 1, secondQ);
  const encodedText = inner.slice(secondQ + 1);

  const charset = asciiLowerCase(charsetRaw);
  if (!ALLOWED_CHARSETS.has(charset)) {
    return err({
      code: "UNSUPPORTED_CHARSET",
      message: `unsupported RFC 2047 charset '${charsetRaw}'`,
    });
  }

  for (let i = 0; i < encodedText.length; i += 1) {
    const b = encodedText.charCodeAt(i);
    if (b < 0x21 || b > 0x7e || b === 0x3f /* '?' */) {
      return err({
        code: "MALFORMED_SUBJECT",
        message: "invalid character in RFC 2047 encoded-text",
      });
    }
  }

  let rawBytesRes: Result<Uint8Array, CanonError>;
  if (encoding === "B" || encoding === "b") {
    rawBytesRes = decodeStandardBase64Strict(encodedText);
  } else if (encoding === "Q" || encoding === "q") {
    rawBytesRes = decodeRfc2047Q(encodedText);
  } else {
    return err({
      code: "MALFORMED_SUBJECT",
      message: `unsupported RFC 2047 encoding '${encoding}'`,
    });
  }
  if (!rawBytesRes.ok) {
    return rawBytesRes;
  }

  return transcodeCharsetToString(charset, rawBytesRes.value);
}

/**
 * Unfold RFC 5322 CRLF+WSP and decode RFC 2047 encoded-words in a `Subject` header (§5.5).
 *
 * 1. Rejects NUL (`\0`) in raw input.
 * 2. Removes `\r\n` immediately followed by SP/HTAB (leaving SP/HTAB in place).
 * 3. Decodes RFC 2047 `=?charset?B|Q?text?=` tokens and collapses WSP strictly between
 *    adjacent encoded-words.
 * 4. Trims leading/trailing SP and HTAB ONLY.
 * 5. Fails closed if the decoded result contains `\r`, `\n`, or `\0`.
 */
export function decodeSubject(raw: string): Result<string, CanonError> {
  if (raw.includes("\0")) {
    return err({ code: "MALFORMED_SUBJECT", message: "subject contains NUL byte" });
  }

  // Step 2: RFC 5322 §2.2.3 unfold ONLY `\r\n` followed by SP or HTAB.
  let unfolded = "";
  for (let i = 0; i < raw.length; i += 1) {
    if (
      raw.charCodeAt(i) === 0x0d &&
      i + 2 < raw.length &&
      raw.charCodeAt(i + 1) === 0x0a &&
      (raw.charCodeAt(i + 2) === 0x20 || raw.charCodeAt(i + 2) === 0x09)
    ) {
      i += 1; // Skip \r and \n (loop increment skips \n), leaving SP/HTAB.
      continue;
    }
    unfolded += raw[i] ?? "";
  }

  // Step 3: Split into alternating runs of SP/HTAB and non-WSP tokens.
  const segments: { readonly isWsp: boolean; readonly text: string }[] = [];
  let idx = 0;
  while (idx < unfolded.length) {
    const start = idx;
    const isWsp = unfolded.charCodeAt(idx) === 0x20 || unfolded.charCodeAt(idx) === 0x09;
    idx += 1;
    while (
      idx < unfolded.length &&
      (unfolded.charCodeAt(idx) === 0x20 || unfolded.charCodeAt(idx) === 0x09) === isWsp
    ) {
      idx += 1;
    }
    segments.push({ isWsp, text: unfolded.slice(start, idx) });
  }

  let out = "";
  let prevWasEncodedWord = false;
  let pendingWsp = "";

  for (const seg of segments) {
    if (seg.isWsp) {
      pendingWsp += seg.text;
      continue;
    }
    const isEncodedWord =
      utf8ByteLength(seg.text) >= 7 && seg.text.startsWith("=?") && seg.text.endsWith("?=");
    if (isEncodedWord) {
      const decodedWord = decodeEncodedWord(seg.text);
      if (!decodedWord.ok) {
        return decodedWord;
      }
      if (!prevWasEncodedWord && pendingWsp.length > 0) {
        out += pendingWsp;
      }
      pendingWsp = "";
      out += decodedWord.value;
      prevWasEncodedWord = true;
    } else {
      if (pendingWsp.length > 0) {
        out += pendingWsp;
        pendingWsp = "";
      }
      out += seg.text;
      prevWasEncodedWord = false;
    }
  }
  if (pendingWsp.length > 0) {
    out += pendingWsp;
  }

  // Step 4: Trim SP and HTAB ONLY (never trim \r or \n!).
  const trimmed = trimSpHtab(out);

  // Step 5: Control-character guard (fail closed).
  if (hasCrLfNul(trimmed)) {
    return err({
      code: "MALFORMED_SUBJECT",
      message: "decoded subject contains forbidden CR/LF/NUL character",
    });
  }
  return ok(trimmed);
}

/**
 * Compare two strings strictly by UTF-8 byte / Unicode scalar code-point order
 * (matching Rust `String::cmp`).
 */
export function compareUtf8Lex(a: string, b: string): number {
  const ba = utf8Encode(a);
  const bb = utf8Encode(b);
  const len = Math.min(ba.byteLength, bb.byteLength);
  for (let i = 0; i < len; i += 1) {
    const diff = (ba[i] ?? 0) - (bb[i] ?? 0);
    if (diff !== 0) {
      return diff;
    }
  }
  return ba.byteLength - bb.byteLength;
}

/**
 * Normalize an email addr-spec by trimming SP/HTAB and lowercasing ASCII,
 * rejecting CR/LF/NUL before trimming.
 */
export function normalizeEmailAddrSpec(raw: string): Result<string, CanonError> {
  if (hasCrLfNul(raw)) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "addr-spec contains CR/LF/NUL",
    });
  }
  const norm = asciiLowerCase(trimSpHtab(raw));
  if (norm.length === 0) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "addr-spec must be non-empty",
    });
  }
  return ok(norm);
}

/**
 * Build the exact canonical preimage string for `X-MM-Proof` v4 (`layr0-mm-msg-v2`, §5.6).
 */
export function buildCanonicalMessagePreimageV4(
  headers: EmailMessageHeadersV4,
): Result<string, CanonError> {
  if (hasCrLfNul(headers.mmMsgId) || hasCrLfNul(headers.from)) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "mm-msg-id or from contains CR/LF/NUL",
    });
  }
  const mmMsgId = trimSpHtab(headers.mmMsgId);
  const fromRes = normalizeEmailAddrSpec(headers.from);
  if (!fromRes.ok) {
    return fromRes;
  }
  if (mmMsgId.length === 0) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "mm-msg-id must be non-empty",
    });
  }
  if (headers.to.length + headers.cc.length === 0) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "at least one recipient in To or Cc is required",
    });
  }
  if (!Number.isInteger(headers.iat) || headers.iat < 0 || !Number.isSafeInteger(headers.iat)) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: `invalid iat timestamp: ${headers.iat}`,
    });
  }
  if (headers.bodySha256.byteLength !== 32) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: `bodySha256 must be 32 bytes, got ${headers.bodySha256.byteLength}`,
    });
  }

  const normalizeList = (list: readonly string[], label: string): Result<string[], CanonError> => {
    const out: string[] = [];
    for (const item of list) {
      if (hasCrLfNul(item) || item.includes(",")) {
        return err({
          code: "MALFORMED_EMAIL_HEADERS",
          message: `invalid character (CR/LF/NUL/comma) in ${label} recipient`,
        });
      }
      const norm = asciiLowerCase(trimSpHtab(item));
      if (norm.length === 0) {
        return err({
          code: "MALFORMED_EMAIL_HEADERS",
          message: `empty recipient in ${label}`,
        });
      }
      out.push(norm);
    }
    out.sort(compareUtf8Lex);
    return ok(out);
  };

  const toRes = normalizeList(headers.to, "To");
  if (!toRes.ok) {
    return toRes;
  }
  const ccRes = normalizeList(headers.cc, "Cc");
  if (!ccRes.ok) {
    return ccRes;
  }

  const subjectRes = decodeSubject(headers.subject);
  if (!subjectRes.ok) {
    return subjectRes;
  }

  const bodyHex = hexEncodeLower(headers.bodySha256);
  const canonical =
    `${MM_MSG_DOMAIN_LABEL_V2}\n` +
    `mm-msg-id=${mmMsgId}\n` +
    `from=${fromRes.value}\n` +
    `to=${toRes.value.join(",")}\n` +
    `cc=${ccRes.value.join(",")}\n` +
    `subject=${subjectRes.value}\n` +
    `iat=${headers.iat}\n` +
    `body=${bodyHex}\n`;

  return ok(canonical);
}

/**
 * Compute `msg = SHA-256(canonical_v4_preimage)` (§5.6).
 */
export async function computeMessageHashV4(
  headers: EmailMessageHeadersV4,
): Promise<Result<Uint8Array, CanonError>> {
  const preimage = buildCanonicalMessagePreimageV4(headers);
  if (!preimage.ok) {
    return preimage;
  }
  return ok(await sha256(utf8Encode(preimage.value)));
}
