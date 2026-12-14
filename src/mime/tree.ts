/**
 * Stage 3 of the inbound typestate pipeline (`MimeParsed`) & strictly bounded
 * RFC 2045/2046 MIME parser (R-I3).
 *
 * Enforces every R-I3 bound fail-closed:
 * - Nesting depth <= 8 (`MAX_MIME_DEPTH = 8`; depth 9 rejected).
 * - Leaf part count <= 128 (`MAX_MIME_LEAF_PARTS = 128`; 129th leaf rejected).
 * - Boundary length 1..70 chars (`MAX_BOUNDARY_LENGTH = 70`), valid RFC 2046
 *   `bchars`, and NOT a prefix of (or prefixed by) any active ancestor boundary.
 * - `Content-Transfer-Encoding` allowlist: `{7bit, 8bit, binary, base64, quoted-printable}`.
 * - Charset allowlist (reused from `src/proof/canon.ts`): `{utf-8, us-ascii, iso-8859-1, windows-1252}`;
 *   unsupported charsets omit the body text and add `"unsupported_charset"` taint flag.
 * - Cumulative decoded + sanitized output bytes <= 4× raw message size (`MAX_DECODED_RATIO = 4`).
 * - `message/rfc822` and `message/global` are treated as opaque leaf parts (matching PR0 §5.4).
 * - Attachments are hashed (`SHA-256`), content-sniffed, and filename-sanitized
 *   (`sanitizeFilename`), never trusting attacker filenames or declared MIME types.
 */

import {
  makeRejectedMalformed,
  type MalformedReasonCode,
  type RejectedMalformed,
} from "../ingress/rejected.ts";
import {
  asciiLowerCase,
  hexEncodeLower,
  sha256,
  trimAsciiSpHtab,
  utf8ByteLength,
  utf8DecodeStrict,
} from "../proof/bytes.ts";
import {
  ALLOWED_CHARSETS,
  decodeSubject,
  transcodeCharsetToString,
  type CanonicalMimeLeaf,
} from "../proof/canon.ts";
import type { OrderedHeader } from "../proof/mm-proof.ts";
import {
  parseHex32,
  sanitizeFilename,
  type Hex32,
  type SafeFilename,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  findAllHeaders,
  findFirstHeader,
  parseHeaderBlock,
  type HeadersParsed,
} from "./headers.ts";
import { sanitizeHtml } from "./html.ts";

export const MAX_MIME_DEPTH = 8;
export const MAX_MIME_LEAF_PARTS = 128;
export const MAX_BOUNDARY_LENGTH = 70;
export const MAX_DECODED_RATIO = 4;
export const MAX_TEXT_BODY_CHARS = 256 * 1024;
export const MAX_HTML_BODY_CHARS = 256 * 1024;

export const ALLOWED_CTES: ReadonlySet<string> = new Set<string>([
  "7bit",
  "8bit",
  "binary",
  "base64",
  "quoted-printable",
]);

/** RFC 2045 §6.4: `multipart/*` containers permit ONLY `7bit`, `8bit`, or `binary`. */
export const ALLOWED_MULTIPART_CTES: ReadonlySet<string> = new Set<string>([
  "7bit",
  "8bit",
  "binary",
]);

/** MIME parameters that MUST NOT be duplicated (fail-closed anti-smuggling). */
const UNIQUE_MIME_PARAMS: ReadonlySet<string> = new Set<string>([
  "boundary",
  "charset",
  "name",
  "filename",
  "filename*",
]);

export type MimeTaintFlag = "unsupported_charset" | "text_body_truncated" | "html_body_truncated";

export interface ParsedAttachment {
  readonly sha256: Hex32;
  readonly size: number;
  readonly declaredType: string;
  readonly sniffedType: string;
  readonly filename: SafeFilename;
  readonly content: Uint8Array;
}

export interface ParsedMimeTree {
  /** All MIME leaf parts in exact depth-first document order (feeds `computeMmBodyV1Hash`). */
  readonly leaves: readonly CanonicalMimeLeaf[];
  readonly textBody: string | null;
  readonly htmlSanitized: string | null;
  readonly attachments: readonly ParsedAttachment[];
  readonly taintFlags: readonly MimeTaintFlag[];
  readonly totalDecodedBytes: number;
  readonly maxObservedDepth: number;
}

export type MimeParseError = {
  readonly code: MalformedReasonCode;
  readonly message: string;
};

export interface ParseMimeTreeOptions {
  /** Override the 4× raw decoded-byte ceiling (primarily for targeted tests). */
  readonly maxDecodedBytes?: number | undefined;
}

// ---------------------------------------------------------------------------
// Content-Type / Content-Disposition Parameter Parser
// ---------------------------------------------------------------------------

interface ParsedMediaType {
  readonly mediaType: string; // lowercased `type/subtype`
  readonly type: string;
  readonly subtype: string;
  readonly params: ReadonlyMap<string, string>;
}

function isTokenChar(code: number): boolean {
  if (code < 0x21 || code > 0x7e) return false;
  switch (code) {
    case 0x28: // (
    case 0x29: // )
    case 0x3c: // <
    case 0x3e: // >
    case 0x40: // @
    case 0x2c: // ,
    case 0x3b: // ;
    case 0x3a: // :
    case 0x5c: // \
    case 0x22: // "
    case 0x2f: // /
    case 0x5b: // [
    case 0x5d: // ]
    case 0x3f: // ?
    case 0x3d: // =
      return false;
    default:
      return true;
  }
}

function isRfc2045Token(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i += 1) {
    if (!isTokenChar(s.charCodeAt(i))) return false;
  }
  return true;
}

function parseParams(
  rawParams: string,
): Result<ReadonlyMap<string, string>, MimeParseError> {
  const params = new Map<string, string>();
  let i = 0;

  while (i < rawParams.length) {
    // Skip whitespace and semicolons
    while (
      i < rawParams.length &&
      (rawParams[i] === ";" || rawParams[i] === " " || rawParams[i] === "\t")
    ) {
      i += 1;
    }
    if (i >= rawParams.length) break;

    const eqIdx = rawParams.indexOf("=", i);
    if (eqIdx < 0) break;

    const key = asciiLowerCase(trimAsciiSpHtab(rawParams.slice(i, eqIdx)));
    i = eqIdx + 1;
    while (i < rawParams.length && (rawParams[i] === " " || rawParams[i] === "\t")) {
      i += 1;
    }

    let value = "";
    if (i < rawParams.length && rawParams[i] === '"') {
      i += 1;
      while (i < rawParams.length) {
        const ch = rawParams[i];
        if (ch === "\\") {
          const next = rawParams[i + 1];
          if (next !== undefined) {
            value += next;
            i += 2;
          } else {
            i += 1;
          }
        } else if (ch === '"') {
          i += 1;
          break;
        } else {
          value += ch ?? "";
          i += 1;
        }
      }
      // Advance to next semicolon
      const nextSemi = rawParams.indexOf(";", i);
      i = nextSemi >= 0 ? nextSemi + 1 : rawParams.length;
    } else {
      const nextSemi = rawParams.indexOf(";", i);
      const end = nextSemi >= 0 ? nextSemi : rawParams.length;
      value = trimAsciiSpHtab(rawParams.slice(i, end));
      i = nextSemi >= 0 ? nextSemi + 1 : rawParams.length;
    }

    if (key.length > 0) {
      if (params.has(key) && UNIQUE_MIME_PARAMS.has(key)) {
        return err({
          code: "MIME_INVALID_CONTENT_TYPE",
          message: `duplicate MIME parameter '${key}' is forbidden`,
        });
      }
      if (!params.has(key)) {
        params.set(key, value);
      }
    }
  }

  return ok(params);
}

function parseContentTypeHeader(raw: string | undefined): Result<ParsedMediaType, MimeParseError> {
  if (raw === undefined || trimAsciiSpHtab(raw).length === 0) {
    const defaultParams = new Map<string, string>([["charset", "us-ascii"]]);
    return ok({
      mediaType: "text/plain",
      type: "text",
      subtype: "plain",
      params: defaultParams,
    });
  }

  const semiIdx = raw.indexOf(";");
  const mainPart = asciiLowerCase(trimAsciiSpHtab(semiIdx >= 0 ? raw.slice(0, semiIdx) : raw));
  const slashIdx = mainPart.indexOf("/");
  if (slashIdx <= 0) {
    return err({
      code: "MIME_INVALID_CONTENT_TYPE",
      message: `invalid Content-Type '${raw}'`,
    });
  }
  const type = mainPart.slice(0, slashIdx);
  const subtype = mainPart.slice(slashIdx + 1);
  if (subtype.includes("/") || !isRfc2045Token(type) || !isRfc2045Token(subtype)) {
    return err({
      code: "MIME_INVALID_CONTENT_TYPE",
      message: `malformed Content-Type '${raw}'`,
    });
  }

  let params: ReadonlyMap<string, string> = new Map<string, string>();
  if (semiIdx >= 0) {
    const paramsRes = parseParams(raw.slice(semiIdx + 1));
    if (!paramsRes.ok) {
      return paramsRes;
    }
    params = paramsRes.value;
  }
  return ok({
    mediaType: `${type}/${subtype}`,
    type,
    subtype,
    params,
  });
}

function parseContentDisposition(
  raw: string | undefined,
): Result<{ readonly disposition: string; readonly filename?: string | undefined }, MimeParseError> {
  if (raw === undefined || trimAsciiSpHtab(raw).length === 0) {
    return ok({ disposition: "inline" });
  }
  const semiIdx = raw.indexOf(";");
  const disposition = asciiLowerCase(trimAsciiSpHtab(semiIdx >= 0 ? raw.slice(0, semiIdx) : raw));
  let params: ReadonlyMap<string, string> = new Map<string, string>();
  if (semiIdx >= 0) {
    const paramsRes = parseParams(raw.slice(semiIdx + 1));
    if (!paramsRes.ok) {
      return paramsRes;
    }
    params = paramsRes.value;
  }
  const rawFn = params.get("filename") ?? params.get("filename*");
  if (rawFn === undefined) {
    return ok({ disposition });
  }
  // Decode RFC 2047 if present in filename (fail-safe to raw string before sanitizeFilename).
  const decoded = decodeSubject(rawFn);
  return ok({ disposition, filename: decoded.ok ? decoded.value : rawFn });
}

function isValidBoundary(boundary: string): boolean {
  if (boundary.length === 0 || boundary.length > MAX_BOUNDARY_LENGTH) {
    return false;
  }
  if (boundary.endsWith(" ")) {
    return false;
  }
  // RFC 2046 §5.1.1 bchars: DIGIT / ALPHA / ' ( ) + _ , - . / : = ? SP
  for (let i = 0; i < boundary.length; i += 1) {
    const c = boundary.charCodeAt(i);
    const okChar =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      c === 0x27 || // '
      c === 0x28 || // (
      c === 0x29 || // )
      c === 0x2b || // +
      c === 0x5f || // _
      c === 0x2c || // ,
      c === 0x2d || // -
      c === 0x2e || // .
      c === 0x2f || // /
      c === 0x3a || // :
      c === 0x3d || // =
      c === 0x3f || // ?
      c === 0x20; // SP
    if (!okChar) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// CTE Decoders (`base64`, `quoted-printable`, `7bit`, `8bit`, `binary`)
// ---------------------------------------------------------------------------

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_LOOKUP: ReadonlyMap<number, number> = (() => {
  const map = new Map<number, number>();
  for (let i = 0; i < B64_ALPHABET.length; i += 1) {
    map.set(B64_ALPHABET.charCodeAt(i), i);
  }
  return map;
})();

function isBase64Ws(b: number): boolean {
  return b === 0x0d || b === 0x0a || b === 0x20 || b === 0x09;
}

/**
 * Memory-bounded two-pass RFC 2045 §6.8 base64 decoder using ONLY a single
 * preallocated `Uint8Array` (zero `number[]` intermediate buffers so 9 MiB
 * attachments stay well within `workerd`'s 128 MiB isolate limit).
 */
function decodeBase64Cte(bytes: Uint8Array, maxOut: number): Result<Uint8Array, MimeParseError> {
  // Pass 1 (O(1) memory): count non-whitespace characters and record last two non-WS bytes.
  let cleanLen = 0;
  let prevByte = 0;
  let lastByte = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i] ?? 0;
    if (isBase64Ws(b)) {
      continue;
    }
    prevByte = lastByte;
    lastByte = b;
    cleanLen += 1;
  }

  if (cleanLen === 0) {
    return ok(new Uint8Array(0));
  }
  if (cleanLen % 4 !== 0) {
    return err({
      code: "MIME_MALFORMED_ENCODING",
      message: "base64 body length (excluding whitespace) is not a multiple of 4",
    });
  }

  let pad = 0;
  if (lastByte === 0x3d) pad += 1;
  if (prevByte === 0x3d) pad += 1;

  const outLen = (cleanLen / 4) * 3 - pad;
  if (outLen > maxOut) {
    return err({
      code: "MIME_DECODE_BOMB",
      message: `base64 decoded size ${outLen} exceeds remaining budget ${maxOut}`,
    });
  }

  // Pass 2: stream 4 non-WS bytes at a time directly into the preallocated Uint8Array.
  const out = new Uint8Array(outLen);
  let outPos = 0;
  let srcPos = 0;
  const groups = cleanLen / 4;

  const nextNonWs = (): number => {
    while (srcPos < bytes.byteLength) {
      const b = bytes[srcPos++] ?? 0;
      if (!isBase64Ws(b)) {
        return b;
      }
    }
    return 0;
  };

  for (let g = 0; g < groups; g += 1) {
    const isLast = g === groups - 1;
    const c0 = nextNonWs();
    const c1 = nextNonWs();
    const c2 = nextNonWs();
    const c3 = nextNonWs();

    const v0 = B64_LOOKUP.get(c0);
    const v1 = B64_LOOKUP.get(c1);
    if (v0 === undefined || v1 === undefined) {
      return err({
        code: "MIME_MALFORMED_ENCODING",
        message: "invalid base64 character in MIME body",
      });
    }

    if (isLast && pad === 2) {
      if (c2 !== 0x3d || c3 !== 0x3d) {
        return err({ code: "MIME_MALFORMED_ENCODING", message: "invalid base64 padding" });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
    } else if (isLast && pad === 1) {
      const v2 = B64_LOOKUP.get(c2);
      if (v2 === undefined || c3 !== 0x3d) {
        return err({ code: "MIME_MALFORMED_ENCODING", message: "invalid base64 padding" });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    } else {
      const v2 = B64_LOOKUP.get(c2);
      const v3 = B64_LOOKUP.get(c3);
      if (v2 === undefined || v3 === undefined) {
        return err({
          code: "MIME_MALFORMED_ENCODING",
          message: "invalid base64 character in MIME body",
        });
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      out[outPos++] = ((v2 & 0x03) << 6) | v3;
    }
  }

  return ok(out);
}

function hexVal(b: number): number | undefined {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
  return undefined;
}

/**
 * Memory-bounded quoted-printable decoder writing directly into a preallocated
 * `Uint8Array` (decoded output is always `<= min(bytes.byteLength, maxOut)`).
 */
function decodeQuotedPrintableCte(
  bytes: Uint8Array,
  maxOut: number,
): Result<Uint8Array, MimeParseError> {
  const cap = Math.min(bytes.byteLength, Math.max(0, maxOut));
  const out = new Uint8Array(cap);
  let outPos = 0;
  let i = 0;

  while (i < bytes.byteLength) {
    const b = bytes[i] ?? 0;
    if (b === 0x3d /* '=' */) {
      // Soft line break `=[SP|HTAB]*(\r\n|\n)`
      let j = i + 1;
      while (j < bytes.byteLength && (bytes[j] === 0x20 || bytes[j] === 0x09)) {
        j += 1;
      }
      if (j + 1 < bytes.byteLength && bytes[j] === 0x0d && bytes[j + 1] === 0x0a) {
        i = j + 2;
        continue;
      }
      if (j < bytes.byteLength && bytes[j] === 0x0a) {
        i = j + 1;
        continue;
      }
      // Hex escape `=XX`
      if (i + 2 < bytes.byteLength) {
        const hi = hexVal(bytes[i + 1] ?? 0);
        const lo = hexVal(bytes[i + 2] ?? 0);
        if (hi !== undefined && lo !== undefined) {
          if (outPos >= maxOut) {
            return err({
              code: "MIME_DECODE_BOMB",
              message: `quoted-printable decoded size exceeds remaining budget ${maxOut}`,
            });
          }
          out[outPos++] = (hi << 4) | lo;
          i += 3;
          continue;
        }
      }
      return err({
        code: "MIME_MALFORMED_ENCODING",
        message: `malformed quoted-printable escape at offset ${i}`,
      });
    }

    if (outPos >= maxOut) {
      return err({
        code: "MIME_DECODE_BOMB",
        message: `quoted-printable decoded size exceeds remaining budget ${maxOut}`,
      });
    }
    out[outPos++] = b;
    i += 1;
  }

  return ok(out.subarray(0, outPos));
}

function decodeCte(
  cteRaw: string | undefined,
  bodyBytes: Uint8Array,
  remainingBudget: number,
): Result<Uint8Array, MimeParseError> {
  const cte =
    cteRaw === undefined || trimAsciiSpHtab(cteRaw).length === 0
      ? "7bit"
      : asciiLowerCase(trimAsciiSpHtab(cteRaw));

  if (!ALLOWED_CTES.has(cte)) {
    return err({
      code: "MIME_UNKNOWN_CTE",
      message: `unsupported Content-Transfer-Encoding '${cte}'`,
    });
  }

  switch (cte) {
    case "7bit":
    case "8bit":
    case "binary":
      if (bodyBytes.byteLength > remainingBudget) {
        return err({
          code: "MIME_DECODE_BOMB",
          message: `part body length ${bodyBytes.byteLength} exceeds remaining decoded budget ${remainingBudget}`,
        });
      }
      return ok(bodyBytes);
    case "base64":
      return decodeBase64Cte(bodyBytes, remainingBudget);
    case "quoted-printable":
      return decodeQuotedPrintableCte(bodyBytes, remainingBudget);
    default:
      return err({
        code: "MIME_UNKNOWN_CTE",
        message: `unsupported Content-Transfer-Encoding '${cte}'`,
      });
  }
}

// ---------------------------------------------------------------------------
// Multipart Boundary Splitter (raw-byte, exact RFC 2046 §5.1.1)
// ---------------------------------------------------------------------------

function matchAsciiPrefix(buf: Uint8Array, offset: number, ascii: string): boolean {
  if (offset + ascii.length > buf.byteLength) {
    return false;
  }
  for (let i = 0; i < ascii.length; i += 1) {
    if (buf[offset + i] !== ascii.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

/**
 * Split a `multipart/*` body into its raw child part byte slices according to
 * RFC 2046 §5.1.1 (`--<boundary>` and `--<boundary>--`).
 * Fails closed (`MIME_BOUNDARY_INVALID`) if the closing `--<boundary>--`
 * delimiter is absent, preventing hidden trailing-part smuggling.
 */
function splitMultipartParts(
  body: Uint8Array,
  boundary: string,
): Result<readonly Uint8Array[], MimeParseError> {
  const dashBoundary = `--${boundary}`;
  const parts: Uint8Array[] = [];

  let pos = 0;
  let inPart = false;
  let sawClosing = false;
  let currentPartStart = 0;

  while (pos <= body.byteLength) {
    // Find end of current physical line
    let lineEnd = pos;
    let eolLen = 0;
    while (lineEnd < body.byteLength) {
      const b = body[lineEnd] ?? 0;
      if (b === 0x0d && lineEnd + 1 < body.byteLength && body[lineEnd + 1] === 0x0a) {
        eolLen = 2;
        break;
      }
      if (b === 0x0a) {
        eolLen = 1;
        break;
      }
      lineEnd += 1;
    }

    // Check if this line is `--<boundary>` or `--<boundary>--` (plus optional trailing LWSP)
    let isDelimiter = false;
    let isClosing = false;
    if (matchAsciiPrefix(body, pos, dashBoundary)) {
      let after = pos + dashBoundary.length;
      if (after + 1 < lineEnd && body[after] === 0x2d && body[after + 1] === 0x2d) {
        isClosing = true;
        after += 2;
      }
      // Remaining bytes on the delimiter line must be SP/HTAB only.
      let onlyLwsp = true;
      while (after < lineEnd) {
        const b = body[after] ?? 0;
        if (b !== 0x20 && b !== 0x09) {
          onlyLwsp = false;
          break;
        }
        after += 1;
      }
      if (onlyLwsp) {
        isDelimiter = true;
      }
    }

    if (isDelimiter) {
      if (inPart) {
        // Preceding CRLF (or LF) belongs to the delimiter, NOT the part body.
        let partEnd = pos;
        if (partEnd >= 2 && body[partEnd - 2] === 0x0d && body[partEnd - 1] === 0x0a) {
          partEnd -= 2;
        } else if (partEnd >= 1 && body[partEnd - 1] === 0x0a) {
          partEnd -= 1;
        }
        if (partEnd < currentPartStart) {
          partEnd = currentPartStart;
        }
        parts.push(body.subarray(currentPartStart, partEnd));
      }
      if (isClosing) {
        sawClosing = true;
        break;
      }
      inPart = true;
      currentPartStart = lineEnd + eolLen;
    }

    if (eolLen === 0) {
      break;
    }
    pos = lineEnd + eolLen;
  }

  if (!sawClosing) {
    return err({
      code: "MIME_BOUNDARY_INVALID",
      message: `unterminated multipart body: missing closing delimiter '--${boundary}--'`,
    });
  }

  return ok(parts);
}

// ---------------------------------------------------------------------------
// Content Magic-Byte Sniffing (never trust declared Content-Type)
// ---------------------------------------------------------------------------

function startsWithBytes(buf: Uint8Array, magic: readonly number[]): boolean {
  if (buf.byteLength < magic.length) return false;
  for (let i = 0; i < magic.length; i += 1) {
    if (buf[i] !== magic[i]) return false;
  }
  return true;
}

export function sniffContentType(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    return "application/octet-stream";
  }
  if (startsWithBytes(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) return "application/pdf"; // %PDF-
  if (startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return "image/png";
  if (startsWithBytes(bytes, [0xff, 0xd8, 0xff])) return "image/jpeg";
  if (startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) {
    return "image/gif";
  }
  if (
    bytes.byteLength >= 12 &&
    startsWithBytes(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  if (startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04])) return "application/zip";
  if (startsWithBytes(bytes, [0x1f, 0x8b])) return "application/gzip";
  if (startsWithBytes(bytes, [0x7f, 0x45, 0x4c, 0x46])) return "application/x-elf";
  if (startsWithBytes(bytes, [0x4d, 0x5a])) return "application/x-dosexec";

  // Check if valid UTF-8 printable text without NUL or binary control chars
  const sample = bytes.subarray(0, Math.min(bytes.byteLength, 512));
  const utf8Res = utf8DecodeStrict(sample);
  if (utf8Res.ok) {
    let hasBinaryCtrl = false;
    for (let i = 0; i < sample.byteLength; i += 1) {
      const b = sample[i] ?? 0;
      if (b === 0x00 || (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d)) {
        hasBinaryCtrl = true;
        break;
      }
    }
    if (!hasBinaryCtrl) {
      return "text/plain";
    }
  }

  return "application/octet-stream";
}

// ---------------------------------------------------------------------------
// Recursive Bounded MIME Tree Walker
// ---------------------------------------------------------------------------

interface WalkState {
  readonly leaves: CanonicalMimeLeaf[];
  readonly attachments: ParsedAttachment[];
  readonly taintFlags: Set<MimeTaintFlag>;
  textBody: string | null;
  htmlSanitized: string | null;
  leafCount: number;
  totalDecodedBytes: number;
  maxObservedDepth: number;
  readonly maxDecodedBytes: number;
}

function addDecodedBytes(state: WalkState, count: number): Result<void, MimeParseError> {
  state.totalDecodedBytes += count;
  if (state.totalDecodedBytes > state.maxDecodedBytes) {
    return err({
      code: "MIME_DECODE_BOMB",
      message: `cumulative decoded bytes ${state.totalDecodedBytes} exceeded ${state.maxDecodedBytes}-byte (4x raw) limit`,
    });
  }
  return ok(undefined);
}

async function walkEntity(
  headers: readonly OrderedHeader[],
  bodyBytes: Uint8Array,
  depth: number,
  activeBoundaries: readonly string[],
  state: WalkState,
): Promise<Result<void, MimeParseError>> {
  if (depth > MAX_MIME_DEPTH) {
    return err({
      code: "MIME_DEPTH_EXCEEDED",
      message: `MIME nesting depth ${depth} exceeds maximum depth ${MAX_MIME_DEPTH}`,
    });
  }
  if (depth > state.maxObservedDepth) {
    state.maxObservedDepth = depth;
  }

  const ctHeader = findFirstHeader(headers, "content-type")?.value;
  const ctRes = parseContentTypeHeader(ctHeader);
  if (!ctRes.ok) {
    return ctRes;
  }
  const ct = ctRes.value;

  const cteRaw = findFirstHeader(headers, "content-transfer-encoding")?.value;

  // `multipart/*`: validate boundary & recurse on child parts.
  // NOTE: `message/rfc822` and `message/global` are intentionally NOT matched here;
  // they fall through to opaque leaf handling matching PR0 §5.4!
  if (ct.type === "multipart") {
    // RFC 2045 §6.4: ONLY `7bit`, `8bit`, and `binary` are valid CTEs on `multipart/*`.
    if (cteRaw !== undefined && trimAsciiSpHtab(cteRaw).length > 0) {
      const cteNorm = asciiLowerCase(trimAsciiSpHtab(cteRaw));
      if (!ALLOWED_MULTIPART_CTES.has(cteNorm)) {
        return err({
          code: "MIME_UNKNOWN_CTE",
          message: `forbidden Content-Transfer-Encoding '${cteNorm}' on multipart container (only 7bit/8bit/binary allowed)`,
        });
      }
    }

    const boundary = ct.params.get("boundary");
    if (boundary === undefined || !isValidBoundary(boundary)) {
      return err({
        code: "MIME_BOUNDARY_INVALID",
        message: "multipart entity missing or invalid RFC 2046 boundary parameter (must be 1..70 valid chars)",
      });
    }

    // Prefix collision check against ALL active ancestor boundaries.
    for (const active of activeBoundaries) {
      if (boundary.startsWith(active) || active.startsWith(boundary)) {
        return err({
          code: "MIME_BOUNDARY_COLLISION",
          message: `boundary '${boundary}' collides as prefix with active boundary '${active}'`,
        });
      }
    }

    const childSlicesRes = splitMultipartParts(bodyBytes, boundary);
    if (!childSlicesRes.ok) {
      return childSlicesRes;
    }
    const childSlices = childSlicesRes.value;
    const nextBoundaries = [...activeBoundaries, boundary];

    for (const slice of childSlices) {
      let childHeaders: readonly OrderedHeader[] = [];
      let childBody = slice;

      // Empty leading CRLF means child has no headers (defaults to text/plain; us-ascii).
      if (slice.byteLength >= 2 && slice[0] === 0x0d && slice[1] === 0x0a) {
        childBody = slice.subarray(2);
      } else if (slice.byteLength > 0) {
        const parsedChild = parseHeaderBlock(slice, { enforceTopLevelSingletons: false });
        if (!parsedChild.ok) {
          return err({
            code: parsedChild.error.code,
            message: `malformed MIME child headers: ${parsedChild.error.message}`,
          });
        }
        if (findAllHeaders(parsedChild.value.headers, "content-type").length > 1) {
          return err({
            code: "DUPLICATE_SINGLETON_HEADER",
            message: "duplicate Content-Type header in MIME child part",
          });
        }
        if (findAllHeaders(parsedChild.value.headers, "content-transfer-encoding").length > 1) {
          return err({
            code: "DUPLICATE_SINGLETON_HEADER",
            message: "duplicate Content-Transfer-Encoding header in MIME child part",
          });
        }
        childHeaders = parsedChild.value.headers;
        childBody = slice.subarray(parsedChild.value.bodyOffset);
      }

      const childRes = await walkEntity(childHeaders, childBody, depth + 1, nextBoundaries, state);
      if (!childRes.ok) {
        return childRes;
      }
    }

    return ok(undefined);
  }

  // Leaf part (`text/*`, `application/*`, `image/*`, `message/rfc822`, `message/global`, etc.)
  state.leafCount += 1;
  if (state.leafCount > MAX_MIME_LEAF_PARTS) {
    return err({
      code: "MIME_PART_COUNT_EXCEEDED",
      message: `MIME leaf part count exceeds maximum ${MAX_MIME_LEAF_PARTS}`,
    });
  }

  const remainingForCte = Math.max(0, state.maxDecodedBytes - state.totalDecodedBytes);
  const decodedRes = decodeCte(cteRaw, bodyBytes, remainingForCte);
  if (!decodedRes.ok) {
    return decodedRes;
  }
  const decodedBytes = decodedRes.value;
  const budgetRes = addDecodedBytes(state, decodedBytes.byteLength);
  if (!budgetRes.ok) {
    return budgetRes;
  }

  const declaredCharset = ct.params.get("charset");
  const normalizedCharset =
    declaredCharset !== undefined ? asciiLowerCase(trimAsciiSpHtab(declaredCharset)) : undefined;

  // Record exact CanonicalMimeLeaf in depth-first document order for `mm-body-v1`.
  state.leaves.push({
    contentType: ct.mediaType,
    ...(declaredCharset !== undefined ? { charset: declaredCharset } : {}),
    content: decodedBytes,
  });

  const dispHeader = findFirstHeader(headers, "content-disposition")?.value;
  const dispRes = parseContentDisposition(dispHeader);
  if (!dispRes.ok) {
    return dispRes;
  }
  const disp = dispRes.value;
  const nameParam = ct.params.get("name");
  const isExplicitAttachment = disp.disposition === "attachment";
  const isBodyCandidate =
    !isExplicitAttachment && (ct.mediaType === "text/plain" || ct.mediaType === "text/html");

  if (isBodyCandidate && (ct.mediaType === "text/plain" ? state.textBody === null : state.htmlSanitized === null)) {
    const charsetToUse = normalizedCharset ?? "utf-8";
    if (!ALLOWED_CHARSETS.has(charsetToUse)) {
      // R-I3: unsupported charset omits body and adds `unsupported_charset` taint flag.
      state.taintFlags.add("unsupported_charset");
      return ok(undefined);
    }

    const textRes = transcodeCharsetToString(charsetToUse, decodedBytes);
    if (!textRes.ok) {
      // Invalid byte sequence for declared charset: omit body and taint cleanly.
      state.taintFlags.add("unsupported_charset");
      return ok(undefined);
    }

    const decodedText = textRes.value;
    // Account for UTF-8 expansion (e.g. windows-1252 -> UTF-8) against the 4× decoded budget.
    const textUtf8Bytes = utf8ByteLength(decodedText);
    if (textUtf8Bytes > decodedBytes.byteLength) {
      const expandRes = addDecodedBytes(state, textUtf8Bytes - decodedBytes.byteLength);
      if (!expandRes.ok) {
        return expandRes;
      }
    }

    if (ct.mediaType === "text/plain") {
      // R-I8: decoded, NFC NOT applied, length-capped.
      if (decodedText.length > MAX_TEXT_BODY_CHARS) {
        state.textBody = decodedText.slice(0, MAX_TEXT_BODY_CHARS);
        state.taintFlags.add("text_body_truncated");
      } else {
        state.textBody = decodedText;
      }
    } else {
      const remainingHtmlBudget = Math.max(0, state.maxDecodedBytes - state.totalDecodedBytes);
      const sanitizedRes = sanitizeHtml(decodedText, {
        maxOutputBytes: Math.min(remainingHtmlBudget + decodedBytes.byteLength, MAX_HTML_BODY_CHARS * 4),
      });
      if (!sanitizedRes.ok) {
        return err({
          code: "MIME_DECODE_BOMB",
          message: sanitizedRes.error.message,
        });
      }
      const sanitized = sanitizedRes.value;
      const sanitizedBytes = utf8ByteLength(sanitized);
      // Account for any expansion caused by HTML escaping above the already-counted decoded bytes.
      const extraExpansion = Math.max(0, sanitizedBytes - Math.max(decodedBytes.byteLength, textUtf8Bytes));
      if (extraExpansion > 0) {
        const htmlBudgetRes = addDecodedBytes(state, extraExpansion);
        if (!htmlBudgetRes.ok) {
          return htmlBudgetRes;
        }
      }
      if (sanitized.length > MAX_HTML_BODY_CHARS) {
        state.htmlSanitized = sanitized.slice(0, MAX_HTML_BODY_CHARS);
        state.taintFlags.add("html_body_truncated");
      } else {
        state.htmlSanitized = sanitized;
      }
    }

    return ok(undefined);
  }

  // Otherwise, treat leaf as a quarantined attachment (including `message/rfc822`,
  // `message/global`, binary parts, explicit attachments, and extra text parts).
  const digest = await sha256(decodedBytes);
  const hexRes = parseHex32(hexEncodeLower(digest));
  if (!hexRes.ok) {
    return err({
      code: "MIME_MALFORMED_ENCODING",
      message: "failed to brand attachment SHA-256 digest",
    });
  }

  const rawFilename = disp.filename ?? nameParam;
  const safeName = sanitizeFilename(rawFilename);

  state.attachments.push({
    sha256: hexRes.value,
    size: decodedBytes.byteLength,
    declaredType: ct.mediaType,
    sniffedType: sniffContentType(decodedBytes),
    filename: safeName,
    content: decodedBytes,
  });

  return ok(undefined);
}

/**
 * Pure bounded MIME tree parser for direct unit / fuzz testing and pipeline use.
 */
export async function parseMimeTree(
  topHeaders: readonly OrderedHeader[],
  bodyBytes: Uint8Array,
  rawTotalBytes: number,
  options?: ParseMimeTreeOptions,
): Promise<Result<ParsedMimeTree, MimeParseError>> {
  const maxDecodedBytes =
    options?.maxDecodedBytes ?? Math.max(0, rawTotalBytes * MAX_DECODED_RATIO);

  const state: WalkState = {
    leaves: [],
    attachments: [],
    taintFlags: new Set<MimeTaintFlag>(),
    textBody: null,
    htmlSanitized: null,
    leafCount: 0,
    totalDecodedBytes: 0,
    maxObservedDepth: 0,
    maxDecodedBytes,
  };

  const walkRes = await walkEntity(topHeaders, bodyBytes, 0, [], state);
  if (!walkRes.ok) {
    return walkRes;
  }

  if (state.leaves.length === 0) {
    return err({
      code: "MIME_NO_LEAF_PARTS",
      message: "MIME message produced zero leaf parts",
    });
  }

  return ok({
    leaves: Object.freeze([...state.leaves]),
    textBody: state.textBody,
    htmlSanitized: state.htmlSanitized,
    attachments: Object.freeze([...state.attachments]),
    taintFlags: Object.freeze([...state.taintFlags]),
    totalDecodedBytes: state.totalDecodedBytes,
    maxObservedDepth: state.maxObservedDepth,
  });
}

// ---------------------------------------------------------------------------
// Stage 3 Typestate: `MimeParsed` (constructible ONLY from `HeadersParsed`)
// ---------------------------------------------------------------------------

const MIME_PARSED_SEAL = Symbol("MimeParsed");

export class MimeParsed {
  private readonly _stageTag: typeof MIME_PARSED_SEAL;
  readonly stage = "MimeParsed";
  readonly headersStage: HeadersParsed;
  readonly mime: ParsedMimeTree;

  constructor(
    seal: typeof MIME_PARSED_SEAL,
    headersStage: HeadersParsed,
    mime: ParsedMimeTree,
  ) {
    if (seal !== MIME_PARSED_SEAL) {
      throw new Error("MimeParsed can only be constructed by parseMimeStage");
    }
    this._stageTag = seal;
    this.headersStage = headersStage;
    this.mime = mime;
  }

  get isSealedMimeParsed(): boolean {
    return this._stageTag === MIME_PARSED_SEAL;
  }
}

/**
 * Typestate transition `HeadersParsed → MimeParsed`.
 */
export async function parseMimeStage(
  headersStage: HeadersParsed,
  options?: ParseMimeTreeOptions,
): Promise<Result<MimeParsed, RejectedMalformed>> {
  if (!headersStage.isSealedHeadersParsed) {
    return err(makeRejectedMalformed("MIME_INVALID_CONTENT_TYPE", "invalid HeadersParsed typestate"));
  }

  const mimeRes = await parseMimeTree(
    headersStage.orderedHeaders,
    headersStage.bodyBytes,
    headersStage.raw.size,
    options,
  );
  if (!mimeRes.ok) {
    return err(
      makeRejectedMalformed(mimeRes.error.code, mimeRes.error.message, {
        mailbox: headersStage.raw.rcptTo,
        envelopeFrom: headersStage.raw.envelopeFrom,
        rawBytes: headersStage.raw.bytes,
        rawSha256: headersStage.raw.rawSha256,
        rawSize: headersStage.raw.size,
      }),
    );
  }

  return ok(new MimeParsed(MIME_PARSED_SEAL, headersStage, mimeRes.value));
}
