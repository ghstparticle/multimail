/**
 * Pure byte, digest, ASCII case-folding, constant-time comparison, and encoding primitives.
 */

import { err, ok, type Result } from "../shared/result.ts";

const TEXT_ENCODER = new TextEncoder();
const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const HEX_CHARS = "0123456789abcdef";
const B64URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const B64URL_LOOKUP: ReadonlyMap<number, number> = (() => {
  const map = new Map<number, number>();
  for (let i = 0; i < B64URL_CHARS.length; i += 1) {
    map.set(B64URL_CHARS.charCodeAt(i), i);
  }
  return map;
})();

const BASE58_LOOKUP: ReadonlyMap<number, number> = (() => {
  const map = new Map<number, number>();
  for (let i = 0; i < BASE58_CHARS.length; i += 1) {
    map.set(BASE58_CHARS.charCodeAt(i), i);
  }
  return map;
})();

/**
 * ASCII-only lowercasing (`'A'..'Z'` -> `'a'..'z'`), leaving all non-ASCII
 * Unicode code points untouched (matching Rust `str::to_ascii_lowercase`).
 * Prevents Unicode case-folding surprises such as Kelvin sign `U+212A` -> `'k'`.
 */
export function asciiLowerCase(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      out += String.fromCharCode(code + 0x20);
    } else {
      out += input[i] ?? "";
    }
  }
  return out;
}

/**
 * Trim leading and trailing ASCII `SP` (`0x20`) and `HTAB` (`0x09`) ONLY.
 * Unlike JS `String.prototype.trim()`, does NOT strip `\r`, `\n`, or Unicode whitespace.
 */
export function trimAsciiSpHtab(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && (s.charCodeAt(start) === 0x20 || s.charCodeAt(start) === 0x09)) {
    start += 1;
  }
  while (end > start && (s.charCodeAt(end - 1) === 0x20 || s.charCodeAt(end - 1) === 0x09)) {
    end -= 1;
  }
  return s.slice(start, end);
}

export function utf8Encode(text: string): Uint8Array {
  return TEXT_ENCODER.encode(text);
}

export function utf8ByteLength(text: string): number {
  return TEXT_ENCODER.encode(text).byteLength;
}

export function utf8DecodeStrict(bytes: Uint8Array): Result<string, string> {
  try {
    return ok(UTF8_DECODER_FATAL.decode(bytes));
  } catch {
    return err("invalid UTF-8 byte sequence");
  }
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Native constant-time compare where the runtime provides one: workerd exposes
 * the non-standard `crypto.subtle.timingSafeEqual`. Node and Bun do not, so
 * they use the JS accumulator below. Resolved once at module load.
 */
const NATIVE_TIMING_SAFE_EQUAL: ((a: Uint8Array, b: Uint8Array) => boolean) | undefined =
  "timingSafeEqual" in crypto.subtle
    ? (a, b) => crypto.subtle.timingSafeEqual(a, b)
    : undefined;

/**
 * THE canonical full-length constant-time byte comparison for secrets, MACs,
 * signatures, tokens, kids, and security-sensitive digests.
 *
 * - Byte lengths are compared FIRST; a mismatch returns `false` (never a
 *   caller-controlled `min(a, b)` prefix compare).
 * - Zero-length inputs return `false`: an empty expected value is never a
 *   valid secret, digest, or MAC, so `"" == ""` must not authenticate.
 * - Equal-length inputs go to native `crypto.subtle.timingSafeEqual` when
 *   present (workerd); otherwise every byte over the full length is folded
 *   into one accumulator with no data-dependent early exit.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength || a.byteLength === 0) {
    return false;
  }
  if (NATIVE_TIMING_SAFE_EQUAL !== undefined) {
    return NATIVE_TIMING_SAFE_EQUAL(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * True when `s` is well-formed UTF-16 (no lone surrogates). `TextEncoder`
 * maps every lone surrogate to U+FFFD, so two different malformed strings can
 * encode to identical UTF-8 bytes; such strings must never compare equal.
 */
function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * Constant-time string equality over the exact UTF-8 encodings of `a` and `b`
 * (byte lengths, not JS UTF-16 `.length`). Rejects empty and malformed
 * (lone-surrogate) inputs. Use for hex digests, approval ids, and any other
 * security-sensitive string; never `===` / `!==`.
 */
export function constantTimeStringEqual(a: string, b: string): boolean {
  if (!isWellFormedUtf16(a) || !isWellFormedUtf16(b)) {
    return false;
  }
  return constantTimeEqual(TEXT_ENCODER.encode(a), TEXT_ENCODER.encode(b));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

export function hexEncodeLower(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    const hi = HEX_CHARS[byte >> 4];
    const lo = HEX_CHARS[byte & 0x0f];
    if (hi !== undefined && lo !== undefined) {
      out += hi + lo;
    }
  }
  return out;
}

export function base64UrlEncodeNoPad(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    out +=
      (B64URL_CHARS[b0 >> 2] ?? "") +
      (B64URL_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)] ?? "") +
      (B64URL_CHARS[((b1 & 0x0f) << 2) | (b2 >> 6)] ?? "") +
      (B64URL_CHARS[b2 & 0x3f] ?? "");
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const b0 = bytes[i] ?? 0;
    out += (B64URL_CHARS[b0 >> 2] ?? "") + (B64URL_CHARS[(b0 & 0x03) << 4] ?? "");
  } else if (rem === 2) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    out +=
      (B64URL_CHARS[b0 >> 2] ?? "") +
      (B64URL_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)] ?? "") +
      (B64URL_CHARS[(b1 & 0x0f) << 2] ?? "");
  }
  return out;
}

/**
 * Strict RFC 4648 base64url decoder (no padding, canonical trailing zero bits).
 * Rejects `+`, `/`, `=`, whitespace, non-canonical trailing bits, and length % 4 === 1.
 */
export function base64UrlDecodeNoPad(raw: string): Result<Uint8Array, string> {
  const len = raw.length;
  if (len === 0) {
    return ok(new Uint8Array(0));
  }
  const rem = len % 4;
  if (rem === 1) {
    return err("invalid base64url length (mod 4 == 1)");
  }
  const fullGroups = Math.floor(len / 4);
  const outLen = fullGroups * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(outLen);
  let outPos = 0;

  for (let i = 0; i < fullGroups * 4; i += 4) {
    const v0 = B64URL_LOOKUP.get(raw.charCodeAt(i));
    const v1 = B64URL_LOOKUP.get(raw.charCodeAt(i + 1));
    const v2 = B64URL_LOOKUP.get(raw.charCodeAt(i + 2));
    const v3 = B64URL_LOOKUP.get(raw.charCodeAt(i + 3));
    if (v0 === undefined || v1 === undefined || v2 === undefined || v3 === undefined) {
      return err("invalid base64url character");
    }
    out[outPos++] = (v0 << 2) | (v1 >> 4);
    out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outPos++] = ((v2 & 0x03) << 6) | v3;
  }

  const tail = fullGroups * 4;
  if (rem === 2) {
    const v0 = B64URL_LOOKUP.get(raw.charCodeAt(tail));
    const v1 = B64URL_LOOKUP.get(raw.charCodeAt(tail + 1));
    if (v0 === undefined || v1 === undefined) {
      return err("invalid base64url character");
    }
    if ((v1 & 0x0f) !== 0) {
      return err("non-canonical trailing bits in base64url");
    }
    out[outPos] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const v0 = B64URL_LOOKUP.get(raw.charCodeAt(tail));
    const v1 = B64URL_LOOKUP.get(raw.charCodeAt(tail + 1));
    const v2 = B64URL_LOOKUP.get(raw.charCodeAt(tail + 2));
    if (v0 === undefined || v1 === undefined || v2 === undefined) {
      return err("invalid base64url character");
    }
    if ((v2 & 0x03) !== 0) {
      return err("non-canonical trailing bits in base64url");
    }
    out[outPos] = (v0 << 2) | (v1 >> 4);
    out[outPos + 1] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }

  return ok(out);
}

export function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return "";
  }
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }
  const digits: number[] = [0];
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    let carry = bytes[i] ?? 0;
    for (let j = 0; j < digits.length; j += 1) {
      const cur = digits[j] ?? 0;
      carry += cur << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let out = "1".repeat(leadingZeros);
  const hasNonZero = leadingZeros < bytes.length;
  if (hasNonZero) {
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      const d = digits[i];
      if (d !== undefined) {
        out += BASE58_CHARS[d] ?? "";
      }
    }
  }
  return out;
}

export function base58Decode(raw: string): Result<Uint8Array, string> {
  if (raw.length === 0) {
    return ok(new Uint8Array(0));
  }
  let leadingZeros = 0;
  while (leadingZeros < raw.length && raw.charCodeAt(leadingZeros) === 0x31 /* '1' */) {
    leadingZeros += 1;
  }
  const digits: number[] = [];
  for (let i = leadingZeros; i < raw.length; i += 1) {
    const val = BASE58_LOOKUP.get(raw.charCodeAt(i));
    if (val === undefined) {
      return err(`invalid base58btc character at offset ${i}`);
    }
    let carry = val;
    for (let j = 0; j < digits.length; j += 1) {
      const cur = digits[j] ?? 0;
      carry += cur * 58;
      digits[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      digits.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(leadingZeros + digits.length);
  for (let i = 0; i < digits.length; i += 1) {
    out[leadingZeros + i] = digits[digits.length - 1 - i] ?? 0;
  }
  return ok(out);
}
