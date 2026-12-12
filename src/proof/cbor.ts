/**
 * Minimal deterministic RFC 8949 CBOR decoder & encoder for `X-MM-Proof` v4.
 *
 * Strict security invariants:
 * - Definite lengths ONLY (indefinite-length major types `ai == 31` rejected).
 * - Minimal integer argument encodings required (rejects non-canonical lengths).
 * - No CBOR tags permitted except tag `18` (`COSE_Sign1`).
 * - Strict depth bound (`maxDepth`, default 16) and byte-size bound (`maxBytes`, default 65,536).
 * - Strict UTF-8 decoding for text strings.
 * - Rejects trailing bytes after the root CBOR item.
 * - Rejects duplicate map keys and non-primitive map keys.
 * - Enforces RFC 8949 §4.2.1 canonical map-key order (length-first, then unsigned
 *   lexicographic bytes) by default (`canonicalMapKeys: true`), including on all COSE
 *   protected/unprotected header maps. Callers decoding Rust `ciborium`/serde structs
 *   (`ServiceClaimPayload`, `DelegationV2Payload`) may pass `canonicalMapKeys: false`
 *   to preserve byte compatibility with shipped `layr0-v0.1.0` and PR #80 while keeping
 *   duplicate-key, non-minimal-int, indefinite-length, and trailing-byte checks strict.
 */

import { err, ok, type Result } from "../shared/result.ts";
import { concatBytes, hexEncodeLower, utf8DecodeStrict, utf8Encode } from "./bytes.ts";

export const DEFAULT_MAX_CBOR_DEPTH = 16;
export const DEFAULT_MAX_CBOR_BYTES = 65_536;
export const ALLOWED_CBOR_TAG_COSE_SIGN1 = 18;

export type CborValue =
  | { readonly kind: "int"; readonly value: number }
  | { readonly kind: "bytes"; readonly value: Uint8Array }
  | { readonly kind: "text"; readonly value: string }
  | { readonly kind: "array"; readonly value: readonly CborValue[] }
  | { readonly kind: "map"; readonly entries: readonly (readonly [CborValue, CborValue])[] }
  | { readonly kind: "tag"; readonly tag: number; readonly inner: CborValue }
  | { readonly kind: "bool"; readonly value: boolean }
  | { readonly kind: "null" };

export type CborError = {
  readonly code:
    | "SIZE_LIMIT"
    | "DEPTH_LIMIT"
    | "UNEXPECTED_EOF"
    | "INDEFINITE_LENGTH"
    | "NON_CANONICAL_INT"
    | "INT_OUT_OF_RANGE"
    | "UNSUPPORTED_TAG"
    | "UNSUPPORTED_SIMPLE"
    | "INVALID_UTF8"
    | "DUPLICATE_MAP_KEY"
    | "NON_CANONICAL_MAP_KEY_ORDER"
    | "UNSUPPORTED_MAP_KEY"
    | "TRAILING_BYTES";
  readonly message: string;
  readonly tag?: number;
};

export interface DecodeCborOptions {
  readonly maxDepth?: number;
  readonly maxBytes?: number;
  /**
   * Enforce RFC 8949 §4.2.1 deterministic map-key ordering (length-first, then unsigned
   * lexicographic byte comparison). Defaults to `true`.
   */
  readonly canonicalMapKeys?: boolean;
}

export interface EncodeCborOptions {
  /**
   * Preserve caller-supplied map entry order instead of sorting by RFC 8949 §4.2.1.
   * Defaults to `false` (canonical RFC 8949 §4.2.1 order emitted by default).
   * Used only by serde-compatible struct encoders (`ServiceClaimPayload`, `DelegationV2Payload`)
   * to remain byte-identical with Rust `ciborium`.
   */
  readonly preserveMapOrder?: boolean;
}

/**
 * RFC 8949 §4.2.1 bytewise canonical ordering: shorter encoded key sorts first;
 * equal-length encoded keys compare by unsigned byte value.
 */
function compareRfc8949CanonicalBytes(a: Uint8Array, b: Uint8Array): number {
  if (a.byteLength !== b.byteLength) {
    return a.byteLength - b.byteLength;
  }
  for (let i = 0; i < a.byteLength; i += 1) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) {
      return diff;
    }
  }
  return 0;
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

function mapKeySignature(key: CborValue): Result<string, CborError> {
  switch (key.kind) {
    case "int":
      return ok(`i:${key.value}`);
    case "text":
      return ok(`t:${key.value}`);
    case "bytes":
      return ok(`b:${hexEncodeLower(key.value)}`);
    default:
      return err({
        code: "UNSUPPORTED_MAP_KEY",
        message: `unsupported CBOR map key kind '${key.kind}'`,
      });
  }
}

interface Cursor {
  readonly bytes: Uint8Array;
  offset: number;
  readonly maxDepth: number;
  readonly canonicalMapKeys: boolean;
}

function readUintArg(cursor: Cursor, ai: number): Result<number, CborError> {
  if (ai < 24) {
    return ok(ai);
  }
  if (ai === 31) {
    return err({
      code: "INDEFINITE_LENGTH",
      message: "indefinite-length CBOR encoding is forbidden",
    });
  }
  if (ai === 24) {
    if (cursor.offset + 1 > cursor.bytes.length) {
      return err({ code: "UNEXPECTED_EOF", message: "unexpected EOF reading 1-byte CBOR arg" });
    }
    const v = cursor.bytes[cursor.offset] ?? 0;
    cursor.offset += 1;
    if (v < 24) {
      return err({ code: "NON_CANONICAL_INT", message: "non-canonical 1-byte CBOR integer" });
    }
    return ok(v);
  }
  if (ai === 25) {
    if (cursor.offset + 2 > cursor.bytes.length) {
      return err({ code: "UNEXPECTED_EOF", message: "unexpected EOF reading 2-byte CBOR arg" });
    }
    const b0 = cursor.bytes[cursor.offset] ?? 0;
    const b1 = cursor.bytes[cursor.offset + 1] ?? 0;
    cursor.offset += 2;
    const v = (b0 << 8) | b1;
    if (v < 256) {
      return err({ code: "NON_CANONICAL_INT", message: "non-canonical 2-byte CBOR integer" });
    }
    return ok(v);
  }
  if (ai === 26) {
    if (cursor.offset + 4 > cursor.bytes.length) {
      return err({ code: "UNEXPECTED_EOF", message: "unexpected EOF reading 4-byte CBOR arg" });
    }
    const b0 = cursor.bytes[cursor.offset] ?? 0;
    const b1 = cursor.bytes[cursor.offset + 1] ?? 0;
    const b2 = cursor.bytes[cursor.offset + 2] ?? 0;
    const b3 = cursor.bytes[cursor.offset + 3] ?? 0;
    cursor.offset += 4;
    const v = ((b0 << 24) >>> 0) + (b1 << 16) + (b2 << 8) + b3;
    if (v < 65536) {
      return err({ code: "NON_CANONICAL_INT", message: "non-canonical 4-byte CBOR integer" });
    }
    return ok(v);
  }
  if (ai === 27) {
    if (cursor.offset + 8 > cursor.bytes.length) {
      return err({ code: "UNEXPECTED_EOF", message: "unexpected EOF reading 8-byte CBOR arg" });
    }
    let acc = 0n;
    for (let i = 0; i < 8; i += 1) {
      acc = (acc << 8n) | BigInt(cursor.bytes[cursor.offset + i] ?? 0);
    }
    cursor.offset += 8;
    if (acc < 0x1_0000_0000n) {
      return err({ code: "NON_CANONICAL_INT", message: "non-canonical 8-byte CBOR integer" });
    }
    if (acc > MAX_SAFE_BIGINT) {
      return err({
        code: "INT_OUT_OF_RANGE",
        message: "CBOR integer exceeds JS safe integer bound",
      });
    }
    return ok(Number(acc));
  }
  return err({
    code: "UNSUPPORTED_SIMPLE",
    message: `reserved CBOR additional info ${ai}`,
  });
}

function decodeItem(cursor: Cursor, depth: number): Result<CborValue, CborError> {
  if (depth > cursor.maxDepth) {
    return err({
      code: "DEPTH_LIMIT",
      message: `CBOR nesting exceeds max depth ${cursor.maxDepth}`,
    });
  }
  if (cursor.offset >= cursor.bytes.length) {
    return err({ code: "UNEXPECTED_EOF", message: "unexpected EOF reading CBOR initial byte" });
  }
  const initial = cursor.bytes[cursor.offset] ?? 0;
  cursor.offset += 1;
  const major = initial >> 5;
  const ai = initial & 0x1f;

  if (major === 7) {
    if (ai === 20) {
      return ok({ kind: "bool", value: false });
    }
    if (ai === 21) {
      return ok({ kind: "bool", value: true });
    }
    if (ai === 22) {
      return ok({ kind: "null" });
    }
    if (ai === 31) {
      return err({
        code: "INDEFINITE_LENGTH",
        message: "unexpected CBOR break code (0xff)",
      });
    }
    return err({
      code: "UNSUPPORTED_SIMPLE",
      message: `unsupported CBOR major 7 additional info ${ai}`,
    });
  }

  const argRes = readUintArg(cursor, ai);
  if (!argRes.ok) {
    return argRes;
  }
  const arg = argRes.value;

  switch (major) {
    case 0:
      return ok({ kind: "int", value: arg });

    case 1: {
      // Negative integer: -1 - arg. Ensure -1 - arg >= -MAX_SAFE_INTEGER.
      if (arg >= Number.MAX_SAFE_INTEGER) {
        return err({
          code: "INT_OUT_OF_RANGE",
          message: "negative CBOR integer exceeds safe range",
        });
      }
      return ok({ kind: "int", value: -1 - arg });
    }

    case 2: {
      if (arg > cursor.bytes.length - cursor.offset) {
        return err({ code: "UNEXPECTED_EOF", message: "CBOR bstr extends past end of buffer" });
      }
      const slice = cursor.bytes.slice(cursor.offset, cursor.offset + arg);
      cursor.offset += arg;
      return ok({ kind: "bytes", value: slice });
    }

    case 3: {
      if (arg > cursor.bytes.length - cursor.offset) {
        return err({ code: "UNEXPECTED_EOF", message: "CBOR tstr extends past end of buffer" });
      }
      const slice = cursor.bytes.subarray(cursor.offset, cursor.offset + arg);
      cursor.offset += arg;
      const decoded = utf8DecodeStrict(slice);
      if (!decoded.ok) {
        return err({ code: "INVALID_UTF8", message: decoded.error });
      }
      return ok({ kind: "text", value: decoded.value });
    }

    case 4: {
      // Quick bound: an array of `arg` items requires at least `arg` remaining bytes.
      if (arg > cursor.bytes.length - cursor.offset) {
        return err({ code: "UNEXPECTED_EOF", message: "CBOR array count exceeds remaining bytes" });
      }
      const items: CborValue[] = [];
      for (let i = 0; i < arg; i += 1) {
        const item = decodeItem(cursor, depth + 1);
        if (!item.ok) {
          return item;
        }
        items.push(item.value);
      }
      return ok({ kind: "array", value: items });
    }

    case 5: {
      // Each map entry takes at least 2 bytes.
      if (arg * 2 > cursor.bytes.length - cursor.offset) {
        return err({ code: "UNEXPECTED_EOF", message: "CBOR map count exceeds remaining bytes" });
      }
      const entries: (readonly [CborValue, CborValue])[] = [];
      const seenKeys = new Set<string>();
      let prevKeyBytes: Uint8Array | undefined;
      for (let i = 0; i < arg; i += 1) {
        const keyStart = cursor.offset;
        const keyRes = decodeItem(cursor, depth + 1);
        if (!keyRes.ok) {
          return keyRes;
        }
        const keyEnd = cursor.offset;
        const keyBytes = cursor.bytes.subarray(keyStart, keyEnd);

        const sigRes = mapKeySignature(keyRes.value);
        if (!sigRes.ok) {
          return sigRes;
        }
        if (seenKeys.has(sigRes.value)) {
          return err({
            code: "DUPLICATE_MAP_KEY",
            message: `duplicate CBOR map key (${sigRes.value})`,
          });
        }
        seenKeys.add(sigRes.value);

        if (cursor.canonicalMapKeys && prevKeyBytes !== undefined) {
          if (compareRfc8949CanonicalBytes(prevKeyBytes, keyBytes) >= 0) {
            return err({
              code: "NON_CANONICAL_MAP_KEY_ORDER",
              message: "CBOR map keys violate RFC 8949 §4.2.1 canonical ordering",
            });
          }
        }
        prevKeyBytes = keyBytes;

        const valRes = decodeItem(cursor, depth + 1);
        if (!valRes.ok) {
          return valRes;
        }
        entries.push([keyRes.value, valRes.value]);
      }
      return ok({ kind: "map", entries });
    }

    case 6: {
      if (arg !== ALLOWED_CBOR_TAG_COSE_SIGN1) {
        return err({
          code: "UNSUPPORTED_TAG",
          message: `CBOR tag ${arg} is forbidden (only tag 18 COSE_Sign1 is allowed)`,
          tag: arg,
        });
      }
      const innerRes = decodeItem(cursor, depth + 1);
      if (!innerRes.ok) {
        return innerRes;
      }
      return ok({ kind: "tag", tag: arg, inner: innerRes.value });
    }

    default:
      return err({ code: "UNSUPPORTED_SIMPLE", message: `unsupported CBOR major type ${major}` });
  }
}

/**
 * Decode a single deterministic CBOR item from `bytes`, rejecting trailing bytes,
 * indefinite-length items, disallowed tags, duplicate map keys, and depth/size overflows.
 */
export function decodeCbor(
  bytes: Uint8Array,
  options?: DecodeCborOptions,
): Result<CborValue, CborError> {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_CBOR_BYTES;
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_CBOR_DEPTH;
  const canonicalMapKeys = options?.canonicalMapKeys ?? true;

  if (bytes.byteLength === 0) {
    return err({ code: "UNEXPECTED_EOF", message: "empty CBOR input" });
  }
  if (bytes.byteLength > maxBytes) {
    return err({
      code: "SIZE_LIMIT",
      message: `CBOR input length ${bytes.byteLength} exceeds limit ${maxBytes}`,
    });
  }

  const cursor: Cursor = { bytes, offset: 0, maxDepth, canonicalMapKeys };
  const decoded = decodeItem(cursor, 0);
  if (!decoded.ok) {
    return decoded;
  }
  if (cursor.offset !== bytes.byteLength) {
    return err({
      code: "TRAILING_BYTES",
      message: `trailing ${bytes.byteLength - cursor.offset} byte(s) after CBOR item`,
    });
  }
  return decoded;
}

// ---------------------------------------------------------------------------
// Deterministic CBOR encoder
// ---------------------------------------------------------------------------

function encodeHead(major: number, arg: number): Uint8Array {
  const prefix = major << 5;
  if (arg < 24) {
    return Uint8Array.of(prefix | arg);
  }
  if (arg < 256) {
    return Uint8Array.of(prefix | 24, arg);
  }
  if (arg < 65536) {
    return Uint8Array.of(prefix | 25, (arg >> 8) & 0xff, arg & 0xff);
  }
  if (arg <= 0xffff_ffff) {
    return Uint8Array.of(
      prefix | 26,
      (arg >>> 24) & 0xff,
      (arg >>> 16) & 0xff,
      (arg >>> 8) & 0xff,
      arg & 0xff,
    );
  }
  const big = BigInt(arg);
  return Uint8Array.of(
    prefix | 27,
    Number((big >> 56n) & 0xffn),
    Number((big >> 48n) & 0xffn),
    Number((big >> 40n) & 0xffn),
    Number((big >> 32n) & 0xffn),
    Number((big >> 24n) & 0xffn),
    Number((big >> 16n) & 0xffn),
    Number((big >> 8n) & 0xffn),
    Number(big & 0xffn),
  );
}

export function encodeCbor(value: CborValue, options?: EncodeCborOptions): Uint8Array {
  const preserveMapOrder = options?.preserveMapOrder ?? false;
  switch (value.kind) {
    case "int": {
      if (!Number.isInteger(value.value) || !Number.isSafeInteger(value.value)) {
        throw new RangeError(`CBOR int must be a safe integer, got ${value.value}`);
      }
      if (value.value >= 0) {
        return encodeHead(0, value.value);
      }
      return encodeHead(1, -1 - value.value);
    }
    case "bytes":
      return concatBytes([encodeHead(2, value.value.byteLength), value.value]);
    case "text": {
      const encoded = utf8Encode(value.value);
      return concatBytes([encodeHead(3, encoded.byteLength), encoded]);
    }
    case "array": {
      const parts: Uint8Array[] = [encodeHead(4, value.value.length)];
      for (const item of value.value) {
        parts.push(encodeCbor(item, options));
      }
      return concatBytes(parts);
    }
    case "map": {
      const encodedPairs = value.entries.map(([k, v]) => ({
        keyBytes: encodeCbor(k, options),
        valBytes: encodeCbor(v, options),
      }));
      if (!preserveMapOrder) {
        encodedPairs.sort((a, b) => compareRfc8949CanonicalBytes(a.keyBytes, b.keyBytes));
      }
      const parts: Uint8Array[] = [encodeHead(5, encodedPairs.length)];
      for (const pair of encodedPairs) {
        parts.push(pair.keyBytes);
        parts.push(pair.valBytes);
      }
      return concatBytes(parts);
    }
    case "tag":
      return concatBytes([encodeHead(6, value.tag), encodeCbor(value.inner, options)]);
    case "bool":
      return Uint8Array.of(value.value ? 0xf5 : 0xf4);
    case "null":
      return Uint8Array.of(0xf6);
  }
}

export const cborInt = (value: number): CborValue => ({ kind: "int", value });
export const cborBytes = (value: Uint8Array): CborValue => ({ kind: "bytes", value });
export const cborText = (value: string): CborValue => ({ kind: "text", value });
export const cborArray = (value: readonly CborValue[]): CborValue => ({ kind: "array", value });
export const cborMap = (entries: readonly (readonly [CborValue, CborValue])[]): CborValue => ({
  kind: "map",
  entries,
});
export const cborTag = (tag: number, inner: CborValue): CborValue => ({ kind: "tag", tag, inner });
