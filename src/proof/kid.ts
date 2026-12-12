/**
 * Multihash `kid` (`0x12 0x20 || SHA-256(bytes)`, base58btc) and Multikey
 * (`0x1211` ML-DSA-65 varint `0x91 0x24`; `0xed` Ed25519 varint `0xed 0x01`)
 * helpers with constant-time `H(pk) == kid` verification (INV-2, INV-5).
 */

import { parseKid, type Kid } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import { base58Decode, base58Encode, concatBytes, constantTimeEqual, sha256 } from "./bytes.ts";
import { MLDSA65_PK_RAW_BYTES } from "./mldsa.ts";

export const MULTIHASH_SHA2_256_CODE = 0x12;
export const MULTIHASH_SHA2_256_LEN = 0x20;
export const MULTIHASH_SHA2_256_BYTES = 34;

/** Unsigned LEB128 varint encoding of multicodec `0x1211` (ML-DSA-65 public key). */
export const MULTICODEC_MLDSA65_PREFIX = Uint8Array.of(0x91, 0x24);

/** Unsigned LEB128 varint encoding of multicodec `0xed` (Ed25519 public key, did:webvh update keys only). */
export const MULTICODEC_ED25519_PREFIX = Uint8Array.of(0xed, 0x01);

export const ED25519_PK_RAW_BYTES = 32;

export type KidError = {
  readonly code:
    | "INVALID_KID_BYTES"
    | "INVALID_MULTIBASE"
    | "UNSUPPORTED_MULTICODEC"
    | "INVALID_KEY_LENGTH";
  readonly message: string;
};

/**
 * Compute raw 34-byte `sha2-256` multihash: `0x12 || 0x20 || SHA-256(bytes)`.
 */
export async function computeSha256Multihash(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await sha256(bytes);
  const out = new Uint8Array(MULTIHASH_SHA2_256_BYTES);
  out[0] = MULTIHASH_SHA2_256_CODE;
  out[1] = MULTIHASH_SHA2_256_LEN;
  out.set(digest, 2);
  return out;
}

/**
 * Compute base58btc `sha2-256` multihash string (`Qm...`).
 */
export async function computeSha256MultihashB58(bytes: Uint8Array): Promise<string> {
  const mh = await computeSha256Multihash(bytes);
  return base58Encode(mh);
}

/**
 * Validate a raw 34-byte `sha2-256` multihash.
 */
export function validateKidBytes(bytes: Uint8Array): Result<Uint8Array, KidError> {
  if (
    bytes.byteLength !== MULTIHASH_SHA2_256_BYTES ||
    bytes[0] !== MULTIHASH_SHA2_256_CODE ||
    bytes[1] !== MULTIHASH_SHA2_256_LEN
  ) {
    return err({
      code: "INVALID_KID_BYTES",
      message: "expected 34-byte sha2-256 multihash (0x12 0x20 || 32 bytes)",
    });
  }
  return ok(new Uint8Array(bytes));
}

export function kidBytesToBrand(bytes: Uint8Array): Result<Kid, KidError> {
  const valid = validateKidBytes(bytes);
  if (!valid.ok) {
    return valid;
  }
  const encoded = base58Encode(valid.value);
  const branded = parseKid(encoded);
  if (!branded.ok) {
    return err({ code: "INVALID_KID_BYTES", message: branded.error.message });
  }
  return ok(branded.value);
}

/**
 * Compute raw 34-byte `kid` for a raw ML-DSA-65 public key (1,952 bytes).
 */
export async function computeMlDsa65KidBytes(
  rawPk: Uint8Array,
): Promise<Result<Uint8Array, KidError>> {
  if (rawPk.byteLength !== MLDSA65_PK_RAW_BYTES) {
    return err({
      code: "INVALID_KEY_LENGTH",
      message: `ML-DSA-65 raw public key must be ${MLDSA65_PK_RAW_BYTES} bytes, got ${rawPk.byteLength}`,
    });
  }
  return ok(await computeSha256Multihash(rawPk));
}

export async function computeMlDsa65Kid(rawPk: Uint8Array): Promise<Result<Kid, KidError>> {
  const bytes = await computeMlDsa65KidBytes(rawPk);
  if (!bytes.ok) {
    return bytes;
  }
  return kidBytesToBrand(bytes.value);
}

/**
 * Constant-time check that `kidBytes == 0x12 0x20 || SHA-256(rawPk)` (INV-5).
 */
export async function kidMatchesMlDsa65PublicKey(
  kidBytes: Uint8Array,
  rawPk: Uint8Array,
): Promise<boolean> {
  const validKid = validateKidBytes(kidBytes);
  if (!validKid.ok) {
    return false;
  }
  const expected = await computeMlDsa65KidBytes(rawPk);
  if (!expected.ok) {
    return false;
  }
  return constantTimeEqual(validKid.value, expected.value);
}

/**
 * Encode a raw 1,952-byte ML-DSA-65 public key as a base58btc Multikey (`z...`, multicodec `0x1211`).
 */
export function encodeMlDsa65Multikey(rawPk: Uint8Array): Result<string, KidError> {
  if (rawPk.byteLength !== MLDSA65_PK_RAW_BYTES) {
    return err({
      code: "INVALID_KEY_LENGTH",
      message: `ML-DSA-65 raw public key must be ${MLDSA65_PK_RAW_BYTES} bytes`,
    });
  }
  return ok(`z${base58Encode(concatBytes([MULTICODEC_MLDSA65_PREFIX, rawPk]))}`);
}

/**
 * Decode a base58btc ML-DSA-65 Multikey (`z...`, multicodec `0x1211`).
 * Rejects P-384 (`0x1201`), Ed25519 (`0xed`), and all other multicodecs fail-closed (INV-2).
 */
export function decodeMlDsa65Multikey(multibase: string): Result<Uint8Array, KidError> {
  if (!multibase.startsWith("z")) {
    return err({
      code: "INVALID_MULTIBASE",
      message: "Multikey must start with multibase prefix 'z' (base58btc)",
    });
  }
  const decoded = base58Decode(multibase.slice(1));
  if (!decoded.ok) {
    return err({ code: "INVALID_MULTIBASE", message: decoded.error });
  }
  const bytes = decoded.value;
  if (
    bytes.byteLength < 2 ||
    bytes[0] !== MULTICODEC_MLDSA65_PREFIX[0] ||
    bytes[1] !== MULTICODEC_MLDSA65_PREFIX[1]
  ) {
    return err({
      code: "UNSUPPORTED_MULTICODEC",
      message: "expected ML-DSA-65 multicodec 0x1211 (varint 0x91 0x24)",
    });
  }
  const rawPk = bytes.slice(2);
  if (rawPk.byteLength !== MLDSA65_PK_RAW_BYTES) {
    return err({
      code: "INVALID_KEY_LENGTH",
      message: `ML-DSA-65 public key must be ${MLDSA65_PK_RAW_BYTES} bytes, got ${rawPk.byteLength}`,
    });
  }
  return ok(rawPk);
}

/**
 * Encode a 32-byte Ed25519 public key as a base58btc Multikey (`z6Mk...`, multicodec `0xed`).
 * Used strictly for `did:webvh` v1.0 single-use update keys (Q5(ii)).
 */
export function encodeEd25519Multikey(rawPk32: Uint8Array): Result<string, KidError> {
  if (rawPk32.byteLength !== ED25519_PK_RAW_BYTES) {
    return err({
      code: "INVALID_KEY_LENGTH",
      message: `Ed25519 public key must be ${ED25519_PK_RAW_BYTES} bytes`,
    });
  }
  return ok(`z${base58Encode(concatBytes([MULTICODEC_ED25519_PREFIX, rawPk32]))}`);
}

/**
 * Decode a base58btc Ed25519 Multikey (`z6Mk...`, multicodec `0xed`).
 * Used strictly for `did:webvh` v1.0 single-use update keys (Q5(ii)).
 */
export function decodeEd25519Multikey(multibase: string): Result<Uint8Array, KidError> {
  if (!multibase.startsWith("z")) {
    return err({
      code: "INVALID_MULTIBASE",
      message: "Ed25519 Multikey must start with multibase prefix 'z'",
    });
  }
  const decoded = base58Decode(multibase.slice(1));
  if (!decoded.ok) {
    return err({ code: "INVALID_MULTIBASE", message: decoded.error });
  }
  const bytes = decoded.value;
  if (
    bytes.byteLength !== 2 + ED25519_PK_RAW_BYTES ||
    bytes[0] !== MULTICODEC_ED25519_PREFIX[0] ||
    bytes[1] !== MULTICODEC_ED25519_PREFIX[1]
  ) {
    return err({
      code: "UNSUPPORTED_MULTICODEC",
      message: "expected Ed25519 multicodec 0xed (varint 0xed 0x01) + 32-byte key",
    });
  }
  return ok(bytes.slice(2));
}
