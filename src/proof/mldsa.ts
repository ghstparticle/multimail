/**
 * Native Cloudflare `workerd` WebCrypto ML-DSA-65 verification and signing.
 *
 * Security policy (INV-1 / F5):
 * - Pure FIPS 204 ML-DSA-65 with the EMPTY context string (`ctx = ""`) ONLY.
 * - ZERO pure-JS cryptographic fallback in production (`src/**`).
 * - Asserts native WebCrypto `ML-DSA-65` availability at module init and fails
 *   closed if unavailable in the runtime.
 */

import { err, ok, type Result } from "../shared/result.ts";

export const MLDSA65_SEED_BYTES = 32;
export const MLDSA65_PK_RAW_BYTES = 1952;
export const MLDSA65_PK_SPKI_BYTES = 1974;
export const MLDSA65_SIG_BYTES = 3309;

/**
 * 22-byte SubjectPublicKeyInfo ASN.1 DER prefix for ML-DSA-65
 * (OID 2.16.840.1.101.3.4.3.18, FIPS 204 / RFC 9881).
 */
export const MLDSA65_SPKI_PREFIX = Uint8Array.of(
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
);

export type MlDsaError = {
  readonly code:
    | "RUNTIME_UNSUPPORTED"
    | "INVALID_SEED"
    | "INVALID_PUBLIC_KEY"
    | "INVALID_SIGNATURE_LENGTH"
    | "CRYPTO_ERROR";
  readonly message: string;
};

export interface GeneratedMlDsa65KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly rawPublicKey: Uint8Array;
  readonly spkiPublicKey: Uint8Array;
}

const MLDSA65_ALGO = { name: "ML-DSA-65" } as const;

let availabilityProbe: Promise<Result<true, MlDsaError>> | undefined;

function toOwnedBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

async function probeNativeMlDsa65(): Promise<Result<true, MlDsaError>> {
  if (typeof crypto === "undefined" || typeof crypto.subtle === "undefined") {
    return err({
      code: "RUNTIME_UNSUPPORTED",
      message: "WebCrypto crypto.subtle is unavailable; failing closed (no JS fallback)",
    });
  }
  try {
    // Probe importKey with a 1952-byte zero buffer: native workerd with
    // `webcrypto_modern_algorithms` accepts ML-DSA-65 raw-public import.
    const probeKey = new Uint8Array(MLDSA65_PK_RAW_BYTES);
    await crypto.subtle.importKey("raw-public", probeKey, MLDSA65_ALGO, false, ["verify"]);
    return ok(true);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "RUNTIME_UNSUPPORTED",
      message: `Native WebCrypto ML-DSA-65 unavailable (enable compatibility_flags = ["webcrypto_modern_algorithms"]): ${detail}`,
    });
  }
}

/**
 * Trigger fail-closed availability probe eagerly at module initialization.
 * Every verify/sign/import call awaits this probe so an unsupported runtime
 * always fails closed immediately.
 */
function ensureAvailabilityProbe(): Promise<Result<true, MlDsaError>> {
  if (availabilityProbe === undefined) {
    availabilityProbe = probeNativeMlDsa65();
  }
  return availabilityProbe;
}

// Kick off module-init probe eagerly (never rejects because probeNativeMlDsa65 catches).
void ensureAvailabilityProbe();

export async function assertMlDsa65Available(): Promise<Result<true, MlDsaError>> {
  return ensureAvailabilityProbe();
}

export async function importMlDsa65PublicKeyRaw(
  rawPk: Uint8Array,
): Promise<Result<CryptoKey, MlDsaError>> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  if (rawPk.byteLength !== MLDSA65_PK_RAW_BYTES) {
    return err({
      code: "INVALID_PUBLIC_KEY",
      message: `ML-DSA-65 raw public key must be ${MLDSA65_PK_RAW_BYTES} bytes, got ${rawPk.byteLength}`,
    });
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw-public",
      toOwnedBuffer(rawPk),
      MLDSA65_ALGO,
      false,
      ["verify"],
    );
    return ok(key);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "INVALID_PUBLIC_KEY",
      message: `ML-DSA-65 raw public key import failed: ${detail}`,
    });
  }
}

export async function importMlDsa65PublicKeySpki(
  spki: Uint8Array,
): Promise<Result<CryptoKey, MlDsaError>> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  if (spki.byteLength !== MLDSA65_PK_SPKI_BYTES) {
    return err({
      code: "INVALID_PUBLIC_KEY",
      message: `ML-DSA-65 SPKI public key must be ${MLDSA65_PK_SPKI_BYTES} bytes, got ${spki.byteLength}`,
    });
  }
  try {
    const key = await crypto.subtle.importKey("spki", toOwnedBuffer(spki), MLDSA65_ALGO, false, [
      "verify",
    ]);
    return ok(key);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "INVALID_PUBLIC_KEY",
      message: `ML-DSA-65 SPKI public key import failed: ${detail}`,
    });
  }
}

/**
 * Verify a pure ML-DSA-65 signature with empty context string (`ctx = ""`).
 */
export async function verifyMlDsa65Key(
  publicKey: CryptoKey,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<Result<boolean, MlDsaError>> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  if (signature.byteLength !== MLDSA65_SIG_BYTES) {
    return err({
      code: "INVALID_SIGNATURE_LENGTH",
      message: `ML-DSA-65 signature must be ${MLDSA65_SIG_BYTES} bytes, got ${signature.byteLength}`,
    });
  }
  try {
    // Passing `{ name: "ML-DSA-65" }` pins empty context string (`ctx = ""`).
    const verified = await crypto.subtle.verify(
      MLDSA65_ALGO,
      publicKey,
      toOwnedBuffer(signature),
      toOwnedBuffer(message),
    );
    return ok(verified);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "CRYPTO_ERROR",
      message: `ML-DSA-65 verify failed: ${detail}`,
    });
  }
}

/**
 * Import raw 1,952-byte ML-DSA-65 public key and verify a signature with empty context `""`.
 */
export async function verifyMlDsa65Raw(
  rawPk: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<Result<boolean, MlDsaError>> {
  const imported = await importMlDsa65PublicKeyRaw(rawPk);
  if (!imported.ok) {
    return imported;
  }
  return verifyMlDsa65Key(imported.value, message, signature);
}

/**
 * Generate a native WebCrypto ML-DSA-65 keypair and extract raw (1,952 B) and SPKI (1,974 B) public keys.
 */
export async function generateMlDsa65KeyPair(): Promise<
  Result<GeneratedMlDsa65KeyPair, MlDsaError>
> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  try {
    const generated = await crypto.subtle.generateKey(MLDSA65_ALGO, true, ["sign", "verify"]);
    if (!("publicKey" in generated) || !("privateKey" in generated)) {
      return err({
        code: "CRYPTO_ERROR",
        message: "ML-DSA-65 generateKey did not return a CryptoKeyPair",
      });
    }
    const spkiBuf = await crypto.subtle.exportKey("spki", generated.publicKey);
    if (!(spkiBuf instanceof ArrayBuffer)) {
      return err({
        code: "CRYPTO_ERROR",
        message: "ML-DSA-65 exportKey('spki') did not return ArrayBuffer",
      });
    }
    const spkiPublicKey = new Uint8Array(spkiBuf);
    if (spkiPublicKey.byteLength !== MLDSA65_PK_SPKI_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `Unexpected ML-DSA-65 SPKI length ${spkiPublicKey.byteLength}`,
      });
    }
    const rawPublicKey = spkiPublicKey.slice(MLDSA65_SPKI_PREFIX.byteLength);
    if (rawPublicKey.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `Unexpected ML-DSA-65 raw public key length ${rawPublicKey.byteLength}`,
      });
    }
    return ok({
      publicKey: generated.publicKey,
      privateKey: generated.privateKey,
      rawPublicKey,
      spkiPublicKey,
    });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "CRYPTO_ERROR",
      message: `ML-DSA-65 key generation failed: ${detail}`,
    });
  }
}

/**
 * Import a native WebCrypto ML-DSA-65 signing keypair deterministically from a
 * 32-byte FIPS 204 seed (`raw-seed` + `getPublicKey` + `raw-public`), failing
 * closed if the runtime lacks native `webcrypto_modern_algorithms` support.
 */
export async function importMlDsa65KeyPairFromSeed(
  seed: Uint8Array,
): Promise<Result<GeneratedMlDsa65KeyPair, MlDsaError>> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  if (seed.byteLength !== MLDSA65_SEED_BYTES) {
    return err({
      code: "INVALID_SEED",
      message: `ML-DSA-65 seed must be ${MLDSA65_SEED_BYTES} bytes, got ${seed.byteLength}`,
    });
  }
  if (typeof crypto.subtle.getPublicKey !== "function") {
    return err({
      code: "RUNTIME_UNSUPPORTED",
      message: "WebCrypto crypto.subtle.getPublicKey is unavailable for ML-DSA-65 seed import",
    });
  }
  try {
    const privateKey = await crypto.subtle.importKey(
      "raw-seed",
      toOwnedBuffer(seed),
      MLDSA65_ALGO,
      false,
      ["sign"],
    );
    const publicKey = await crypto.subtle.getPublicKey(privateKey, ["verify"]);
    const rawPubBuf = await crypto.subtle.exportKey("raw-public", publicKey);
    if (!(rawPubBuf instanceof ArrayBuffer)) {
      return err({
        code: "CRYPTO_ERROR",
        message: "ML-DSA-65 exportKey('raw-public') did not return ArrayBuffer",
      });
    }
    const rawPublicKey = new Uint8Array(rawPubBuf);
    if (rawPublicKey.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `Unexpected ML-DSA-65 raw public key length ${rawPublicKey.byteLength}`,
      });
    }
    const spkiPublicKey = new Uint8Array(MLDSA65_PK_SPKI_BYTES);
    spkiPublicKey.set(MLDSA65_SPKI_PREFIX, 0);
    spkiPublicKey.set(rawPublicKey, MLDSA65_SPKI_PREFIX.byteLength);
    return ok({
      publicKey,
      privateKey,
      rawPublicKey,
      spkiPublicKey,
    });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "INVALID_SEED",
      message: `ML-DSA-65 seed import failed: ${detail}`,
    });
  }
}

/**
 * Sign a message using native WebCrypto ML-DSA-65 with empty context string (`ctx = ""`).
 */
export async function signMlDsa65(
  privateKey: CryptoKey,
  message: Uint8Array,
): Promise<Result<Uint8Array, MlDsaError>> {
  const avail = await ensureAvailabilityProbe();
  if (!avail.ok) {
    return avail;
  }
  try {
    const sigBuf = await crypto.subtle.sign(MLDSA65_ALGO, privateKey, toOwnedBuffer(message));
    const sig = new Uint8Array(sigBuf);
    if (sig.byteLength !== MLDSA65_SIG_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `Unexpected ML-DSA-65 signature length ${sig.byteLength}`,
      });
    }
    return ok(sig);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "CRYPTO_ERROR",
      message: `ML-DSA-65 sign failed: ${detail}`,
    });
  }
}
