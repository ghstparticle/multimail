/**
 * Pure, runtime-portable `did:webvh` v1.0 service identity bootstrapper for MultiMail v2.
 *
 * Uses `@noble/post-quantum/ml-dsa.js` (strictly in `scripts/`, NEVER in `src/`) to
 * derive the FIPS 204 ML-DSA-65 public key from a fresh 32-byte seed so the CLI runs
 * cleanly under Bun while remaining bit-identical to `workerd`'s native WebCrypto
 * `importMlDsa65KeyPairFromSeed` (verified by `test/proof/service-did-bootstrap.test.ts`).
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { constantTimeEqual, hexEncodeLower } from "../src/proof/bytes.ts";
import { computeMlDsa65Kid, encodeMlDsa65Multikey } from "../src/proof/kid.ts";
import { MLDSA65_SEED_BYTES } from "../src/proof/mldsa.ts";
import {
  computeJcsEntryHash,
  computeNextKeyHash,
  generateWebvhUpdateKey,
  parseWebvhDid,
  SCID_PLACEHOLDER,
  signEddsaJcs2022Proof,
  verifyDidWebvhLog,
  WEBVH_METHOD_V1,
  webvhDidToHttpsLogUrl,
  type JsonObject,
} from "../src/proof/webvh.ts";
import type { Kid } from "../src/shared/brand.ts";
import { err, ok, type Result } from "../src/shared/result.ts";

const APPROVAL_HMAC_SECRET_BYTES = 32;

export interface ServiceDidBootstrapOptions {
  readonly host: string;
  readonly slug: string;
  readonly versionTime?: string | undefined;
  readonly nowUnixSecs?: number | undefined;
  readonly seedOverride?: Uint8Array | undefined;
  readonly approvalHmacSecretOverride?: Uint8Array | undefined;
}

export interface NextUpdateKeyRecord {
  readonly did: string;
  readonly versionId: string;
  readonly inceptionUpdateKeyMultikey: string;
  readonly nextUpdateKey: {
    readonly multikey: string;
    readonly nextKeyHash: string;
    readonly privateJwk: JsonWebKey;
  };
  readonly note: string;
}

export interface ServiceDidBootstrapBundle {
  readonly serviceDid: string;
  readonly scid: string;
  readonly versionId: string;
  readonly kid: Kid;
  readonly logUrl: string;
  readonly didJsonl: string;
  readonly mlDsa65PublicKeyMultibase: string;
  readonly rawMlDsa65PublicKey: Uint8Array;
  readonly serviceMldsaSeedHex: string;
  readonly approvalHmacSecretHex: string;
  readonly webvhUpdateKeyRecord: NextUpdateKeyRecord;
}

export interface ServiceDidBootstrapError {
  readonly code:
    | "INVALID_HOST"
    | "INVALID_SLUG"
    | "INVALID_SEED"
    | "KEYGEN_FAILED"
    | "SELF_VERIFY_FAILED";
  readonly message: string;
}

function normalizeHost(rawHost: string): Result<string, ServiceDidBootstrapError> {
  const trimmed = rawHost.trim().toLowerCase();
  if (
    trimmed.length === 0 ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("..") ||
    /\s/.test(trimmed)
  ) {
    return err({
      code: "INVALID_HOST",
      message: `invalid did:webvh host '${rawHost}'`,
    });
  }
  const encoded = trimmed.replace(/:/g, "%3A");
  return ok(encoded);
}

function normalizeSlugSegments(rawSlug: string): Result<readonly string[], ServiceDidBootstrapError> {
  const trimmed = rawSlug.trim().replace(/^\/+|\/+$/g, "");
  if (trimmed.length === 0) {
    return err({
      code: "INVALID_SLUG",
      message: "slug must not be empty",
    });
  }
  const parts = trimmed.split(/[/:]/);
  const segments: string[] = [];
  for (const seg of parts) {
    if (
      seg.length === 0 ||
      seg === "." ||
      seg === ".." ||
      seg.includes("\\") ||
      seg.includes("?") ||
      seg.includes("#") ||
      !/^[a-zA-Z0-9._-]+$/.test(seg)
    ) {
      return err({
        code: "INVALID_SLUG",
        message: `invalid slug segment '${seg}' in '${rawSlug}'`,
      });
    }
    segments.push(seg);
  }
  return ok(segments);
}

function formatUtcIsoSeconds(unixSecs: number): string {
  return new Date(unixSecs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

/**
 * Generate a fresh MultiMail v2 service `did:webvh` v1.0 inception log,
 * 32-byte ML-DSA-65 signing seed, 32-byte approval HMAC secret, and pre-rotated
 * single-use Ed25519 update keypair, then self-verify the inception log with
 * `verifyDidWebvhLog` before returning.
 */
export async function generateServiceDidBootstrap(
  options: ServiceDidBootstrapOptions,
): Promise<Result<ServiceDidBootstrapBundle, ServiceDidBootstrapError>> {
  const hostRes = normalizeHost(options.host);
  if (!hostRes.ok) {
    return hostRes;
  }
  const slugRes = normalizeSlugSegments(options.slug);
  if (!slugRes.ok) {
    return slugRes;
  }

  let seed: Uint8Array;
  if (options.seedOverride !== undefined) {
    if (options.seedOverride.byteLength !== MLDSA65_SEED_BYTES) {
      return err({
        code: "INVALID_SEED",
        message: `ML-DSA-65 seed must be exactly ${MLDSA65_SEED_BYTES} bytes, got ${options.seedOverride.byteLength}`,
      });
    }
    seed = new Uint8Array(options.seedOverride);
  } else {
    seed = randomBytes(MLDSA65_SEED_BYTES);
  }

  let approvalSecret: Uint8Array;
  if (options.approvalHmacSecretOverride !== undefined) {
    if (options.approvalHmacSecretOverride.byteLength < APPROVAL_HMAC_SECRET_BYTES) {
      return err({
        code: "INVALID_SEED",
        message: `approval HMAC secret must be at least ${APPROVAL_HMAC_SECRET_BYTES} bytes`,
      });
    }
    approvalSecret = new Uint8Array(options.approvalHmacSecretOverride);
  } else {
    approvalSecret = randomBytes(APPROVAL_HMAC_SECRET_BYTES);
  }

  const nobleKeys = ml_dsa65.keygen(seed);
  const rawMlDsa65PublicKey = new Uint8Array(nobleKeys.publicKey);
  const mlDsaMultikeyRes = encodeMlDsa65Multikey(rawMlDsa65PublicKey);
  if (!mlDsaMultikeyRes.ok) {
    return err({ code: "KEYGEN_FAILED", message: mlDsaMultikeyRes.error.message });
  }
  const kidRes = await computeMlDsa65Kid(rawMlDsa65PublicKey);
  if (!kidRes.ok) {
    return err({ code: "KEYGEN_FAILED", message: kidRes.error.message });
  }

  const updateKey1Res = await generateWebvhUpdateKey();
  if (!updateKey1Res.ok) {
    return err({ code: "KEYGEN_FAILED", message: updateKey1Res.error.message });
  }
  const nextUpdateKeyRes = await generateWebvhUpdateKey();
  if (!nextUpdateKeyRes.ok) {
    return err({ code: "KEYGEN_FAILED", message: nextUpdateKeyRes.error.message });
  }

  const exportedNextJwk = await crypto.subtle.exportKey("jwk", nextUpdateKeyRes.value.privateKey);
  if (exportedNextJwk instanceof ArrayBuffer) {
    return err({
      code: "KEYGEN_FAILED",
      message: "Ed25519 exportKey('jwk') unexpectedly returned ArrayBuffer",
    });
  }

  const nowUnixSecs = options.nowUnixSecs ?? Math.floor(Date.now() / 1000);
  const versionTime = options.versionTime ?? formatUtcIsoSeconds(nowUnixSecs);
  const hostAndPath = `${hostRes.value}:${slugRes.value.join(":")}`;
  const nextKeyHash = await computeNextKeyHash(nextUpdateKeyRes.value.multikey);
  const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:${hostAndPath}`;

  const stateTemplate = (did: string): JsonObject => ({
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [
      {
        id: `${did}#pq-1`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: mlDsaMultikeyRes.value,
      },
    ],
    assertionMethod: ["#pq-1"],
  });

  const prelimEntry: JsonObject = {
    versionId: SCID_PLACEHOLDER,
    versionTime,
    parameters: {
      method: WEBVH_METHOD_V1,
      scid: SCID_PLACEHOLDER,
      updateKeys: [updateKey1Res.value.multikey],
      nextKeyHashes: [nextKeyHash],
      portable: false,
    },
    state: stateTemplate(placeholderDid),
  };

  const scid = await computeJcsEntryHash(prelimEntry);
  const serviceDid = `did:webvh:${scid}:${hostAndPath}`;

  const resolvedParams: JsonObject = {
    method: WEBVH_METHOD_V1,
    scid,
    updateKeys: [updateKey1Res.value.multikey],
    nextKeyHashes: [nextKeyHash],
    portable: false,
  };
  const resolvedState = stateTemplate(serviceDid);

  const entryHash = await computeJcsEntryHash({
    versionId: scid,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  });
  const versionId = `1-${entryHash}`;

  const docForSign: JsonObject = {
    versionId,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  };
  const proof = await signEddsaJcs2022Proof(updateKey1Res.value, docForSign, versionTime);
  const fullEntry: JsonObject = { ...docForSign, proof: [proof] };
  const didJsonl = `${JSON.stringify(fullEntry)}\n`;

  // Mandatory self-verification against the production `did:webvh` v1.0 verifier.
  const verifyRes = await verifyDidWebvhLog(serviceDid, didJsonl, nowUnixSecs);
  if (!verifyRes.ok) {
    return err({
      code: "SELF_VERIFY_FAILED",
      message: `generated did.jsonl failed verifyDidWebvhLog (${verifyRes.error.code}): ${verifyRes.error.message}`,
    });
  }
  if (verifyRes.value.deactivated) {
    return err({
      code: "SELF_VERIFY_FAILED",
      message: "generated inception did.jsonl unexpectedly verified as deactivated",
    });
  }
  const verifiedKey = verifyRes.value.currentMlDsa65Keys[0];
  if (
    verifyRes.value.currentMlDsa65Keys.length !== 1 ||
    verifiedKey === undefined ||
    !constantTimeEqual(verifiedKey, rawMlDsa65PublicKey)
  ) {
    return err({
      code: "SELF_VERIFY_FAILED",
      message: "verified did.jsonl assertionMethod ML-DSA-65 key does not match generated seed",
    });
  }

  const parsedDid = parseWebvhDid(serviceDid);
  if (!parsedDid.ok) {
    return err({ code: "SELF_VERIFY_FAILED", message: parsedDid.error.message });
  }

  return ok({
    serviceDid,
    scid,
    versionId,
    kid: kidRes.value,
    logUrl: webvhDidToHttpsLogUrl(parsedDid.value),
    didJsonl,
    mlDsa65PublicKeyMultibase: mlDsaMultikeyRes.value,
    rawMlDsa65PublicKey,
    serviceMldsaSeedHex: hexEncodeLower(seed),
    approvalHmacSecretHex: hexEncodeLower(approvalSecret),
    webvhUpdateKeyRecord: {
      did: serviceDid,
      versionId,
      inceptionUpdateKeyMultikey: updateKey1Res.value.multikey,
      nextUpdateKey: {
        multikey: nextUpdateKeyRes.value.multikey,
        nextKeyHash,
        privateJwk: exportedNextJwk,
      },
      note: "Single-use pre-rotated Ed25519 update key for entry 2 rotation or deactivation. Keep offline with 0600 permissions.",
    },
  });
}
