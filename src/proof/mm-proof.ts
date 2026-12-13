/**
 * MultiMail v2 `X-MM-Proof` v4 manifest parser, chunk reassembler, budget
 * accountant, round-trip encoder, and fail-closed verifier.
 *
 * Typestate guarantee:
 * `VerifiedProof` can ONLY be minted inside this module via the one-shot sealer
 * claimed from `src/shared/brand.ts` at module init.
 */

import {
  parseAddrSpec,
  parseHex32,
  type AddrSpec,
  type Hex32,
  type Kid,
  type VerifiedProof,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import { claimVerifiedProofSealer } from "../shared/sealer.ts";
import {
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  constantTimeEqual,
  hexEncodeLower,
  sha256,
  utf8ByteLength,
} from "./bytes.ts";
import {
  computeMessageHashV4,
  normalizeEmailAddrSpec,
  trimSpHtab,
  type EmailMessageHeadersV4,
} from "./canon.ts";
import {
  cborArray,
  cborBytes,
  cborInt,
  cborMap,
  cborText,
  decodeCbor,
  encodeCbor,
  type CborValue,
} from "./cbor.ts";
import {
  measureCoseSign1MlDsa65Bytes,
  parseCoseSign1,
  signCoseSign1MlDsa65,
  TYP_LAYR0_MM_SERVICE,
  verifyCoseSign1MlDsa65,
} from "./cose.ts";
import {
  CLOCK_SKEW_SECS,
  DEFAULT_EMAIL_DELEGATION_TTL_SECS,
  isCapabilitySubsetOf,
  verifyDelegationChainV2,
} from "./delegation.ts";
import {
  computeSha256Multihash,
  kidBytesToBrand,
  kidMatchesMlDsa65PublicKey,
  validateKidBytes,
} from "./kid.ts";
import { MLDSA65_PK_RAW_BYTES } from "./mldsa.ts";
import { type DidResolver } from "./webvh.ts";

export const MM_PROOF_VERSION_V4 = 4;
/** Maximum per-chunk base64url width accepted on decode (matches `layr0-core` vectors). */
export const MM_PROOF_CHUNK_MAX_CHARS = 1_900;
/**
 * Outbound per-chunk base64url width emitted by `encodeMmProofHeadersV4`.
 * Cloudflare Email Service structured `send()` emits custom headers on a single
 * unfolded physical line, so `len("X-MM-Proof-16: ") + 980 = 995 <= 998` octets
 * satisfies RFC 5322 §2.1.1 without folding.
 */
export const MM_PROOF_ENCODE_CHUNK_CHARS = 980;
export const CF_MAX_HEADER_VALUE_BYTES = 2_048;
export const CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES = 16_384;
export const MAX_MM_BUNDLE_RAW_BYTES = 16_384;
export const MAX_MM_CHUNK_COUNT = 16;
export const DEFAULT_MM_REQUIRED_CMD = "/email/send";

const sealVerifiedProof = claimVerifiedProofSealer();

export interface OrderedHeader {
  readonly name: string;
  readonly value: string;
}

export interface TrustedServiceSet {
  readonly trustedServiceDids: ReadonlySet<string>;
  readonly trustedDelegationRoots: ReadonlySet<string>;
  /**
   * Dedicated set of trusted human-owner root `did:webvh` identifiers used
   * exclusively for `layr0-delegation-v1` / `layr0-approval-v1` verification.
   * Omitted or empty fails closed (NEVER falls back to `trustedDelegationRoots`).
   */
  readonly trustedOwnerRoots?: ReadonlySet<string> | undefined;
}

export interface MmProofManifestV4 {
  readonly version: typeof MM_PROOF_VERSION_V4;
  readonly chunkCount: number;
  readonly includesPk: boolean;
  readonly bundleSha256: Uint8Array;
  readonly svcDid: string;
  readonly agentDid: string;
}

export interface ServiceClaimPayload {
  readonly iss: string;
  readonly agent: string;
  readonly from: string;
  readonly msg: Uint8Array;
  readonly dlgHash: Uint8Array;
  readonly iat: number;
  readonly exp: number;
}

export interface EncodedMmProof {
  readonly headers: readonly OrderedHeader[];
  readonly includesPk: boolean;
  readonly rawBundleBytes: number;
  readonly proofHeadersBytes: number;
  readonly totalCustomHeadersBytes: number;
}

export type ProofError = {
  readonly code:
    | "MISSING_MANIFEST"
    | "DUPLICATE_MANIFEST"
    | "MALFORMED_MANIFEST"
    | "UNSUPPORTED_VERSION"
    | "MISSING_CHUNK"
    | "DUPLICATE_CHUNK"
    | "EXTRA_CHUNK"
    | "CHUNK_TOO_LARGE"
    | "HEADER_BUDGET_EXCEEDED"
    | "INVALID_BASE64"
    | "BUNDLE_HASH_MISMATCH"
    | "MALFORMED_BUNDLE"
    | "MALFORMED_EMAIL_HEADERS"
    | "MISSING_MSG_ID_HEADER"
    | "DUPLICATE_MSG_ID_HEADER"
    | "MSG_ID_HEADER_MISMATCH"
    | "UNTRUSTED_SERVICE"
    | "DID_RESOLUTION_FAILED"
    | "DID_DEACTIVATED"
    | "SERVICE_CLAIM_INVALID"
    | "SERVICE_CLAIM_TIME_INVALID"
    | "MANIFEST_CLAIM_MISMATCH"
    | "MESSAGE_HASH_MISMATCH"
    | "DELEGATION_HASH_MISMATCH"
    | "AGENT_KEY_MISMATCH"
    | "DELEGATION_INVALID"
    | "DELEGATION_ISSUER_MISMATCH"
    | "INSUFFICIENT_CAPABILITY"
    | "FROM_MISMATCH";
  readonly message: string;
  /** Typed expiry discriminator set when verification failed due to claim or delegation expiration. */
  readonly expired?: boolean | undefined;
};

/**
 * Measure total custom header UTF-8 bytes using Cloudflare Email Service's formula:
 * `sum(utf8Len(name) + 2 + utf8Len(value) + 2)` (accounting for `": "` and `"\r\n"`).
 */
export function measureCustomHeadersBytes(headers: readonly OrderedHeader[]): number {
  let total = 0;
  for (const h of headers) {
    total += utf8ByteLength(h.name) + 2 + utf8ByteLength(h.value) + 2;
  }
  return total;
}

export function serializeManifestV4(manifest: MmProofManifestV4): string {
  const pkFlag = manifest.includesPk ? 1 : 0;
  return (
    `v=${manifest.version}; ` +
    `n=${manifest.chunkCount}; ` +
    `pk=${pkFlag}; ` +
    `h=${base64UrlEncodeNoPad(manifest.bundleSha256)}; ` +
    `svc=${manifest.svcDid}; ` +
    `agent=${manifest.agentDid}`
  );
}

/**
 * Parse an `X-MM-Proof` v4 manifest header value strictly (`v=4`, mandatory `pk=0|1`,
 * no duplicate keys, no unknown keys, `1 <= n <= 16`).
 */
export function parseManifestV4(raw: string): Result<MmProofManifestV4, ProofError> {
  let version: number | undefined;
  let chunkCount: number | undefined;
  let includesPk: boolean | undefined;
  let bundleSha256: Uint8Array | undefined;
  let svcDid: string | undefined;
  let agentDid: string | undefined;
  const seenKeys = new Set<string>();

  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      return err({
        code: "MALFORMED_MANIFEST",
        message: `malformed manifest pair '${trimmed}'`,
      });
    }
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (seenKeys.has(k)) {
      return err({
        code: "MALFORMED_MANIFEST",
        message: `duplicate manifest key '${k}'`,
      });
    }
    seenKeys.add(k);

    switch (k) {
      case "v": {
        if (!/^\d+$/.test(v)) {
          return err({ code: "MALFORMED_MANIFEST", message: `invalid v '${v}'` });
        }
        version = Number(v);
        break;
      }
      case "n": {
        if (!/^[1-9]\d*$/.test(v)) {
          return err({ code: "MALFORMED_MANIFEST", message: `invalid n '${v}'` });
        }
        chunkCount = Number(v);
        break;
      }
      case "pk": {
        if (v === "1") {
          includesPk = true;
        } else if (v === "0") {
          includesPk = false;
        } else {
          return err({ code: "MALFORMED_MANIFEST", message: `invalid pk flag '${v}'` });
        }
        break;
      }
      case "h": {
        const decoded = base64UrlDecodeNoPad(v);
        if (!decoded.ok || decoded.value.byteLength !== 32) {
          return err({
            code: "MALFORMED_MANIFEST",
            message: "manifest h must be valid base64url encoding of 32 bytes",
          });
        }
        bundleSha256 = decoded.value;
        break;
      }
      case "svc": {
        if (v.length === 0) {
          return err({ code: "MALFORMED_MANIFEST", message: "empty svc DID" });
        }
        svcDid = v;
        break;
      }
      case "agent": {
        if (v.length === 0) {
          return err({ code: "MALFORMED_MANIFEST", message: "empty agent DID" });
        }
        agentDid = v;
        break;
      }
      default:
        return err({
          code: "MALFORMED_MANIFEST",
          message: `unknown manifest key '${k}'`,
        });
    }
  }

  if (version === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: "manifest missing v" });
  }
  if (version !== MM_PROOF_VERSION_V4) {
    return err({
      code: "UNSUPPORTED_VERSION",
      message: `unsupported X-MM-Proof version ${version} (expected v=4)`,
    });
  }
  if (chunkCount === undefined || chunkCount < 1 || chunkCount > MAX_MM_CHUNK_COUNT) {
    return err({
      code: "MALFORMED_MANIFEST",
      message: `invalid manifest chunk count n=${String(chunkCount)}`,
    });
  }
  if (includesPk === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: "manifest missing mandatory pk flag" });
  }
  if (bundleSha256 === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: "manifest missing h" });
  }
  if (svcDid === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: "manifest missing svc" });
  }
  if (agentDid === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: "manifest missing agent" });
  }

  return ok({
    version: MM_PROOF_VERSION_V4,
    chunkCount,
    includesPk,
    bundleSha256,
    svcDid,
    agentDid,
  });
}

// ---------------------------------------------------------------------------
// Service Claim CBOR codec (`deny_unknown_fields`)
// ---------------------------------------------------------------------------

export function encodeServiceClaimCbor(claim: ServiceClaimPayload): Result<Uint8Array, ProofError> {
  if (claim.msg.byteLength !== 32) {
    return err({ code: "SERVICE_CLAIM_INVALID", message: "service claim msg must be 32 bytes" });
  }
  const validDlgHash = validateKidBytes(claim.dlgHash);
  if (!validDlgHash.ok) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: "service claim dlg_hash must be a 34-byte sha2-256 multihash",
    });
  }
  // Preserve Rust `ciborium`/serde struct declaration order (`iss, agent, from, msg,
  // dlg_hash, iat, exp`) for byte-identical compatibility with layr0-v0.1.0 & PR #80.
  return ok(
    encodeCbor(
      cborMap([
        [cborText("iss"), cborText(claim.iss)],
        [cborText("agent"), cborText(claim.agent)],
        [cborText("from"), cborText(claim.from)],
        [cborText("msg"), cborBytes(claim.msg)],
        [cborText("dlg_hash"), cborBytes(validDlgHash.value)],
        [cborText("iat"), cborInt(claim.iat)],
        [cborText("exp"), cborInt(claim.exp)],
      ]),
      { preserveMapOrder: true },
    ),
  );
}

export function decodeServiceClaimCbor(
  bytes: Uint8Array,
): Result<ServiceClaimPayload, ProofError> {
  // Rust `ciborium`/serde encodes `ServiceClaimPayload` in struct declaration order
  // rather than RFC 8949 §4.2.1 length-first order. Pass `canonicalMapKeys: false`
  // here (keeping duplicate-key, non-minimal-int, indefinite-length, unknown-field,
  // and trailing-byte rejection strict) to stay byte-compatible with layr0-v0.1.0 & PR #80.
  const decoded = decodeCbor(bytes, {
    maxBytes: MAX_MM_BUNDLE_RAW_BYTES,
    canonicalMapKeys: false,
  });
  if (!decoded.ok) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: `service claim CBOR decode failed: ${decoded.error.message}`,
    });
  }
  if (decoded.value.kind !== "map") {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: "service claim payload must be a CBOR map",
    });
  }

  let iss: string | undefined;
  let agent: string | undefined;
  let from: string | undefined;
  let msg: Uint8Array | undefined;
  let dlgHash: Uint8Array | undefined;
  let iat: number | undefined;
  let exp: number | undefined;

  for (const [k, v] of decoded.value.entries) {
    if (k.kind !== "text") {
      return err({
        code: "SERVICE_CLAIM_INVALID",
        message: "service claim keys must be text strings",
      });
    }
    switch (k.value) {
      case "iss":
        if (v.kind !== "text") {
          return err({ code: "SERVICE_CLAIM_INVALID", message: "service claim iss must be text" });
        }
        iss = v.value;
        break;
      case "agent":
        if (v.kind !== "text") {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim agent must be text",
          });
        }
        agent = v.value;
        break;
      case "from":
        if (v.kind !== "text") {
          return err({ code: "SERVICE_CLAIM_INVALID", message: "service claim from must be text" });
        }
        from = v.value;
        break;
      case "msg":
        if (v.kind !== "bytes" || v.value.byteLength !== 32) {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim msg must be 32-byte bstr",
          });
        }
        msg = v.value;
        break;
      case "dlg_hash": {
        if (v.kind !== "bytes") {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim dlg_hash must be bstr",
          });
        }
        const valid = validateKidBytes(v.value);
        if (!valid.ok) {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim dlg_hash must be 34-byte sha2-256 multihash",
          });
        }
        dlgHash = valid.value;
        break;
      }
      case "iat":
        if (v.kind !== "int" || v.value < 0) {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim iat must be non-negative integer",
          });
        }
        iat = v.value;
        break;
      case "exp":
        if (v.kind !== "int" || v.value < 0) {
          return err({
            code: "SERVICE_CLAIM_INVALID",
            message: "service claim exp must be non-negative integer",
          });
        }
        exp = v.value;
        break;
      default:
        return err({
          code: "SERVICE_CLAIM_INVALID",
          message: `unknown service claim field '${k.value}' (fail-closed)`,
        });
    }
  }

  if (
    iss === undefined ||
    agent === undefined ||
    from === undefined ||
    msg === undefined ||
    dlgHash === undefined ||
    iat === undefined ||
    exp === undefined
  ) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: "service claim missing required field",
    });
  }

  return ok({ iss, agent, from, msg, dlgHash, iat, exp });
}

export async function signServiceClaimMlDsa65(
  claim: ServiceClaimPayload,
  privateKey: CryptoKey,
  publicKeyRaw: Uint8Array,
): Promise<Result<Uint8Array, ProofError>> {
  const encoded = encodeServiceClaimCbor(claim);
  if (!encoded.ok) {
    return encoded;
  }
  const signed = await signCoseSign1MlDsa65(
    privateKey,
    publicKeyRaw,
    TYP_LAYR0_MM_SERVICE,
    encoded.value,
  );
  if (!signed.ok) {
    return err({ code: "SERVICE_CLAIM_INVALID", message: signed.error.message });
  }
  return ok(signed.value);
}

/**
 * Exact byte length of the `COSE_Sign1` that `signServiceClaimMlDsa65(claim, ·, publicKeyRaw)`
 * produces, computed without signing (see `measureCoseSign1MlDsa65Bytes`).
 */
export async function measureServiceClaimCoseBytes(
  claim: ServiceClaimPayload,
  publicKeyRaw: Uint8Array,
): Promise<Result<number, ProofError>> {
  const encoded = encodeServiceClaimCbor(claim);
  if (!encoded.ok) {
    return encoded;
  }
  const measured = await measureCoseSign1MlDsa65Bytes(
    publicKeyRaw,
    TYP_LAYR0_MM_SERVICE,
    encoded.value,
  );
  if (!measured.ok) {
    return err({ code: "SERVICE_CLAIM_INVALID", message: measured.error.message });
  }
  return ok(measured.value);
}

// ---------------------------------------------------------------------------
// Chunk reassembly (`{1..n}` exactness, budget & constant-time hash check)
// ---------------------------------------------------------------------------

export interface ReassembledBundle {
  readonly manifest: MmProofManifestV4;
  readonly rawBundle: Uint8Array;
  readonly proofHeadersBytes: number;
}

/**
 * Extract, validate, and reassemble `X-MM-Proof` + `X-MM-Proof-1..n` headers.
 * Verifies constant-time `SHA-256(bundle) == manifest.h` BEFORE returning raw CBOR bytes.
 */
export async function reassembleMmProofChunks(
  rawHeaders: readonly OrderedHeader[],
): Promise<Result<ReassembledBundle, ProofError>> {
  let manifestRaw: string | undefined;
  const chunksByIndex = new Map<number, string>();
  const proofHeaders: OrderedHeader[] = [];

  for (const h of rawHeaders) {
    const lowerName = h.name.toLowerCase();
    if (lowerName === "x-mm-proof") {
      if (manifestRaw !== undefined) {
        return err({
          code: "DUPLICATE_MANIFEST",
          message: "duplicate X-MM-Proof manifest header",
        });
      }
      const valueBytes = utf8ByteLength(h.value);
      if (valueBytes > CF_MAX_HEADER_VALUE_BYTES) {
        return err({
          code: "CHUNK_TOO_LARGE",
          message: `header '${h.name}' UTF-8 length ${valueBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} bytes`,
        });
      }
      manifestRaw = h.value;
      proofHeaders.push(h);
    } else if (lowerName.startsWith("x-mm-proof-")) {
      const valueBytes = utf8ByteLength(h.value);
      if (valueBytes > CF_MAX_HEADER_VALUE_BYTES) {
        return err({
          code: "CHUNK_TOO_LARGE",
          message: `header '${h.name}' UTF-8 length ${valueBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} bytes`,
        });
      }
      const suffix = h.name.slice("X-MM-Proof-".length);
      if (!/^[1-9]\d*$/.test(suffix)) {
        return err({
          code: "EXTRA_CHUNK",
          message: `invalid or zero/leading-zero proof chunk header '${h.name}'`,
        });
      }
      const idx = Number(suffix);
      if (chunksByIndex.has(idx)) {
        return err({
          code: "DUPLICATE_CHUNK",
          message: `duplicate proof chunk header X-MM-Proof-${idx}`,
        });
      }
      // Strict RFC 5322 §2.2.3 folding whitespace strip: remove ONLY `\r\n` immediately
      // followed by SP/HTAB, then strip SP/HTAB. Any bare `\r`, bare `\n`, or `\r\n` not
      // followed by WSP remains in place and fails closed in base64UrlDecodeNoPad.
      const unfolded = h.value.replace(/\r\n(?=[ \t])/g, "").replace(/[ \t]/g, "");
      chunksByIndex.set(idx, unfolded);
      proofHeaders.push(h);
    }
  }

  if (manifestRaw === undefined) {
    return err({ code: "MISSING_MANIFEST", message: "missing X-MM-Proof manifest header" });
  }

  const proofHeadersBytes = measureCustomHeadersBytes(proofHeaders);
  if (proofHeadersBytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES) {
    return err({
      code: "HEADER_BUDGET_EXCEEDED",
      message: `X-MM-Proof headers total ${proofHeadersBytes} bytes exceeds ${CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES}-byte Cloudflare budget`,
    });
  }

  const manifestRes = parseManifestV4(manifestRaw);
  if (!manifestRes.ok) {
    return manifestRes;
  }
  const manifest = manifestRes.value;

  for (const idx of chunksByIndex.keys()) {
    if (idx > manifest.chunkCount) {
      return err({
        code: "EXTRA_CHUNK",
        message: `unexpected proof chunk X-MM-Proof-${idx} (n=${manifest.chunkCount})`,
      });
    }
  }

  let b64Reassembled = "";
  for (let idx = 1; idx <= manifest.chunkCount; idx += 1) {
    const part = chunksByIndex.get(idx);
    if (part === undefined) {
      return err({
        code: "MISSING_CHUNK",
        message: `missing proof chunk X-MM-Proof-${idx}`,
      });
    }
    b64Reassembled += part;
  }

  const rawBundleRes = base64UrlDecodeNoPad(b64Reassembled);
  if (!rawBundleRes.ok) {
    return err({
      code: "INVALID_BASE64",
      message: `invalid base64url in reassembled proof bundle: ${rawBundleRes.error}`,
    });
  }
  const rawBundle = rawBundleRes.value;
  if (rawBundle.byteLength > MAX_MM_BUNDLE_RAW_BYTES) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `decoded bundle length ${rawBundle.byteLength} exceeds ${MAX_MM_BUNDLE_RAW_BYTES}-byte limit`,
    });
  }

  // Constant-time SHA-256(bundle) == manifest.h BEFORE any CBOR decode!
  const actualHash = await sha256(rawBundle);
  if (!constantTimeEqual(actualHash, manifest.bundleSha256)) {
    return err({
      code: "BUNDLE_HASH_MISMATCH",
      message: "reassembled bundle SHA-256 does not match manifest h=",
    });
  }

  return ok({ manifest, rawBundle, proofHeadersBytes });
}

// ---------------------------------------------------------------------------
// Round-trip `X-MM-Proof` v4 Header Encoder
// ---------------------------------------------------------------------------

async function encodeBundleVariantV4(
  svcDid: string,
  agentDid: string,
  serviceCose: Uint8Array,
  delegationCose: Uint8Array,
  agentPkRaw: Uint8Array | undefined,
  otherCustomHeadersBytes: number,
): Promise<Result<EncodedMmProof, ProofError>> {
  const elements: CborValue[] = [cborBytes(serviceCose), cborBytes(delegationCose)];
  let includesPk = false;
  if (agentPkRaw !== undefined) {
    if (agentPkRaw.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "MALFORMED_BUNDLE",
        message: `agentPkRaw must be ${MLDSA65_PK_RAW_BYTES} bytes`,
      });
    }
    elements.push(cborBytes(agentPkRaw));
    includesPk = true;
  }

  const rawBundle = encodeCbor(cborArray(elements));
  if (rawBundle.byteLength > MAX_MM_BUNDLE_RAW_BYTES) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `encoded bundle length ${rawBundle.byteLength} exceeds ${MAX_MM_BUNDLE_RAW_BYTES} bytes`,
    });
  }
  const bundleSha256 = await sha256(rawBundle);
  const b64 = base64UrlEncodeNoPad(rawBundle);

  const chunks: string[] = [];
  for (let offset = 0; offset < b64.length; offset += MM_PROOF_ENCODE_CHUNK_CHARS) {
    chunks.push(b64.slice(offset, offset + MM_PROOF_ENCODE_CHUNK_CHARS));
  }
  if (chunks.length === 0 || chunks.length > MAX_MM_CHUNK_COUNT) {
    return err({
      code: "HEADER_BUDGET_EXCEEDED",
      message: `chunk count ${chunks.length} out of bounds 1..${MAX_MM_CHUNK_COUNT}`,
    });
  }

  const manifest: MmProofManifestV4 = {
    version: MM_PROOF_VERSION_V4,
    chunkCount: chunks.length,
    includesPk,
    bundleSha256,
    svcDid,
    agentDid,
  };
  const manifestVal = serializeManifestV4(manifest);
  const manifestBytes = utf8ByteLength(manifestVal);
  if (manifestBytes > CF_MAX_HEADER_VALUE_BYTES) {
    return err({
      code: "CHUNK_TOO_LARGE",
      message: `X-MM-Proof manifest UTF-8 length ${manifestBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} bytes`,
    });
  }

  const headers: OrderedHeader[] = [{ name: "X-MM-Proof", value: manifestVal }];
  for (let i = 0; i < chunks.length; i += 1) {
    const chunk = chunks[i];
    if (chunk !== undefined) {
      headers.push({ name: `X-MM-Proof-${i + 1}`, value: chunk });
    }
  }

  const proofHeadersBytes = measureCustomHeadersBytes(headers);
  const totalCustomHeadersBytes = otherCustomHeadersBytes + proofHeadersBytes;

  return ok({
    headers,
    includesPk,
    rawBundleBytes: rawBundle.byteLength,
    proofHeadersBytes,
    totalCustomHeadersBytes,
  });
}

/**
 * Encode `[service_cose, delegation_cose, agent_pk?]` into `X-MM-Proof` v4 headers.
 * Includes `agent_pk` (`pk=1`) by default; automatically drops `agent_pk` (`pk=0`)
 * if `otherCustomHeadersBytes + proofHeadersBytes > 16,384` and NEVER truncates a signature.
 */
export async function encodeMmProofHeadersV4(
  svcDid: string,
  agentDid: string,
  serviceCose: Uint8Array,
  delegationCose: Uint8Array,
  agentPkRaw?: Uint8Array,
  otherCustomHeadersBytes = 0,
): Promise<Result<EncodedMmProof, ProofError>> {
  if (agentPkRaw !== undefined) {
    const withPk = await encodeBundleVariantV4(
      svcDid,
      agentDid,
      serviceCose,
      delegationCose,
      agentPkRaw,
      otherCustomHeadersBytes,
    );
    if (!withPk.ok) {
      if (withPk.error.code !== "HEADER_BUDGET_EXCEEDED") {
        return withPk;
      }
    } else if (withPk.value.totalCustomHeadersBytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES) {
      return withPk;
    }
  }

  const withoutPk = await encodeBundleVariantV4(
    svcDid,
    agentDid,
    serviceCose,
    delegationCose,
    undefined,
    otherCustomHeadersBytes,
  );
  if (!withoutPk.ok) {
    return withoutPk;
  }
  if (withoutPk.value.totalCustomHeadersBytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES) {
    return err({
      code: "HEADER_BUDGET_EXCEEDED",
      message: `custom headers total ${withoutPk.value.totalCustomHeadersBytes} bytes exceeds ${CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES}-byte Cloudflare cap`,
    });
  }
  return withoutPk;
}

// ---------------------------------------------------------------------------
// Full `X-MM-Proof` v4 Verifier -> Typestate `VerifiedProof`
// ---------------------------------------------------------------------------

export interface VerifyMmProofOptions {
  readonly requiredCmd?: string | undefined;
  readonly parentStore?: ReadonlyMap<string, Uint8Array> | undefined;
}

/**
 * Inbound email metadata accepted by `verifyMmProof`.
 * When `iat` is omitted (typical on inbound raw `.eml` verification, where `iat`
 * lives inside the ML-DSA-65-signed service claim per X-MM-Proof v4 §5.6), the
 * verified `serviceClaim.iat` is bound into `layr0-mm-msg-v2`. When `iat` is
 * supplied explicitly, it must equal `serviceClaim.iat`.
 */
export interface VerifyMmProofEmailInput {
  readonly mmMsgId: string;
  readonly from: string;
  readonly to: readonly string[];
  readonly cc: readonly string[];
  readonly subject: string;
  readonly iat?: number | undefined;
  readonly bodySha256: Uint8Array;
}

/**
 * Verify all `X-MM-Proof` v4 headers against canonical email metadata, trusted
 * service DIDs, and `did:webvh` resolution.
 *
 * This is the ONLY function capable of minting a `VerifiedProof` brand token.
 */
export async function verifyMmProof(
  rawHeaders: readonly OrderedHeader[],
  email: EmailMessageHeadersV4 | VerifyMmProofEmailInput,
  svc: TrustedServiceSet,
  resolver: DidResolver,
  nowUnixSecs: number,
  options?: VerifyMmProofOptions,
): Promise<Result<VerifiedProof, ProofError>> {
  const requiredCmd = options?.requiredCmd ?? DEFAULT_MM_REQUIRED_CMD;
  const parentStore = options?.parentStore ?? new Map<string, Uint8Array>();

  // 0. Require EXACTLY ONE `X-MM-Msg-Id` header matching `email.mmMsgId` (P2-1 / PR #80).
  let seenMsgIdHeader: string | undefined;
  for (const h of rawHeaders) {
    if (h.name.toLowerCase() === "x-mm-msg-id") {
      if (seenMsgIdHeader !== undefined) {
        return err({
          code: "DUPLICATE_MSG_ID_HEADER",
          message: "duplicate X-MM-Msg-Id header",
        });
      }
      seenMsgIdHeader = trimSpHtab(h.value);
    }
  }
  if (seenMsgIdHeader === undefined) {
    return err({
      code: "MISSING_MSG_ID_HEADER",
      message: "missing required X-MM-Msg-Id header for X-MM-Proof v4",
    });
  }
  if (seenMsgIdHeader !== trimSpHtab(email.mmMsgId)) {
    return err({
      code: "MSG_ID_HEADER_MISMATCH",
      message: `X-MM-Msg-Id header '${seenMsgIdHeader}' disagrees with email.mmMsgId '${trimSpHtab(email.mmMsgId)}'`,
    });
  }

  // 1. Strict chunk reassembly + constant-time SHA-256(bundle) == h BEFORE CBOR decode.
  const reassembled = await reassembleMmProofChunks(rawHeaders);
  if (!reassembled.ok) {
    return reassembled;
  }
  const { manifest, rawBundle } = reassembled.value;

  // 2. Trusted service DID check.
  if (!svc.trustedServiceDids.has(manifest.svcDid)) {
    return err({
      code: "UNTRUSTED_SERVICE",
      message: `service DID '${manifest.svcDid}' is not in trustedServiceDids`,
    });
  }

  // 3. Decode bundle CBOR array `[service_cose, delegation_cose, agent_pk?]`.
  const bundleCbor = decodeCbor(rawBundle, { maxBytes: MAX_MM_BUNDLE_RAW_BYTES });
  if (!bundleCbor.ok) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `bundle CBOR decode failed: ${bundleCbor.error.message}`,
    });
  }
  if (bundleCbor.value.kind !== "array") {
    return err({ code: "MALFORMED_BUNDLE", message: "bundle must be a CBOR array" });
  }
  const expectedElements = manifest.includesPk ? 3 : 2;
  if (bundleCbor.value.value.length !== expectedElements) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `manifest pk=${manifest.includesPk ? 1 : 0} expects ${expectedElements} bundle elements, got ${bundleCbor.value.value.length}`,
    });
  }

  const svcCoseVal = bundleCbor.value.value[0];
  const dlgCoseVal = bundleCbor.value.value[1];
  const pkVal = bundleCbor.value.value[2];

  if (svcCoseVal?.kind !== "bytes" || dlgCoseVal?.kind !== "bytes") {
    return err({
      code: "MALFORMED_BUNDLE",
      message: "bundle elements 0 and 1 must be CBOR byte strings",
    });
  }
  let embeddedPk: Uint8Array | undefined;
  if (pkVal !== undefined) {
    if (pkVal.kind !== "bytes" || pkVal.value.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "MALFORMED_BUNDLE",
        message: `embedded agent_pk must be a ${MLDSA65_PK_RAW_BYTES}-byte bstr`,
      });
    }
    embeddedPk = pkVal.value;
  }

  // 4. Resolve service DID and verify service claim COSE_Sign1 (-49).
  const svcDidLog = await resolver.resolve(manifest.svcDid, nowUnixSecs);
  if (!svcDidLog.ok) {
    return err({
      code: "DID_RESOLUTION_FAILED",
      message: `service DID resolution failed: ${svcDidLog.error.message}`,
    });
  }
  if (svcDidLog.value.deactivated) {
    return err({
      code: "DID_DEACTIVATED",
      message: `service DID '${manifest.svcDid}' is deactivated`,
    });
  }

  const parsedSvcCose = parseCoseSign1(svcCoseVal.value);
  if (!parsedSvcCose.ok) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: parsedSvcCose.error.message,
    });
  }

  // Match service key by kid if present; if kid is absent, try EVERY active
  // assertionMethod ML-DSA-65 key in the service DID document (P2-8).
  const candidateSvcPks: Uint8Array[] = [];
  for (const candidate of svcDidLog.value.currentMlDsa65Keys) {
    if (parsedSvcCose.value.protectedHeader.kid !== undefined) {
      if (await kidMatchesMlDsa65PublicKey(parsedSvcCose.value.protectedHeader.kid, candidate)) {
        candidateSvcPks.push(candidate);
      }
    } else {
      candidateSvcPks.push(candidate);
    }
  }
  if (candidateSvcPks.length === 0) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: "no matching active ML-DSA-65 key found for service DID",
    });
  }

  let verifiedSvcPayload: Uint8Array | undefined;
  let lastSvcErr = "service claim signature verification failed";
  for (const candidatePk of candidateSvcPks) {
    const attempt = await verifyCoseSign1MlDsa65(
      svcCoseVal.value,
      candidatePk,
      TYP_LAYR0_MM_SERVICE,
    );
    if (attempt.ok) {
      verifiedSvcPayload = attempt.value.payload;
      break;
    }
    lastSvcErr = attempt.error.message;
  }
  if (verifiedSvcPayload === undefined) {
    return err({
      code: "SERVICE_CLAIM_INVALID",
      message: lastSvcErr,
    });
  }

  const serviceClaimRes = decodeServiceClaimCbor(verifiedSvcPayload);
  if (!serviceClaimRes.ok) {
    return serviceClaimRes;
  }
  const serviceClaim = serviceClaimRes.value;

  // Service claim time validity (`iat <= exp`, ±300 s skew).
  if (
    serviceClaim.iat > serviceClaim.exp ||
    nowUnixSecs > serviceClaim.exp + CLOCK_SKEW_SECS ||
    nowUnixSecs + CLOCK_SKEW_SECS < serviceClaim.iat
  ) {
    const isExpired =
      serviceClaim.iat <= serviceClaim.exp && nowUnixSecs > serviceClaim.exp + CLOCK_SKEW_SECS;
    return err({
      code: "SERVICE_CLAIM_TIME_INVALID",
      message: `service claim time invalid (iat=${serviceClaim.iat}, exp=${serviceClaim.exp}, now=${nowUnixSecs})`,
      ...(isExpired ? { expired: true } : {}),
    });
  }

  if (serviceClaim.iss !== manifest.svcDid || serviceClaim.agent !== manifest.agentDid) {
    return err({
      code: "MANIFEST_CLAIM_MISMATCH",
      message: "service claim iss/agent disagrees with X-MM-Proof manifest",
    });
  }

  if (email.iat !== undefined && serviceClaim.iat !== email.iat) {
    return err({
      code: "MESSAGE_HASH_MISMATCH",
      message: `service claim iat (${serviceClaim.iat}) disagrees with email.iat (${email.iat})`,
    });
  }

  // 5. Verify canonical v4 message binding hash (`layr0-mm-msg-v2`).
  const boundEmail: EmailMessageHeadersV4 = {
    mmMsgId: email.mmMsgId,
    from: email.from,
    to: email.to,
    cc: email.cc,
    subject: email.subject,
    iat: email.iat ?? serviceClaim.iat,
    bodySha256: email.bodySha256,
  };
  const expectedMsgHashRes = await computeMessageHashV4(boundEmail);
  if (!expectedMsgHashRes.ok) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: expectedMsgHashRes.error.message,
    });
  }
  if (!constantTimeEqual(serviceClaim.msg, expectedMsgHashRes.value)) {
    return err({
      code: "MESSAGE_HASH_MISMATCH",
      message: "service claim msg hash does not match canonical email headers/body",
    });
  }

  // 6. Verify delegation digest binding (`dlg_hash == multihash(delegation_cose)`).
  const actualDlgHash = await computeSha256Multihash(dlgCoseVal.value);
  if (!constantTimeEqual(serviceClaim.dlgHash, actualDlgHash)) {
    return err({
      code: "DELEGATION_HASH_MISMATCH",
      message: "service claim dlg_hash does not match agent delegation COSE bytes",
    });
  }

  // 7. Parse leaf delegation COSE_Sign1 (rejects COSE_Sign / Ed25519 overlap!) and check embedded pk.
  const parsedDlg = parseCoseSign1(dlgCoseVal.value);
  if (!parsedDlg.ok) {
    return err({
      code: "DELEGATION_INVALID",
      message: parsedDlg.error.message,
    });
  }

  // Resolve agent DID; ALWAYS fail closed on DID integrity/deactivation errors (P2-4).
  // `pk=1` offline embedded-key fallback is permitted ONLY on `"unavailable"` errors
  // (e.g. directory outage / network / not-found).
  const resolvedAgentLog = await resolver.resolve(manifest.agentDid, nowUnixSecs);
  if (resolvedAgentLog.ok && resolvedAgentLog.value.deactivated) {
    return err({
      code: "DID_DEACTIVATED",
      message: `agent DID '${manifest.agentDid}' is deactivated`,
    });
  }
  if (!resolvedAgentLog.ok && resolvedAgentLog.error.category === "integrity") {
    return err({
      code: "DID_RESOLUTION_FAILED",
      message: `agent DID log integrity failure (pk=1 fallback forbidden): ${resolvedAgentLog.error.message}`,
    });
  }

  if (embeddedPk !== undefined) {
    const dlgKidRaw = parsedDlg.value.protectedHeader.kid;
    if (dlgKidRaw === undefined) {
      return err({
        code: "AGENT_KEY_MISMATCH",
        message: "embedded agent_pk requires protected kid in leaf delegation",
      });
    }
    const kidMatches = await kidMatchesMlDsa65PublicKey(dlgKidRaw, embeddedPk);
    if (!kidMatches) {
      return err({
        code: "AGENT_KEY_MISMATCH",
        message: "embedded agent_pk does not satisfy H(pk) == delegation kid",
      });
    }
    if (resolvedAgentLog.ok) {
      const onlineMatches = resolvedAgentLog.value.currentMlDsa65Keys.some((k) =>
        constantTimeEqual(k, embeddedPk),
      );
      if (!onlineMatches) {
        return err({
          code: "AGENT_KEY_MISMATCH",
          message: "embedded agent_pk does not match active keys in resolved agent DID log",
        });
      }
    }
  } else if (!resolvedAgentLog.ok) {
    return err({
      code: "DID_RESOLUTION_FAILED",
      message: `pk=0 requires online agent DID resolution: ${resolvedAgentLog.error.message}`,
    });
  }

  const resolveDelegationIssuerKey = async (
    issuerDid: string,
    kidBytes?: Uint8Array,
  ): Promise<Uint8Array | undefined> => {
    const logRes =
      issuerDid === manifest.agentDid
        ? resolvedAgentLog
        : await resolver.resolve(issuerDid, nowUnixSecs);

    if (logRes.ok) {
      if (logRes.value.deactivated) {
        return undefined;
      }
      for (const candidate of logRes.value.currentMlDsa65Keys) {
        if (kidBytes === undefined || (await kidMatchesMlDsa65PublicKey(kidBytes, candidate))) {
          return candidate;
        }
      }
      return undefined;
    }

    // Offline fallback ONLY for leaf agent DID on `"unavailable"` errors when `embeddedPk`
    // already passed `H(pk) == kid` (never on `"integrity"` errors).
    if (
      issuerDid === manifest.agentDid &&
      logRes.error.category === "unavailable" &&
      embeddedPk !== undefined
    ) {
      if (kidBytes === undefined || (await kidMatchesMlDsa65PublicKey(kidBytes, embeddedPk))) {
        return embeddedPk;
      }
    }
    return undefined;
  };

  // 8. Verify delegation chain with `PolicyContext { from = normalized email From }`.
  const headerFromNormRes = normalizeEmailAddrSpec(email.from);
  const claimFromNormRes = normalizeEmailAddrSpec(serviceClaim.from);
  if (!headerFromNormRes.ok || !claimFromNormRes.ok) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "invalid From addr-spec in email or service claim",
    });
  }
  const headerFromNorm = headerFromNormRes.value;
  const claimFromNorm = claimFromNormRes.value;

  const verifiedDlgRes = await verifyDelegationChainV2({
    leafCoseBytes: dlgCoseVal.value,
    parentStore,
    resolveIssuerKey: resolveDelegationIssuerKey,
    trustedRoots: svc.trustedDelegationRoots,
    expectedAudience: manifest.svcDid,
    policyCtx: { from: headerFromNorm },
    nowUnixSecs,
  });
  if (!verifiedDlgRes.ok) {
    return err({
      code: "DELEGATION_INVALID",
      message: verifiedDlgRes.error.message,
      ...(verifiedDlgRes.error.code === "EXPIRED" ? { expired: true } : {}),
    });
  }
  const verifiedDlg = verifiedDlgRes.value;

  // 9. Require leaf delegation issuer == manifest.agentDid.
  if (verifiedDlg.payload.iss !== manifest.agentDid) {
    return err({
      code: "DELEGATION_ISSUER_MISMATCH",
      message: `leaf delegation issuer '${verifiedDlg.payload.iss}' != manifest agent '${manifest.agentDid}'`,
    });
  }

  // 10. Require capability authorizes `requiredCmd` (default `/email/send`) & TTL <= 86,400 s.
  if (!isCapabilitySubsetOf(requiredCmd, verifiedDlg.payload.cmd)) {
    return err({
      code: "INSUFFICIENT_CAPABILITY",
      message: `delegation cmd '${verifiedDlg.payload.cmd}' does not authorize '${requiredCmd}'`,
    });
  }
  const dlgTtl =
    verifiedDlg.payload.nbf !== undefined
      ? verifiedDlg.payload.exp - verifiedDlg.payload.nbf
      : Math.max(0, verifiedDlg.payload.exp - nowUnixSecs);
  if (dlgTtl > DEFAULT_EMAIL_DELEGATION_TTL_SECS) {
    return err({
      code: "DELEGATION_INVALID",
      message: `delegation TTL ${dlgTtl}s exceeds ${DEFAULT_EMAIL_DELEGATION_TTL_SECS}s cap`,
    });
  }

  // 11. Triple-From equality: `Header From == ServiceClaim From == Delegation pol.from`.
  if (
    headerFromNorm !== claimFromNorm ||
    verifiedDlg.enforcedFrom === undefined ||
    verifiedDlg.enforcedFrom !== headerFromNorm
  ) {
    return err({
      code: "FROM_MISMATCH",
      message: `triple-From mismatch: header='${headerFromNorm}', claim='${claimFromNorm}', pol='${String(verifiedDlg.enforcedFrom)}'`,
    });
  }

  // 12. Ensure embeddedPk (if present) equals the exact verified ML-DSA-65 public key.
  if (embeddedPk !== undefined && !constantTimeEqual(embeddedPk, verifiedDlg.verifiedMlDsa65Pk)) {
    return err({
      code: "AGENT_KEY_MISMATCH",
      message: "embedded agent_pk disagrees with verified delegation public key",
    });
  }

  // 13. Brand all outputs cleanly and seal `VerifiedProof`.
  const bundleHexRes = parseHex32(hexEncodeLower(manifest.bundleSha256));
  const msgHexRes = parseHex32(hexEncodeLower(serviceClaim.msg));
  const dlgHashKidRes = kidBytesToBrand(serviceClaim.dlgHash);
  const boundFromRes = parseAddrSpec(headerFromNorm);
  if (!bundleHexRes.ok || !msgHexRes.ok || !dlgHashKidRes.ok || !boundFromRes.ok) {
    return err({
      code: "MALFORMED_EMAIL_HEADERS",
      message: "failed to brand verified proof fields",
    });
  }

  const boundTo: AddrSpec[] = [];
  for (const addr of email.to) {
    const parsed = parseAddrSpec(addr);
    if (!parsed.ok) {
      return err({
        code: "MALFORMED_EMAIL_HEADERS",
        message: `invalid To addr-spec '${addr}': ${parsed.error.message}`,
      });
    }
    boundTo.push(parsed.value);
  }
  const boundCc: AddrSpec[] = [];
  for (const addr of email.cc) {
    const parsed = parseAddrSpec(addr);
    if (!parsed.ok) {
      return err({
        code: "MALFORMED_EMAIL_HEADERS",
        message: `invalid Cc addr-spec '${addr}': ${parsed.error.message}`,
      });
    }
    boundCc.push(parsed.value);
  }

  const bundleSha256Hex: Hex32 = bundleHexRes.value;
  const msgHex: Hex32 = msgHexRes.value;
  const dlgHashKid: Kid = dlgHashKidRes.value;
  const boundFrom: AddrSpec = boundFromRes.value;

  return ok(
    sealVerifiedProof({
      manifest: {
        version: MM_PROOF_VERSION_V4,
        chunkCount: manifest.chunkCount,
        includesPk: manifest.includesPk,
        bundleSha256: bundleSha256Hex,
        svcDid: manifest.svcDid,
        agentDid: manifest.agentDid,
      },
      serviceClaim: {
        iss: serviceClaim.iss,
        agent: serviceClaim.agent,
        from: boundFrom,
        msg: msgHex,
        dlgHash: dlgHashKid,
        iat: serviceClaim.iat,
        exp: serviceClaim.exp,
      },
      delegation: {
        iss: verifiedDlg.payload.iss,
        aud: verifiedDlg.payload.aud,
        sub: verifiedDlg.payload.sub,
        cmd: verifiedDlg.payload.cmd,
        fromPolicy: boundFrom,
        nbf: verifiedDlg.payload.nbf,
        exp: verifiedDlg.payload.exp,
        kid: verifiedDlg.kid,
        chainDepth: verifiedDlg.chainDepth,
      },
      boundFrom,
      boundTo,
      boundCc,
      agentPkRaw: verifiedDlg.verifiedMlDsa65Pk,
      verifiedOfflinePk: embeddedPk !== undefined,
    }),
  );
}
