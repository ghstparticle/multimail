/**
 * Isolated MultiMail v2 Service Signer (`R-O3`, `R-O4`, `R-C1`).
 *
 * Security invariants:
 * - `signServiceClaim(clearedOrApproved, config)` is the **ONLY** exported
 *   signing entry point in this module (ZERO generic `sign(bytes)` oracle!).
 * - Accepts ONLY `ClearedSend | ApprovedSend` typestate tokens produced by
 *   `src/core/pipeline.ts` and mints `SignedMessage` sealed with a module-private
 *   `unique symbol` (accepted exclusively by `OutboundTransport.submit`).
 * - Imports `SERVICE_MLDSA_SEED` (32-byte ML-DSA-65 seed) via native `workerd`
 *   WebCrypto (`ctx = ""`); fails closed (`503`) if missing or invalid.
 * - Measures total custom headers byte-exactly using Cloudflare's formula
 *   `sum(utf8Len(name) + 2 + utf8Len(value) + 2)` against `16,384 B` and
 *   `<= 2,048 B` per header value:
 *   - Automatically drops embedded `pk` (`pk=1 -> pk=0`) if over `16,384 B`.
 *   - Fails closed (`500`) if still over `16,384 B` (or any header > `2,048 B`)
 *     at `pk=0` — NEVER sends a truncated signature!
 */

import {
  base64UrlDecodeNoPad,
  hexEncodeLower,
  sha256,
  utf8ByteLength,
} from "../proof/bytes.ts";
import { computeMessageHashV4 } from "../proof/canon.ts";
import {
  DEFAULT_EMAIL_DELEGATION_TTL_SECS,
  issueDelegationMlDsa65,
  type DelegationV2Payload,
} from "../proof/delegation.ts";
import { MAX_OWNER_HEADER_LINE_CHARS } from "../proof/delegation-headers.ts";
import { computeMlDsa65Kid, computeSha256Multihash } from "../proof/kid.ts";
import {
  importMlDsa65KeyPairFromSeed,
  MLDSA65_SEED_BYTES,
  type GeneratedMlDsa65KeyPair,
} from "../proof/mldsa.ts";
import {
  CF_MAX_HEADER_VALUE_BYTES,
  CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
  encodeMmProofHeadersV4,
  measureCustomHeadersBytes,
  signServiceClaimMlDsa65,
  type OrderedHeader,
  type ServiceClaimPayload,
} from "../proof/mm-proof.ts";
import type { AddrSpec, Hex32, Kid, MailboxAddr } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import { base64StandardDecodeStrict } from "./httpsig.ts";
import type { ApprovedSend, ClearedSend } from "./pipeline.ts";

// Module-private unique symbol: ONLY `signServiceClaim` can construct `SignedMessage`.
const SignedMessageSym: unique symbol = Symbol("SignedMessage");

const MAX_SERVICE_CLAIM_TTL_SECS = DEFAULT_EMAIL_DELEGATION_TTL_SECS; // 86,400 s
const SYSTEM_DELEGATION_TTL_SECS = 3600; // 1 hour self-delegation for system notifications

export type ServiceSignerErrorCode =
  | "SIGNER_UNAVAILABLE"
  | "HEADER_BUDGET_EXCEEDED"
  | "SIGNING_FAILED";

export interface ServiceSignerError {
  readonly code: ServiceSignerErrorCode;
  readonly httpStatus: 500 | 503;
  readonly message: string;
}

export interface ServiceSignerConfig {
  readonly serviceDid: string;
  readonly seedSecret: string | undefined;
}

export interface ServiceIdentityInfo {
  readonly rawPublicKey: Uint8Array;
  readonly kid: Kid;
}

export interface SignedMessage {
  readonly [SignedMessageSym]: "Signed";
  readonly kind: "agent" | "system";
  readonly mmMsgId: string;
  readonly preparedDigest: Hex32;
  readonly from: MailboxAddr;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly customHeaders: readonly OrderedHeader[];
  readonly proofHeaders: readonly OrderedHeader[];
  readonly ownerProofHeaders?: readonly OrderedHeader[] | undefined;
  readonly includesPk: boolean;
  readonly totalCustomHeadersBytes: number;
  readonly iat: number;
  readonly claimExp: number;
  readonly serviceDid: string;
  readonly agentDid: string;
  readonly approvalId?: string | undefined;
}

// Key cache keyed by SHA-256 hex of raw seed secret string (never stores plaintext secret as key).
const importedSeedCache = new Map<string, Promise<Result<GeneratedMlDsa65KeyPair, ServiceSignerError>>>();

function decodeHexExact32(hex: string): Uint8Array | null {
  if (hex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Decode a 32-byte ML-DSA-65 seed secret from 64-char hex, base64url (no-pad),
 * or standard base64. Rejects empty, malformed, or wrong-length seeds fail-closed.
 */
function decodeServiceSeedSecret(raw: string | undefined): Result<Uint8Array, ServiceSignerError> {
  if (raw === undefined) {
    return err({
      code: "SIGNER_UNAVAILABLE",
      httpStatus: 503,
      message: "SERVICE_MLDSA_SEED secret is missing",
    });
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return err({
      code: "SIGNER_UNAVAILABLE",
      httpStatus: 503,
      message: "SERVICE_MLDSA_SEED secret is empty",
    });
  }

  // 1. 64-char hexadecimal (32 bytes)
  const hexBytes = decodeHexExact32(trimmed);
  if (hexBytes !== null) {
    return ok(hexBytes);
  }

  // 2. Base64url (no-pad, 43 chars -> 32 bytes)
  const b64uRes = base64UrlDecodeNoPad(trimmed);
  if (b64uRes.ok && b64uRes.value.byteLength === MLDSA65_SEED_BYTES) {
    return ok(b64uRes.value);
  }

  // 3. Standard base64 (44 chars -> 32 bytes)
  const b64Res = base64StandardDecodeStrict(trimmed);
  if (b64Res.ok && b64Res.value.byteLength === MLDSA65_SEED_BYTES) {
    return ok(b64Res.value);
  }

  return err({
    code: "SIGNER_UNAVAILABLE",
    httpStatus: 503,
    message: "SERVICE_MLDSA_SEED must encode exactly 32 bytes (hex, base64url, or base64)",
  });
}

async function loadServiceKeyPair(
  seedSecret: string | undefined,
): Promise<Result<GeneratedMlDsa65KeyPair, ServiceSignerError>> {
  const seedRes = decodeServiceSeedSecret(seedSecret);
  if (!seedRes.ok) {
    return seedRes;
  }
  const cacheKey = hexEncodeLower(await sha256(seedRes.value));
  const cached = importedSeedCache.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }

  const importPromise = (async (): Promise<Result<GeneratedMlDsa65KeyPair, ServiceSignerError>> => {
    const kpRes = await importMlDsa65KeyPairFromSeed(seedRes.value);
    if (!kpRes.ok) {
      return err({
        code: "SIGNER_UNAVAILABLE",
        httpStatus: 503,
        message: `service signer ML-DSA-65 seed import failed: ${kpRes.error.message}`,
      });
    }
    return ok(kpRes.value);
  })();

  importedSeedCache.set(cacheKey, importPromise);
  const resolved = await importPromise;
  if (!resolved.ok) {
    importedSeedCache.delete(cacheKey);
  }
  return resolved;
}

/**
 * Verify that `SERVICE_MLDSA_SEED` is configured and importable in native `workerd`
 * WebCrypto, returning ONLY the public key + `kid` (never exposes private key material).
 */
export async function verifySignerConfigured(
  seedSecret: string | undefined,
): Promise<Result<ServiceIdentityInfo, ServiceSignerError>> {
  const kpRes = await loadServiceKeyPair(seedSecret);
  if (!kpRes.ok) {
    return kpRes;
  }
  const kidRes = await computeMlDsa65Kid(kpRes.value.rawPublicKey);
  if (!kidRes.ok) {
    return err({
      code: "SIGNER_UNAVAILABLE",
      httpStatus: 503,
      message: `failed to compute service kid: ${kidRes.error.message}`,
    });
  }
  return ok({
    rawPublicKey: new Uint8Array(kpRes.value.rawPublicKey),
    kid: kidRes.value,
  });
}

/**
 * The ONLY exported signing entry point in `src/core/signer.ts`.
 *
 * Accepts strictly a `ClearedSend` or `ApprovedSend` typestate token, signs the
 * `X-MM-Proof` v4 `ServiceClaimPayload` as pure ML-DSA-65 `COSE_Sign1 (-49)`,
 * encodes `X-MM-Proof` + `X-MM-Proof-1..n` with Cloudflare's exact 16,384 B
 * custom header budget (`pk=1 -> pk=0` fallback, fail-closed `500` on overflow),
 * and seals the result as `SignedMessage`.
 */
export async function signServiceClaim(
  clearedOrApproved: ClearedSend | ApprovedSend,
  config: ServiceSignerConfig,
): Promise<Result<SignedMessage, ServiceSignerError>> {
  const serviceDid = config.serviceDid.trim();
  if (serviceDid.length === 0) {
    return err({
      code: "SIGNER_UNAVAILABLE",
      httpStatus: 503,
      message: "SERVICE_DID is not configured",
    });
  }

  const kpRes = await loadServiceKeyPair(config.seedSecret);
  if (!kpRes.ok) {
    return kpRes;
  }
  const serviceKp = kpRes.value;
  const msg = clearedOrApproved.message;

  const ownerProofHeaders: readonly OrderedHeader[] =
    clearedOrApproved.kind === "agent" && clearedOrApproved.ownerProofHeaders !== undefined
      ? clearedOrApproved.ownerProofHeaders
      : [];

  // Enforce RFC 5322 <= 980-octet unfolded physical line cap on owner delegation/approval headers (P3-4).
  for (const h of ownerProofHeaders) {
    const physicalLineBytes = utf8ByteLength(h.name) + 2 + utf8ByteLength(h.value);
    if (physicalLineBytes > MAX_OWNER_HEADER_LINE_CHARS) {
      return err({
        code: "HEADER_BUDGET_EXCEEDED",
        httpStatus: 500,
        message: `owner proof header '${h.name}' physical line length ${physicalLineBytes} octets exceeds ${MAX_OWNER_HEADER_LINE_CHARS} octets`,
      });
    }
  }

  // Validate per-header length cap on non-proof custom headers (including owner delegation/approval) before signing.
  const otherCustomHeaders: OrderedHeader[] = [
    { name: "X-MM-Msg-Id", value: msg.mmMsgId },
    ...msg.extraHeaders,
    ...ownerProofHeaders,
  ];
  for (const h of otherCustomHeaders) {
    const valBytes = utf8ByteLength(h.value);
    if (valBytes > CF_MAX_HEADER_VALUE_BYTES) {
      return err({
        code: "HEADER_BUDGET_EXCEEDED",
        httpStatus: 500,
        message: `header '${h.name}' value length ${valBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES}-byte Cloudflare cap`,
      });
    }
  }
  const otherCustomHeadersBytes = measureCustomHeadersBytes(otherCustomHeaders);

  const msgHashRes = await computeMessageHashV4({
    mmMsgId: msg.mmMsgId,
    from: msg.from,
    to: msg.to,
    cc: msg.cc,
    subject: msg.subject,
    iat: msg.iat,
    bodySha256: msg.bodySha256,
  });
  if (!msgHashRes.ok) {
    return err({
      code: "SIGNING_FAILED",
      httpStatus: 500,
      message: `failed to compute layr0-mm-msg-v2 hash: ${msgHashRes.error.message}`,
    });
  }

  let agentDid: string;
  let delegationCose: Uint8Array;
  let delegationExp: number;
  let agentPkRaw: Uint8Array;
  let approvalId: string | undefined;

  if (clearedOrApproved.kind === "system") {
    // Uniform signing rule: system approval emails carry a genuine X-MM-Proof v4
    // bundle backed by a short-lived service self-delegation (`iss = aud = sub = SERVICE_DID`).
    agentDid = serviceDid;
    delegationExp = msg.iat + SYSTEM_DELEGATION_TTL_SECS;
    const nonce = new Uint8Array(16);
    crypto.getRandomValues(nonce);
    const sysDlgPayload: DelegationV2Payload = {
      iss: serviceDid,
      aud: serviceDid,
      sub: serviceDid,
      cmd: "/email/send",
      pol: [["==", ".from", msg.from]],
      nonce,
      nbf: msg.iat,
      exp: delegationExp,
      prf: [],
    };
    const sysDlgRes = await issueDelegationMlDsa65(
      sysDlgPayload,
      serviceKp.privateKey,
      serviceKp.rawPublicKey,
    );
    if (!sysDlgRes.ok) {
      return err({
        code: "SIGNING_FAILED",
        httpStatus: 500,
        message: `failed to sign system self-delegation: ${sysDlgRes.error.message}`,
      });
    }
    delegationCose = sysDlgRes.value;
    agentPkRaw = serviceKp.rawPublicKey;
  } else {
    agentDid = clearedOrApproved.agentDid;
    delegationCose = clearedOrApproved.delegationCose;
    delegationExp = clearedOrApproved.delegationExp;
    agentPkRaw = clearedOrApproved.agentPkRaw;
    if ("approvalId" in clearedOrApproved) {
      approvalId = clearedOrApproved.approvalId;
    }
  }

  const dlgHash = await computeSha256Multihash(delegationCose);
  const claimExp = Math.min(msg.iat + MAX_SERVICE_CLAIM_TTL_SECS, delegationExp);

  const serviceClaim: ServiceClaimPayload = {
    iss: serviceDid,
    agent: agentDid,
    from: msg.from,
    msg: msgHashRes.value,
    dlgHash,
    iat: msg.iat,
    exp: claimExp,
  };

  const svcCoseRes = await signServiceClaimMlDsa65(
    serviceClaim,
    serviceKp.privateKey,
    serviceKp.rawPublicKey,
  );
  if (!svcCoseRes.ok) {
    return err({
      code: "SIGNING_FAILED",
      httpStatus: 500,
      message: `failed to sign service claim: ${svcCoseRes.error.message}`,
    });
  }

  // Encode X-MM-Proof v4 headers with exact Cloudflare 16,384 B budget:
  // tries pk=1 first, automatically drops to pk=0 if over 16,384 B, and fails closed
  // (HTTP 500, zero truncation) if still over budget at pk=0.
  const encodedRes = await encodeMmProofHeadersV4(
    serviceDid,
    agentDid,
    svcCoseRes.value,
    delegationCose,
    agentPkRaw,
    otherCustomHeadersBytes,
  );
  if (!encodedRes.ok) {
    if (
      encodedRes.error.code === "HEADER_BUDGET_EXCEEDED" ||
      encodedRes.error.code === "CHUNK_TOO_LARGE"
    ) {
      return err({
        code: "HEADER_BUDGET_EXCEEDED",
        httpStatus: 500,
        message: encodedRes.error.message,
      });
    }
    return err({
      code: "SIGNING_FAILED",
      httpStatus: 500,
      message: encodedRes.error.message,
    });
  }

  const customHeaders: readonly OrderedHeader[] = Object.freeze([
    ...otherCustomHeaders,
    ...encodedRes.value.headers,
  ]);

  // Final defense-in-depth byte-exact assertion against Cloudflare caps.
  for (const h of customHeaders) {
    const valBytes = utf8ByteLength(h.value);
    if (valBytes > CF_MAX_HEADER_VALUE_BYTES) {
      return err({
        code: "HEADER_BUDGET_EXCEEDED",
        httpStatus: 500,
        message: `custom header '${h.name}' value (${valBytes} B) exceeds ${CF_MAX_HEADER_VALUE_BYTES} B cap`,
      });
    }
  }
  const exactTotalBytes = measureCustomHeadersBytes(customHeaders);
  if (exactTotalBytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES) {
    return err({
      code: "HEADER_BUDGET_EXCEEDED",
      httpStatus: 500,
      message: `total custom headers (${exactTotalBytes} B) exceeds ${CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES} B Cloudflare cap`,
    });
  }

  return ok(
    Object.freeze({
      [SignedMessageSym]: "Signed" as const,
      kind: clearedOrApproved.kind,
      mmMsgId: msg.mmMsgId,
      preparedDigest: msg.preparedDigest,
      from: msg.from,
      to: msg.to,
      cc: msg.cc,
      subject: msg.subject,
      text: msg.text,
      ...(msg.html !== undefined ? { html: msg.html } : {}),
      customHeaders,
      proofHeaders: Object.freeze([...encodedRes.value.headers]),
      ...(ownerProofHeaders.length > 0
        ? { ownerProofHeaders: Object.freeze([...ownerProofHeaders]) }
        : {}),
      includesPk: encodedRes.value.includesPk,
      totalCustomHeadersBytes: exactTotalBytes,
      iat: msg.iat,
      claimExp,
      serviceDid,
      agentDid,
      ...(approvalId !== undefined ? { approvalId } : {}),
    }),
  );
}
