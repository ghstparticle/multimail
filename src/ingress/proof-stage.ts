/**
 * Stage 5 of the inbound typestate pipeline (`ProofChecked`).
 *
 * Inspects wire-ordered headers for any `X-MM-Proof` / `X-MM-Proof-*` presence,
 * computes `mm-body-v1` over the bounded MIME leaves, and invokes the PR1
 * `verifyMmProof` verifier (the ONLY module capable of minting `VerifiedProof`).
 *
 * Also parses and verifies optional incoming `layr0-delegation-v1` (`X-MM-Delegation*`)
 * and `layr0-approval-v1` (`X-MM-Approval*`) headers strictly fail-closed against
 * `TRUSTED_OWNER_ROOTS` (never `TRUSTED_DELEGATION_ROOTS`) and rejects self-delegation
 * (`rootOwnerDid === agentDid`). An invalid or missing owner delegation/approval header
 * NEVER upgrades an email's trust tier and NEVER drops valid `X-MM-Proof` v4 verification.
 *
 * Failure to verify a present proof is NOT a malformed-message rejection; it
 * advances to `ProofChecked` with `kind: "invalid" | "expired"` so `computeTier`
 * classifies it as `unverified_external` (NEVER falling through to DKIM!).
 */

import { asciiLowerCase, hexEncodeLower } from "../proof/bytes.ts";
import { computeMmBodyV1Hash, decodeSubject } from "../proof/canon.ts";
import {
  computeEmailSendActionDigestV1,
  decodeOwnerApprovalHeadersV1,
  decodeOwnerDelegationHeadersV1,
  EMAIL_SEND_ACTION_KIND_V1,
  hasAnyOwnerApprovalHeader,
  hasAnyOwnerDelegationHeader,
} from "../proof/delegation-headers.ts";
import {
  createWebvhKeyResolver,
  findAuthorizingScopeV1,
  verifyDelegationChain,
  verifyOwnerApproval,
  type DelegationScopeV1,
  type VerifiedDelegationChainV1,
  type VerifiedOwnerApprovalV1,
} from "../proof/delegation-v1.ts";
import {
  verifyMmProof,
  type OrderedHeader,
  type ProofError,
  type TrustedServiceSet,
  type VerifyMmProofOptions,
} from "../proof/mm-proof.ts";
import type { DidResolver } from "../proof/webvh.ts";
import type { VerifiedProof } from "../shared/brand.ts";
import type { AuthRead } from "./auth-results.ts";

const EMPTY_NONCE_SET: ReadonlySet<string> = new Set<string>();
const EMPTY_OWNER_ROOTS: ReadonlySet<string> = new Set<string>();

export type ProofInvalidCode = ProofError["code"] | "CANON_BODY_FAILED";

export type ProofCheckStatus =
  | { readonly kind: "absent" }
  | { readonly kind: "verified"; readonly proof: VerifiedProof }
  | {
      readonly kind: "expired";
      readonly code: ProofError["code"];
      readonly message: string;
    }
  | {
      readonly kind: "invalid";
      readonly code: ProofInvalidCode;
      readonly message: string;
    };

export type OwnerApprovalCheckStatus =
  | { readonly kind: "absent" }
  | { readonly kind: "verified"; readonly verified: VerifiedOwnerApprovalV1 }
  | {
      readonly kind: "invalid";
      readonly code: string;
      readonly message: string;
    };

export type OwnerDelegationCheckStatus =
  | { readonly kind: "absent" }
  | {
      readonly kind: "verified";
      readonly chain: VerifiedDelegationChainV1;
      readonly matchedScope: DelegationScopeV1;
      readonly approvalStatus: OwnerApprovalCheckStatus;
    }
  | {
      readonly kind: "invalid";
      readonly code: string;
      readonly message: string;
    };

export interface CheckProofDeps {
  readonly trustedServices: TrustedServiceSet;
  /**
   * Dedicated trusted human-owner root `did:webvh` set for `layr0-delegation-v1`
   * and `layr0-approval-v1`. Fails closed (empty) if unset; NEVER falls back to
   * `trustedServices.trustedDelegationRoots`.
   */
  readonly trustedOwnerRoots?: ReadonlySet<string> | undefined;
  readonly didResolver: DidResolver;
  readonly nowUnixSecs: number;
  readonly verifyOptions?: VerifyMmProofOptions | undefined;
}

/**
 * Detect whether ANY `X-MM-Proof` or `X-MM-Proof-*` header is present.
 * R-I7: presence of ANY `X-MM-Proof*` header blocks DKIM fallback if invalid.
 */
export function hasAnyMmProofHeader(headers: readonly OrderedHeader[]): boolean {
  for (const h of headers) {
    const lower = asciiLowerCase(h.name);
    if (lower === "x-mm-proof" || lower.startsWith("x-mm-proof-")) {
      return true;
    }
  }
  return false;
}

function isExpiryProofError(error: ProofError): boolean {
  return error.expired === true;
}

// ---------------------------------------------------------------------------
// Stage 5 Typestate: `ProofChecked` (constructible ONLY from `AuthRead`)
// ---------------------------------------------------------------------------

const PROOF_CHECKED_SEAL = Symbol("ProofChecked");

export class ProofChecked {
  private readonly _stageTag: typeof PROOF_CHECKED_SEAL;
  readonly stage = "ProofChecked";
  readonly authStage: AuthRead;
  readonly proofPresent: boolean;
  readonly proofStatus: ProofCheckStatus;
  readonly ownerDelegationStatus: OwnerDelegationCheckStatus;
  readonly checkedAtUnixSecs: number;

  constructor(
    seal: typeof PROOF_CHECKED_SEAL,
    authStage: AuthRead,
    proofPresent: boolean,
    proofStatus: ProofCheckStatus,
    ownerDelegationStatus: OwnerDelegationCheckStatus,
    checkedAtUnixSecs: number,
  ) {
    if (seal !== PROOF_CHECKED_SEAL) {
      throw new Error("ProofChecked can only be constructed by checkProofStage");
    }
    this._stageTag = seal;
    this.authStage = authStage;
    this.proofPresent = proofPresent;
    this.proofStatus = proofStatus;
    this.ownerDelegationStatus = ownerDelegationStatus;
    this.checkedAtUnixSecs = checkedAtUnixSecs;
  }

  get isSealedProofChecked(): boolean {
    return this._stageTag === PROOF_CHECKED_SEAL;
  }
}

async function checkOwnerDelegationHeaders(
  orderedHeaders: readonly OrderedHeader[],
  subjectRaw: string,
  proofStatus: ProofCheckStatus,
  bodySha256Hex: string | undefined,
  deps: CheckProofDeps,
): Promise<OwnerDelegationCheckStatus> {
  const hasDelegation = hasAnyOwnerDelegationHeader(orderedHeaders);
  const hasApproval = hasAnyOwnerApprovalHeader(orderedHeaders);
  if (!hasDelegation && !hasApproval) {
    return { kind: "absent" };
  }

  try {
    if (proofStatus.kind !== "verified" || bodySha256Hex === undefined) {
      return {
        kind: "invalid",
        code: "PROOF_NOT_VERIFIED",
        message: "owner delegation requires a verified X-MM-Proof v4 message proof",
      };
    }

    if (!hasDelegation) {
      return {
        kind: "invalid",
        code: "MISSING_DELEGATION",
        message: "X-MM-Approval header present without X-MM-Delegation",
      };
    }

    const decodedDlgRes = await decodeOwnerDelegationHeadersV1(orderedHeaders);
    if (!decodedDlgRes.ok) {
      return {
        kind: "invalid",
        code: decodedDlgRes.error.code,
        message: decodedDlgRes.error.message,
      };
    }

    const trustedOwnerRoots =
      deps.trustedOwnerRoots ?? deps.trustedServices.trustedOwnerRoots ?? EMPTY_OWNER_ROOTS;
    const webvhKeyResolver = createWebvhKeyResolver(deps.didResolver, deps.nowUnixSecs);
    const chainRes = await verifyDelegationChain({
      leaf: decodedDlgRes.value.leaf,
      parents: decodedDlgRes.value.parents,
      resolveIssuerKey: webvhKeyResolver,
      trustedRoots: trustedOwnerRoots,
      nowUnixSecs: deps.nowUnixSecs,
      expectedSubject: proofStatus.proof.manifest.agentDid,
    });
    if (!chainRes.ok) {
      return {
        kind: "invalid",
        code: chainRes.error.code,
        message: chainRes.error.message,
      };
    }

    // Defense-in-depth (P0-1): an agent DID can never self-delegate as its own human owner.
    if (chainRes.value.rootOwnerDid === proofStatus.proof.manifest.agentDid) {
      return {
        kind: "invalid",
        code: "SELF_DELEGATION_FORBIDDEN",
        message: "owner delegation root owner DID cannot equal the acting agent DID",
      };
    }

    const matchedScope = findAuthorizingScopeV1(
      chainRes.value.effectiveScopes,
      EMAIL_SEND_ACTION_KIND_V1,
      proofStatus.proof.boundFrom,
    );
    if (matchedScope === undefined) {
      return {
        kind: "invalid",
        code: "SCOPE_NOT_AUTHORIZED",
        message: `owner delegation does not authorize ${EMAIL_SEND_ACTION_KIND_V1} for bound From '${proofStatus.proof.boundFrom}'`,
      };
    }

    let approvalStatus: OwnerApprovalCheckStatus = { kind: "absent" };
    if (hasApproval) {
      const decodedAppRes = await decodeOwnerApprovalHeadersV1(orderedHeaders);
      if (!decodedAppRes.ok) {
        approvalStatus = {
          kind: "invalid",
          code: decodedAppRes.error.code,
          message: decodedAppRes.error.message,
        };
      } else {
        const decodedSubjRes = decodeSubject(subjectRaw);
        if (!decodedSubjRes.ok) {
          approvalStatus = {
            kind: "invalid",
            code: "INVALID_SUBJECT",
            message: `failed to decode subject for owner approval action digest: ${decodedSubjRes.error.message}`,
          };
        } else {
          const actionDigestRes = await computeEmailSendActionDigestV1({
            from: proofStatus.proof.boundFrom,
            to: proofStatus.proof.boundTo,
            cc: proofStatus.proof.boundCc,
            subject: decodedSubjRes.value,
            bodySha256Hex,
          });
          if (!actionDigestRes.ok) {
            approvalStatus = {
              kind: "invalid",
              code: actionDigestRes.error.code,
              message: actionDigestRes.error.message,
            };
          } else {
            const appVerifyRes = await verifyOwnerApproval({
              approval: decodedAppRes.value.approval,
              verifiedDelegation: chainRes.value,
              resolveOwnerKey: webvhKeyResolver,
              expectedActionKind: EMAIL_SEND_ACTION_KIND_V1,
              expectedActionDigest: actionDigestRes.value,
              expectedAgentDid: proofStatus.proof.manifest.agentDid,
              actionResource: proofStatus.proof.boundFrom,
              nowUnixSecs: deps.nowUnixSecs,
              usedNonces: EMPTY_NONCE_SET,
            });
            approvalStatus = appVerifyRes.ok
              ? { kind: "verified", verified: appVerifyRes.value }
              : {
                  kind: "invalid",
                  code: appVerifyRes.error.code,
                  message: appVerifyRes.error.message,
                };
          }
        }
      }
    }

    return {
      kind: "verified",
      chain: chainRes.value,
      matchedScope,
      approvalStatus,
    };
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return {
      kind: "invalid",
      code: "OWNER_DELEGATION_ERROR",
      message: `unexpected error verifying owner delegation headers: ${detail}`,
    };
  }
}

/**
 * Typestate transition `AuthRead → ProofChecked`.
 */
export async function checkProofStage(
  authStage: AuthRead,
  deps: CheckProofDeps,
): Promise<ProofChecked> {
  if (!authStage.isSealedAuthRead) {
    throw new Error("invalid AuthRead typestate");
  }

  const headersStage = authStage.mimeStage.headersStage;
  const orderedHeaders = headersStage.orderedHeaders;
  const proofPresent = hasAnyMmProofHeader(orderedHeaders);

  let proofStatus: ProofCheckStatus;
  let bodySha256Hex: string | undefined;

  if (!proofPresent) {
    proofStatus = { kind: "absent" };
  } else {
    const mmMsgId = headersStage.parsedHeaders.mmMsgId;
    if (mmMsgId === undefined) {
      proofStatus = {
        kind: "invalid",
        code: "MISSING_MSG_ID_HEADER",
        message: "missing required X-MM-Msg-Id header for X-MM-Proof v4",
      };
    } else {
      const bodyHashRes = await computeMmBodyV1Hash(authStage.mimeStage.mime.leaves);
      if (!bodyHashRes.ok) {
        proofStatus = {
          kind: "invalid",
          code: "CANON_BODY_FAILED",
          message: `mm-body-v1 canonical body hash failed: ${bodyHashRes.error.message}`,
        };
      } else {
        bodySha256Hex = hexEncodeLower(bodyHashRes.value);
        const verifyRes = await verifyMmProof(
          orderedHeaders,
          {
            mmMsgId,
            from: headersStage.parsedHeaders.from,
            to: headersStage.parsedHeaders.to,
            cc: headersStage.parsedHeaders.cc,
            subject: headersStage.parsedHeaders.subjectRaw,
            bodySha256: bodyHashRes.value,
          },
          deps.trustedServices,
          deps.didResolver,
          deps.nowUnixSecs,
          deps.verifyOptions,
        );

        if (verifyRes.ok) {
          proofStatus = { kind: "verified", proof: verifyRes.value };
        } else if (isExpiryProofError(verifyRes.error)) {
          proofStatus = {
            kind: "expired",
            code: verifyRes.error.code,
            message: verifyRes.error.message,
          };
        } else {
          proofStatus = {
            kind: "invalid",
            code: verifyRes.error.code,
            message: verifyRes.error.message,
          };
        }
      }
    }
  }

  const ownerDelegationStatus = await checkOwnerDelegationHeaders(
    orderedHeaders,
    headersStage.parsedHeaders.subjectRaw,
    proofStatus,
    bodySha256Hex,
    deps,
  );

  return new ProofChecked(
    PROOF_CHECKED_SEAL,
    authStage,
    proofPresent,
    proofStatus,
    ownerDelegationStatus,
    deps.nowUnixSecs,
  );
}
