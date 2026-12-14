/**
 * Typestate Send Pipeline (`R-O3`):
 *
 * `Received → Authenticated → DelegationVerified → Prepared → PolicyEvaluated →`
 * `(Cleared | PendingApproval → Approved | Rejected | Expired) → Signed → Submitted → (Accepted | TransportFailed)`
 *
 * Security guarantees:
 * - Every stage carries a module-private `unique symbol` token so NO external
 *   module can fabricate `ClearedSend` or `ApprovedSend` (zero `as` assertions!).
 * - `signServiceClaim` (`src/core/signer.ts`) accepts ONLY `ClearedSend | ApprovedSend`.
 * - `restorePendingApproval` recomputes canonical `prepared_digest` from stored
 *   D1 payload JSON and verifies exact equality with `approval.preparedDigest`
 *   before minting `PendingApprovalSend`.
 */

import {
  isSealedConsumedOwnerApprovalV1,
  type ApprovalRecord,
  type ConsumedOwnerApprovalV1,
} from "../policy/approval.ts";
import { authorize, type AuthorizeContext, type PolicyDecision } from "../policy/authorize.ts";
import {
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  constantTimeStringEqual,
  hexEncodeLower,
  sha256,
  utf8Encode,
} from "../proof/bytes.ts";
import {
  compareUtf8Lex,
  computeMmBodyV1Hash,
  decodeSubject,
  type CanonicalMimeLeaf,
} from "../proof/canon.ts";
import {
  computeEmailSendActionDigestV1,
  EMAIL_SEND_ACTION_KIND_V1,
} from "../proof/delegation-headers.ts";
import {
  MAX_PARENT_CANDIDATES_V1,
  validateDelegationV1,
  type DelegationRecordV1,
} from "../proof/delegation-v1.ts";
import type { VerifiedDelegation } from "../proof/delegation.ts";
import { MLDSA65_PK_RAW_BYTES } from "../proof/mldsa.ts";
import type { OrderedHeader } from "../proof/mm-proof.ts";
import {
  generateUlid,
  parseAddrSpec,
  parseHex32,
  parseMailboxAddr,
  type AddrSpec,
  type Hex32,
  type MailboxAddr,
  type Ulid,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import type { VerifiedHttpSignature } from "./httpsig.ts";

// Module-private unique symbols: unforgeable outside `src/core/pipeline.ts`.
const ReceivedSym: unique symbol = Symbol("ReceivedSend");
const AuthenticatedSym: unique symbol = Symbol("AuthenticatedSend");
const DelegationVerifiedSym: unique symbol = Symbol("DelegationVerifiedSend");
const PreparedSym: unique symbol = Symbol("PreparedSend");
const PolicyEvaluatedSym: unique symbol = Symbol("PolicyEvaluatedSend");
const ClearedSym: unique symbol = Symbol("ClearedSend");
const PendingApprovalSym: unique symbol = Symbol("PendingApprovalSend");
const ApprovedSym: unique symbol = Symbol("ApprovedSend");
const RejectedSym: unique symbol = Symbol("RejectedSend");
const ExpiredSym: unique symbol = Symbol("ExpiredSend");

export const MAX_RECIPIENTS_PER_MESSAGE = 50;
export const MAX_SUBJECT_CHARS = 998;

const PREPARED_DIGEST_DOMAIN = "mmv2-prepared-v1";

/**
 * Strict caller-supplied header allowlist (P2-7): ONLY `In-Reply-To` and
 * `References` may be supplied by callers on outbound sends. Every other header
 * (`Reply-To`, `Sender`, `Content-Type`, `MIME-Version`, `Authentication-Results`,
 * `Received`, `Date`, `Message-ID`, etc.) is rejected fail-closed with 400.
 */
export const ALLOWED_CALLER_EXTRA_HEADERS: ReadonlySet<string> = new Set([
  "in-reply-to",
  "references",
]);

export const MAX_CALLER_HEADER_VALUE_BYTES = 2_048;

export interface PreparedAttachmentRef {
  readonly sha256: Hex32;
  readonly contentType: string;
  readonly filename?: string | undefined;
  readonly contentBytes?: Uint8Array | undefined;
}

export interface PreparedMessageContent {
  readonly mmMsgId: string;
  readonly from: MailboxAddr;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly decodedSubject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly extraHeaders: readonly OrderedHeader[];
  readonly attachments: readonly PreparedAttachmentRef[];
  readonly bodySha256: Uint8Array;
  readonly bodySha256Hex: Hex32;
  readonly preparedDigest: Hex32;
  readonly emailActionDigest: Hex32;
  readonly iat: number;
}

export interface PipelineError {
  readonly code:
    | "INVALID_REQUEST"
    | "BCC_NOT_SUPPORTED"
    | "TOO_MANY_RECIPIENTS"
    | "INVALID_HEADER"
    | "INVALID_BODY"
    | "POLICY_DENIED"
    | "RATE_LIMITED"
    | "DIGEST_MISMATCH"
    | "INVALID_STORED_APPROVAL";
  readonly message: string;
}

export interface ReceivedSend {
  readonly [ReceivedSym]: "Received";
  readonly mailbox: MailboxAddr;
  readonly nowUnixSecs: number;
  readonly rawBodyBytes: Uint8Array;
}

export interface AuthenticatedSend {
  readonly [AuthenticatedSym]: "Authenticated";
  readonly mailbox: MailboxAddr;
  readonly nowUnixSecs: number;
  readonly rawBodyBytes: Uint8Array;
  readonly auth: VerifiedHttpSignature;
  readonly sessionKey: string;
}

export interface DelegationVerifiedSend {
  readonly [DelegationVerifiedSym]: "DelegationVerified";
  readonly mailbox: MailboxAddr;
  readonly nowUnixSecs: number;
  readonly auth: VerifiedHttpSignature;
  readonly sessionKey: string;
  readonly delegation: VerifiedDelegation;
  readonly delegationCose: Uint8Array;
}

export interface VerifiedOwnerDelegationBundle {
  readonly leaf: DelegationRecordV1;
  readonly parents: readonly DelegationRecordV1[];
  readonly ownerDid: string;
  readonly leafDigest: string;
}

export interface StoredOwnerDelegationRaw {
  readonly leaf: DelegationRecordV1;
  readonly parents: readonly DelegationRecordV1[];
}

export interface PreparedSend {
  readonly [PreparedSym]: "Prepared";
  readonly mailbox: MailboxAddr;
  readonly nowUnixSecs: number;
  readonly auth: VerifiedHttpSignature;
  readonly sessionKey: string;
  readonly delegation: VerifiedDelegation;
  readonly delegationCose: Uint8Array;
  readonly message: PreparedMessageContent;
  readonly ownerProofHeaders?: readonly OrderedHeader[] | undefined;
  readonly ownerDelegation?: VerifiedOwnerDelegationBundle | undefined;
}

export interface PolicyEvaluatedSend {
  readonly [PolicyEvaluatedSym]: "PolicyEvaluated";
  readonly prepared: PreparedSend;
  readonly context: AuthorizeContext;
  readonly decision: PolicyDecision;
}

export interface AgentClearedSend {
  readonly [ClearedSym]: "Cleared";
  readonly kind: "agent";
  readonly agentDid: string;
  readonly delegationCose: Uint8Array;
  readonly delegationExp: number;
  readonly agentPkRaw: Uint8Array;
  readonly message: PreparedMessageContent;
  readonly sessionKey: string;
  readonly context: AuthorizeContext;
  readonly ownerProofHeaders?: readonly OrderedHeader[] | undefined;
  readonly ownerDelegation?: VerifiedOwnerDelegationBundle | undefined;
}

export interface SystemClearedSend {
  readonly [ClearedSym]: "Cleared";
  readonly kind: "system";
  readonly serviceDid: string;
  readonly message: PreparedMessageContent;
}

export type ClearedSend = AgentClearedSend | SystemClearedSend;

export interface PendingApprovalSend {
  readonly [PendingApprovalSym]: "PendingApproval";
  readonly approvalId: Ulid;
  readonly agentDid: string;
  readonly sessionKey: string;
  readonly delegationCose: Uint8Array;
  readonly delegationExp: number;
  readonly agentPkRaw: Uint8Array;
  readonly message: PreparedMessageContent;
  readonly expiresAt: number;
  readonly ownerProofHeaders?: readonly OrderedHeader[] | undefined;
  readonly ownerDelegation?: VerifiedOwnerDelegationBundle | undefined;
  readonly storedOwnerDelegation?: StoredOwnerDelegationRaw | undefined;
}

export interface ApprovedSend {
  readonly [ApprovedSym]: "Approved";
  readonly kind: "agent";
  readonly approvalId: string;
  readonly consumedAt: number;
  readonly actor: string;
  readonly agentDid: string;
  readonly sessionKey: string;
  readonly delegationCose: Uint8Array;
  readonly delegationExp: number;
  readonly agentPkRaw: Uint8Array;
  readonly message: PreparedMessageContent;
  readonly ownerProofHeaders?: readonly OrderedHeader[] | undefined;
  readonly ownerDelegation?: VerifiedOwnerDelegationBundle | undefined;
}

export interface RejectedSend {
  readonly [RejectedSym]: "Rejected";
  readonly approvalId: Ulid;
  readonly rejectedAt: number;
  readonly actor: string;
  readonly preparedDigest: Hex32;
}

export interface ExpiredSend {
  readonly [ExpiredSym]: "Expired";
  readonly approvalId: Ulid;
  readonly expiredAt: number;
  readonly preparedDigest: Hex32;
}

export interface PrepareMessageInput {
  readonly mailDomain: string;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly extraHeaders?: readonly OrderedHeader[] | undefined;
  readonly attachments?: readonly PreparedAttachmentRef[] | undefined;
  readonly mmMsgIdOverride?: string | undefined;
}

export interface StoredPendingApprovalPayload {
  readonly v: 1;
  readonly mmMsgId: string;
  readonly mailbox: string;
  readonly to: readonly string[];
  readonly cc: readonly string[];
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly extraHeaders: readonly OrderedHeader[];
  readonly attachments: readonly {
    readonly sha256: string;
    readonly contentType: string;
    readonly filename?: string | undefined;
  }[];
  readonly bodySha256Hex: string;
  readonly delegationCoseB64: string;
  readonly delegationExp: number;
  readonly agentPkRawB64: string;
  readonly iat: number;
  readonly ownerDelegation?: StoredOwnerDelegationRaw | undefined;
}

function containsControlChars(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c === 0x0d || c === 0x0a || c === 0x00) {
      return true;
    }
  }
  return false;
}

function validateExtraHeaders(
  headers: readonly OrderedHeader[],
): Result<readonly OrderedHeader[], PipelineError> {
  const out: OrderedHeader[] = [];
  const seenNames = new Set<string>();
  for (const h of headers) {
    const name = h.name.trim();
    if (name.length === 0 || !/^[A-Za-z0-9-]+$/.test(name)) {
      return err({
        code: "INVALID_HEADER",
        message: `invalid custom header name '${h.name}'`,
      });
    }
    const lower = name.toLowerCase();
    if (!ALLOWED_CALLER_EXTRA_HEADERS.has(lower)) {
      return err({
        code: "INVALID_HEADER",
        message: `header '${name}' is not in the outbound header allowlist (only In-Reply-To and References are permitted)`,
      });
    }
    if (seenNames.has(lower)) {
      return err({
        code: "INVALID_HEADER",
        message: `duplicate outbound header '${name}'`,
      });
    }
    seenNames.add(lower);
    if (containsControlChars(h.value)) {
      return err({
        code: "INVALID_HEADER",
        message: `header '${name}' value contains forbidden CR/LF/NUL`,
      });
    }
    const canonicalName = lower === "in-reply-to" ? "In-Reply-To" : "References";
    const valueBytes = utf8Encode(h.value).byteLength;
    if (valueBytes === 0 || valueBytes > MAX_CALLER_HEADER_VALUE_BYTES) {
      return err({
        code: "INVALID_HEADER",
        message: `header '${canonicalName}' value length ${valueBytes} out of bounds (1..${MAX_CALLER_HEADER_VALUE_BYTES} bytes)`,
      });
    }
    out.push({ name: canonicalName, value: h.value });
  }
  return ok(out);
}

/**
 * Compute canonical `prepared_digest` (`Hex32`) over EVERY caller-controlled field (P1-1):
 * `mailbox`, sorted `to`, sorted `cc`, decoded `subject`, `text`, `html`,
 * `mm-body-v1` hex, canonically sorted `extraHeaders`, and attachment hashes.
 *
 * Uses JSON serialization over canonicalized fields to eliminate delimiter collisions.
 * Intentionally excludes random `X-MM-Msg-Id` ULID and `iat` so identical logical
 * messages produce the same digest for idempotency and digest-bound approval checks.
 */
export async function computePreparedDigest(input: {
  readonly mailbox: MailboxAddr;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly decodedSubject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly extraHeaders: readonly OrderedHeader[];
  readonly bodySha256Hex: Hex32;
  readonly attachments: readonly PreparedAttachmentRef[];
}): Promise<Result<Hex32, PipelineError>> {
  const sortedTo = [...input.to].sort(compareUtf8Lex);
  const sortedCc = [...input.cc].sort(compareUtf8Lex);
  const sortedExtraHeaders = input.extraHeaders
    .map((h) => [h.name.trim().toLowerCase(), h.value] as const)
    .sort((a, b) => {
      const nameCmp = compareUtf8Lex(a[0], b[0]);
      return nameCmp !== 0 ? nameCmp : compareUtf8Lex(a[1], b[1]);
    });
  const attachmentTokens = input.attachments
    .map((a) => `${a.sha256}:${a.contentType.trim().toLowerCase()}`)
    .sort(compareUtf8Lex);

  const preimage = JSON.stringify({
    domain: PREPARED_DIGEST_DOMAIN,
    mailbox: input.mailbox,
    to: sortedTo,
    cc: sortedCc,
    subject: input.decodedSubject,
    text: input.text,
    html: input.html ?? null,
    bodySha256: input.bodySha256Hex,
    extraHeaders: sortedExtraHeaders,
    attachments: attachmentTokens,
  });

  const digestBytes = await sha256(utf8Encode(preimage));
  const hexRes = parseHex32(hexEncodeLower(digestBytes));
  if (!hexRes.ok) {
    return err({ code: "INVALID_BODY", message: "failed to brand prepared digest hex" });
  }
  return ok(hexRes.value);
}

async function buildPreparedMessageContent(
  mailbox: MailboxAddr,
  nowUnixSecs: number,
  input: PrepareMessageInput,
): Promise<Result<PreparedMessageContent, PipelineError>> {
  if (input.to.length === 0 && input.cc.length === 0) {
    return err({
      code: "INVALID_REQUEST",
      message: "at least one recipient in 'to' is required",
    });
  }
  if (input.to.length + input.cc.length > MAX_RECIPIENTS_PER_MESSAGE) {
    return err({
      code: "TOO_MANY_RECIPIENTS",
      message: `recipient count ${input.to.length + input.cc.length} exceeds Cloudflare cap of ${MAX_RECIPIENTS_PER_MESSAGE}`,
    });
  }
  if (input.subject.length > MAX_SUBJECT_CHARS) {
    return err({
      code: "INVALID_REQUEST",
      message: `subject exceeds ${MAX_SUBJECT_CHARS} characters`,
    });
  }
  // P2-8: Reject raw CR/LF/NUL BEFORE RFC 2047 decode as well as after decodeSubject.
  if (containsControlChars(input.subject)) {
    return err({
      code: "INVALID_REQUEST",
      message: "subject contains forbidden CR/LF/NUL character",
    });
  }
  const decodedSubjectRes = decodeSubject(input.subject);
  if (!decodedSubjectRes.ok) {
    return err({
      code: "INVALID_REQUEST",
      message: `invalid subject: ${decodedSubjectRes.error.message}`,
    });
  }
  if (containsControlChars(decodedSubjectRes.value)) {
    return err({
      code: "INVALID_REQUEST",
      message: "decoded subject contains forbidden CR/LF/NUL character",
    });
  }

  const extraHeadersRes = validateExtraHeaders(input.extraHeaders ?? []);
  if (!extraHeadersRes.ok) {
    return extraHeadersRes;
  }

  const attachments = input.attachments ?? [];
  const leaves: CanonicalMimeLeaf[] = [
    {
      contentType: "text/plain; charset=utf-8",
      charset: "utf-8",
      content: utf8Encode(input.text),
    },
  ];
  if (input.html !== undefined) {
    leaves.push({
      contentType: "text/html; charset=utf-8",
      charset: "utf-8",
      content: utf8Encode(input.html),
    });
  }
  for (const att of attachments) {
    leaves.push({
      contentType: att.contentType,
      content: att.contentBytes ?? utf8Encode(att.sha256),
    });
  }

  const bodyHashRes = await computeMmBodyV1Hash(leaves);
  if (!bodyHashRes.ok) {
    return err({
      code: "INVALID_BODY",
      message: `failed to compute mm-body-v1 hash: ${bodyHashRes.error.message}`,
    });
  }
  const bodyHexRes = parseHex32(hexEncodeLower(bodyHashRes.value));
  if (!bodyHexRes.ok) {
    return err({ code: "INVALID_BODY", message: "invalid body sha256 hex" });
  }

  const preparedDigestRes = await computePreparedDigest({
    mailbox,
    to: input.to,
    cc: input.cc,
    decodedSubject: decodedSubjectRes.value,
    text: input.text,
    ...(input.html !== undefined ? { html: input.html } : {}),
    extraHeaders: extraHeadersRes.value,
    bodySha256Hex: bodyHexRes.value,
    attachments,
  });
  if (!preparedDigestRes.ok) {
    return preparedDigestRes;
  }

  const emailActionDigestRes = await computeEmailSendActionDigestV1({
    from: mailbox,
    to: input.to,
    cc: input.cc,
    subject: decodedSubjectRes.value,
    bodySha256Hex: bodyHexRes.value,
  });
  if (!emailActionDigestRes.ok) {
    return err({ code: "INVALID_BODY", message: emailActionDigestRes.error.message });
  }

  const iat = Math.floor(nowUnixSecs);
  const msgUlid = generateUlid(iat * 1000);
  const mmMsgId = input.mmMsgIdOverride ?? `${msgUlid}@${input.mailDomain}`;

  return ok({
    mmMsgId,
    from: mailbox,
    to: Object.freeze([...input.to]),
    cc: Object.freeze([...input.cc]),
    subject: input.subject,
    decodedSubject: decodedSubjectRes.value,
    text: input.text,
    ...(input.html !== undefined ? { html: input.html } : {}),
    extraHeaders: Object.freeze([...extraHeadersRes.value]),
    attachments: Object.freeze([...attachments]),
    bodySha256: bodyHashRes.value,
    bodySha256Hex: bodyHexRes.value,
    preparedDigest: preparedDigestRes.value,
    emailActionDigest: emailActionDigestRes.value,
    iat,
  });
}

// ---------------------------------------------------------------------------
// Stage Transitions
// ---------------------------------------------------------------------------

/** Stage 1: `Received` */
export function receiveSendRequest(
  mailbox: MailboxAddr,
  rawBodyBytes: Uint8Array,
  nowUnixSecs: number,
): ReceivedSend {
  return Object.freeze({
    [ReceivedSym]: "Received" as const,
    mailbox,
    nowUnixSecs: Math.floor(nowUnixSecs),
    rawBodyBytes: new Uint8Array(rawBodyBytes),
  });
}

/** Stage 2: `Received → Authenticated` */
export function markAuthenticated(
  received: ReceivedSend,
  auth: VerifiedHttpSignature,
  sessionKey: string,
): AuthenticatedSend {
  return Object.freeze({
    [AuthenticatedSym]: "Authenticated" as const,
    mailbox: received.mailbox,
    nowUnixSecs: received.nowUnixSecs,
    rawBodyBytes: received.rawBodyBytes,
    auth,
    sessionKey,
  });
}

/** Stage 3: `Authenticated → DelegationVerified` */
export function markDelegationVerified(
  authenticated: AuthenticatedSend,
  delegation: VerifiedDelegation,
  delegationCose: Uint8Array,
): DelegationVerifiedSend {
  return Object.freeze({
    [DelegationVerifiedSym]: "DelegationVerified" as const,
    mailbox: authenticated.mailbox,
    nowUnixSecs: authenticated.nowUnixSecs,
    auth: authenticated.auth,
    sessionKey: authenticated.sessionKey,
    delegation,
    delegationCose: new Uint8Array(delegationCose),
  });
}

/** Stage 4: `DelegationVerified → Prepared` */
export async function prepareSendMessage(
  delegationVerified: DelegationVerifiedSend,
  input: PrepareMessageInput,
): Promise<Result<PreparedSend, PipelineError>> {
  const msgRes = await buildPreparedMessageContent(
    delegationVerified.mailbox,
    delegationVerified.nowUnixSecs,
    input,
  );
  if (!msgRes.ok) {
    return msgRes;
  }

  return ok(
    Object.freeze({
      [PreparedSym]: "Prepared" as const,
      mailbox: delegationVerified.mailbox,
      nowUnixSecs: delegationVerified.nowUnixSecs,
      auth: delegationVerified.auth,
      sessionKey: delegationVerified.sessionKey,
      delegation: delegationVerified.delegation,
      delegationCose: delegationVerified.delegationCose,
      message: msgRes.value,
    }),
  );
}

/** Attach verified `layr0-delegation-v1` / `layr0-approval-v1` wire headers onto a `PreparedSend`. */
export function attachOwnerProofToPrepared(
  prepared: PreparedSend,
  input: {
    readonly ownerProofHeaders: readonly OrderedHeader[];
    readonly ownerDelegation: VerifiedOwnerDelegationBundle;
  },
): PreparedSend {
  return Object.freeze({
    [PreparedSym]: "Prepared" as const,
    mailbox: prepared.mailbox,
    nowUnixSecs: prepared.nowUnixSecs,
    auth: prepared.auth,
    sessionKey: prepared.sessionKey,
    delegation: prepared.delegation,
    delegationCose: prepared.delegationCose,
    message: prepared.message,
    ownerProofHeaders: Object.freeze([...input.ownerProofHeaders]),
    ownerDelegation: input.ownerDelegation,
  });
}

/** Attach freshly re-verified `layr0-delegation-v1` wire headers onto a `PendingApprovalSend` at confirm time. */
export function attachOwnerProofToPending(
  pending: PendingApprovalSend,
  input: {
    readonly ownerProofHeaders: readonly OrderedHeader[];
    readonly ownerDelegation: VerifiedOwnerDelegationBundle;
  },
): PendingApprovalSend {
  return Object.freeze({
    [PendingApprovalSym]: "PendingApproval" as const,
    approvalId: pending.approvalId,
    agentDid: pending.agentDid,
    sessionKey: pending.sessionKey,
    delegationCose: pending.delegationCose,
    delegationExp: pending.delegationExp,
    agentPkRaw: pending.agentPkRaw,
    message: pending.message,
    expiresAt: pending.expiresAt,
    ownerProofHeaders: Object.freeze([...input.ownerProofHeaders]),
    ownerDelegation: input.ownerDelegation,
    ...(pending.storedOwnerDelegation !== undefined
      ? { storedOwnerDelegation: pending.storedOwnerDelegation }
      : {}),
  });
}

/** Stage 5: `Prepared → PolicyEvaluated` */
export function evaluateSendPolicy(
  prepared: PreparedSend,
  policyInputs: {
    readonly sessionTainted: boolean;
    readonly allRecipientsAllowlisted: boolean;
    readonly withinRateLimit: boolean;
    readonly consumedOwnerApproval?: ConsumedOwnerApprovalV1 | undefined;
  },
): PolicyEvaluatedSend {
  const consumed = policyInputs.consumedOwnerApproval;
  const approvalForDigestValid =
    consumed !== undefined &&
    isSealedConsumedOwnerApprovalV1(consumed) &&
    consumed.mailbox === prepared.mailbox &&
    consumed.verified.agentDid === prepared.auth.agentDid &&
    consumed.verified.actionKind === EMAIL_SEND_ACTION_KIND_V1 &&
    constantTimeStringEqual(consumed.verified.actionDigest, prepared.message.emailActionDigest);

  const context: AuthorizeContext = {
    delegationValid: true,
    actionClass: "send",
    sessionTainted: policyInputs.sessionTainted,
    allRecipientsAllowlisted: policyInputs.allRecipientsAllowlisted,
    withinRateLimit: policyInputs.withinRateLimit,
    approvalForDigestValid,
  };
  const decision = authorize(context);
  return Object.freeze({
    [PolicyEvaluatedSym]: "PolicyEvaluated" as const,
    prepared,
    context,
    decision,
  });
}

/** Stage 6a: `PolicyEvaluated → Cleared` (ONLY when `decision === "allow"` and NOT owner-approved). */
export function clearPolicyEvaluated(
  evaluated: PolicyEvaluatedSend,
): Result<AgentClearedSend, PipelineError> {
  if (evaluated.decision === "deny") {
    return err({ code: "POLICY_DENIED", message: "policy denied send" });
  }
  if (evaluated.decision === "deferred") {
    return err({ code: "RATE_LIMITED", message: "rate limit exceeded" });
  }
  if (evaluated.decision !== "allow") {
    return err({ code: "POLICY_DENIED", message: "send requires owner approval" });
  }
  if (evaluated.context.approvalForDigestValid) {
    return err({
      code: "POLICY_DENIED",
      message: "owner-approved sends must transition via approveWithOwnerApproval",
    });
  }
  const p = evaluated.prepared;
  return ok(
    Object.freeze({
      [ClearedSym]: "Cleared" as const,
      kind: "agent" as const,
      agentDid: p.auth.agentDid,
      delegationCose: p.delegationCose,
      delegationExp: p.delegation.payload.exp,
      agentPkRaw: new Uint8Array(p.delegation.verifiedMlDsa65Pk),
      message: p.message,
      sessionKey: p.sessionKey,
      context: evaluated.context,
      ...(p.ownerProofHeaders !== undefined ? { ownerProofHeaders: p.ownerProofHeaders } : {}),
      ...(p.ownerDelegation !== undefined ? { ownerDelegation: p.ownerDelegation } : {}),
    }),
  );
}

/**
 * Stage 6a-alt: `PolicyEvaluated → Approved` when cleared via a cryptographically verified
 * and atomically single-use-consumed `layr0-approval-v1` record (`ConsumedOwnerApprovalV1`).
 * Verifies constant-time equality directly against `prepared.message.emailActionDigest`
 * (sealed inside `PreparedSend` — zero trust in caller-supplied digests).
 */
export function approveWithOwnerApproval(
  evaluated: PolicyEvaluatedSend,
  consumed: ConsumedOwnerApprovalV1,
): Result<ApprovedSend, PipelineError> {
  if (evaluated.decision !== "allow" || !evaluated.context.approvalForDigestValid) {
    return err({ code: "POLICY_DENIED", message: "policy did not clear owner-approved send" });
  }
  const p = evaluated.prepared;
  if (
    !isSealedConsumedOwnerApprovalV1(consumed) ||
    consumed.mailbox !== p.mailbox ||
    consumed.verified.agentDid !== p.auth.agentDid ||
    consumed.verified.actionKind !== EMAIL_SEND_ACTION_KIND_V1 ||
    !constantTimeStringEqual(consumed.verified.actionDigest, p.message.emailActionDigest)
  ) {
    return err({
      code: "DIGEST_MISMATCH",
      message: "consumed owner approval does not match prepared send",
    });
  }
  return ok(
    Object.freeze({
      [ApprovedSym]: "Approved" as const,
      kind: "agent" as const,
      approvalId: consumed.verified.approval.id,
      consumedAt: consumed.consumedAt,
      actor: `owner:${consumed.verified.ownerDid}`,
      agentDid: p.auth.agentDid,
      sessionKey: p.sessionKey,
      delegationCose: p.delegationCose,
      delegationExp: p.delegation.payload.exp,
      agentPkRaw: new Uint8Array(p.delegation.verifiedMlDsa65Pk),
      message: p.message,
      ...(p.ownerProofHeaders !== undefined ? { ownerProofHeaders: p.ownerProofHeaders } : {}),
      ...(p.ownerDelegation !== undefined ? { ownerDelegation: p.ownerDelegation } : {}),
    }),
  );
}

/** Stage 6b: `PolicyEvaluated → PendingApproval` (ONLY when `decision === "pending_approval"`). */
export function holdForApproval(
  evaluated: PolicyEvaluatedSend,
  approval: ApprovalRecord,
): Result<PendingApprovalSend, PipelineError> {
  if (evaluated.decision !== "pending_approval") {
    return err({
      code: "POLICY_DENIED",
      message: `cannot transition to PendingApproval from decision '${evaluated.decision}'`,
    });
  }
  const p = evaluated.prepared;
  if (!constantTimeStringEqual(approval.preparedDigest, p.message.preparedDigest)) {
    return err({
      code: "DIGEST_MISMATCH",
      message: "approval record digest does not match prepared message digest",
    });
  }
  return ok(
    Object.freeze({
      [PendingApprovalSym]: "PendingApproval" as const,
      approvalId: approval.id,
      agentDid: p.auth.agentDid,
      sessionKey: p.sessionKey,
      delegationCose: p.delegationCose,
      delegationExp: p.delegation.payload.exp,
      agentPkRaw: new Uint8Array(p.delegation.verifiedMlDsa65Pk),
      message: p.message,
      expiresAt: approval.expiresAt,
      ...(p.ownerProofHeaders !== undefined ? { ownerProofHeaders: p.ownerProofHeaders } : {}),
      ...(p.ownerDelegation !== undefined
        ? {
            ownerDelegation: p.ownerDelegation,
            storedOwnerDelegation: {
              leaf: p.ownerDelegation.leaf,
              parents: p.ownerDelegation.parents,
            },
          }
        : {}),
    }),
  );
}

/** Serialize a `PreparedSend` for D1 `approvals.payload_json` storage. */
export function serializePendingApprovalPayload(prepared: PreparedSend): string {
  const m = prepared.message;
  const payload: StoredPendingApprovalPayload = {
    v: 1,
    mmMsgId: m.mmMsgId,
    mailbox: m.from,
    to: [...m.to],
    cc: [...m.cc],
    subject: m.subject,
    text: m.text,
    ...(m.html !== undefined ? { html: m.html } : {}),
    extraHeaders: [...m.extraHeaders],
    attachments: m.attachments.map((a) => ({
      sha256: a.sha256,
      contentType: a.contentType,
      ...(a.filename !== undefined ? { filename: a.filename } : {}),
    })),
    bodySha256Hex: m.bodySha256Hex,
    delegationCoseB64: base64UrlEncodeNoPad(prepared.delegationCose),
    delegationExp: prepared.delegation.payload.exp,
    agentPkRawB64: base64UrlEncodeNoPad(prepared.delegation.verifiedMlDsa65Pk),
    iat: m.iat,
    ...(prepared.ownerDelegation !== undefined
      ? {
          ownerDelegation: {
            leaf: prepared.ownerDelegation.leaf,
            parents: [...prepared.ownerDelegation.parents],
          },
        }
      : {}),
  };
  return JSON.stringify(payload);
}

/**
 * Rehydrate a `PendingApprovalSend` from a D1 `ApprovalRecord`, re-verifying
 * canonical `prepared_digest` integrity against `approval.preparedDigest` fail-closed.
 */
export async function restorePendingApproval(
  approval: ApprovalRecord,
  nowUnixSecs: number,
): Promise<Result<PendingApprovalSend, PipelineError>> {
  let rawObj: unknown;
  try {
    rawObj = JSON.parse(approval.payloadJson);
  } catch {
    return err({
      code: "INVALID_STORED_APPROVAL",
      message: "stored approval payload_json is not valid JSON",
    });
  }
  if (rawObj === null || typeof rawObj !== "object") {
    return err({
      code: "INVALID_STORED_APPROVAL",
      message: "stored approval payload_json must be an object",
    });
  }
  const obj: Record<string, unknown> = Object.fromEntries(Object.entries(rawObj));
  const v = obj["v"];
  const mmMsgId = obj["mmMsgId"];
  const rawMailbox = obj["mailbox"];
  const rawTo = obj["to"];
  const rawCc = obj["cc"];
  const subject = obj["subject"];
  const text = obj["text"];
  const rawHtml = obj["html"];
  const rawExtra = obj["extraHeaders"];
  const rawAtts = obj["attachments"];
  const delegationCoseB64 = obj["delegationCoseB64"];
  const delegationExp = obj["delegationExp"];
  const agentPkRawB64 = obj["agentPkRawB64"];

  if (
    v !== 1 ||
    typeof mmMsgId !== "string" ||
    typeof rawMailbox !== "string" ||
    !Array.isArray(rawTo) ||
    !Array.isArray(rawCc) ||
    typeof subject !== "string" ||
    typeof text !== "string" ||
    (rawHtml !== undefined && typeof rawHtml !== "string") ||
    !Array.isArray(rawExtra) ||
    !Array.isArray(rawAtts) ||
    typeof delegationCoseB64 !== "string" ||
    typeof delegationExp !== "number" ||
    !Number.isSafeInteger(delegationExp) ||
    typeof agentPkRawB64 !== "string"
  ) {
    return err({
      code: "INVALID_STORED_APPROVAL",
      message: "stored approval payload missing or malformed fields",
    });
  }

  const mbRes = parseMailboxAddr(rawMailbox);
  if (!mbRes.ok || mbRes.value !== approval.mailbox) {
    return err({
      code: "INVALID_STORED_APPROVAL",
      message: "stored approval mailbox mismatch",
    });
  }

  const to: AddrSpec[] = [];
  for (const item of rawTo) {
    if (typeof item !== "string") {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored 'to' entry" });
    }
    const p = parseAddrSpec(item);
    if (!p.ok) {
      return err({ code: "INVALID_STORED_APPROVAL", message: p.error.message });
    }
    to.push(p.value);
  }

  const cc: AddrSpec[] = [];
  for (const item of rawCc) {
    if (typeof item !== "string") {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored 'cc' entry" });
    }
    const p = parseAddrSpec(item);
    if (!p.ok) {
      return err({ code: "INVALID_STORED_APPROVAL", message: p.error.message });
    }
    cc.push(p.value);
  }

  const extraHeaders: OrderedHeader[] = [];
  for (const rawItem of rawExtra) {
    const item: unknown = rawItem;
    if (item === null || typeof item !== "object") {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored extraHeader" });
    }
    const hRec: Record<string, unknown> = Object.fromEntries(Object.entries(item));
    const hName = hRec["name"];
    const hVal = hRec["value"];
    if (typeof hName !== "string" || typeof hVal !== "string") {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored extraHeader entry" });
    }
    extraHeaders.push({ name: hName, value: hVal });
  }

  const attachments: PreparedAttachmentRef[] = [];
  for (const rawItem of rawAtts) {
    const item: unknown = rawItem;
    if (item === null || typeof item !== "object") {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored attachment" });
    }
    const aRec: Record<string, unknown> = Object.fromEntries(Object.entries(item));
    const rawSha = aRec["sha256"];
    const contentType = aRec["contentType"];
    const filename = aRec["filename"];
    if (
      typeof rawSha !== "string" ||
      typeof contentType !== "string" ||
      (filename !== undefined && typeof filename !== "string")
    ) {
      return err({ code: "INVALID_STORED_APPROVAL", message: "invalid stored attachment fields" });
    }
    const shaRes = parseHex32(rawSha);
    if (!shaRes.ok) {
      return err({ code: "INVALID_STORED_APPROVAL", message: shaRes.error.message });
    }
    attachments.push({
      sha256: shaRes.value,
      contentType,
      ...(filename !== undefined ? { filename } : {}),
    });
  }

  const delegationCoseRes = base64UrlDecodeNoPad(delegationCoseB64);
  const agentPkRes = base64UrlDecodeNoPad(agentPkRawB64);
  if (!delegationCoseRes.ok || !agentPkRes.ok || agentPkRes.value.byteLength !== MLDSA65_PK_RAW_BYTES) {
    return err({
      code: "INVALID_STORED_APPROVAL",
      message: "invalid stored delegation COSE or agent ML-DSA-65 public key",
    });
  }

  const atIdx = mbRes.value.indexOf("@");
  const mailDomain = atIdx >= 0 ? mbRes.value.slice(atIdx + 1) : "agents.multimail.dev";
  const preparedMsgRes = await buildPreparedMessageContent(mbRes.value, nowUnixSecs, {
    mailDomain,
    to,
    cc,
    subject,
    text,
    ...(rawHtml !== undefined ? { html: rawHtml } : {}),
    extraHeaders,
    attachments,
    mmMsgIdOverride: mmMsgId,
  });
  if (!preparedMsgRes.ok) {
    return preparedMsgRes;
  }

  // Re-verify exact digest binding (fail-closed against D1 payload tampering).
  if (!constantTimeStringEqual(preparedMsgRes.value.preparedDigest, approval.preparedDigest)) {
    return err({
      code: "DIGEST_MISMATCH",
      message: "recomputed prepared_digest does not match stored approval prepared_digest",
    });
  }

  let storedOwnerDelegation: StoredOwnerDelegationRaw | undefined;
  const rawOwnerDlg = obj["ownerDelegation"];
  if (rawOwnerDlg !== undefined) {
    if (rawOwnerDlg === null || typeof rawOwnerDlg !== "object" || Array.isArray(rawOwnerDlg)) {
      return err({
        code: "INVALID_STORED_APPROVAL",
        message: "invalid stored ownerDelegation field",
      });
    }
    const odRec: Record<string, unknown> = Object.fromEntries(Object.entries(rawOwnerDlg));
    const leafRes = validateDelegationV1(odRec["leaf"]);
    if (!leafRes.ok) {
      return err({
        code: "INVALID_STORED_APPROVAL",
        message: `invalid stored ownerDelegation leaf: ${leafRes.error.message}`,
      });
    }
    const rawParents = odRec["parents"];
    const parents: DelegationRecordV1[] = [];
    if (rawParents !== undefined) {
      if (!Array.isArray(rawParents) || rawParents.length > MAX_PARENT_CANDIDATES_V1) {
        return err({
          code: "INVALID_STORED_APPROVAL",
          message: "invalid stored ownerDelegation parents",
        });
      }
      for (const rawParent of rawParents) {
        const pRes = validateDelegationV1(rawParent);
        if (!pRes.ok) {
          return err({
            code: "INVALID_STORED_APPROVAL",
            message: `invalid stored ownerDelegation parent: ${pRes.error.message}`,
          });
        }
        parents.push(pRes.value);
      }
    }
    storedOwnerDelegation = {
      leaf: leafRes.value,
      parents: Object.freeze(parents),
    };
  }

  return ok(
    Object.freeze({
      [PendingApprovalSym]: "PendingApproval" as const,
      approvalId: approval.id,
      agentDid: approval.agentDid,
      sessionKey: approval.sessionKey,
      delegationCose: delegationCoseRes.value,
      delegationExp,
      agentPkRaw: agentPkRes.value,
      message: preparedMsgRes.value,
      expiresAt: approval.expiresAt,
      ...(storedOwnerDelegation !== undefined ? { storedOwnerDelegation } : {}),
    }),
  );
}

/** Stage 6c: `PendingApproval → Approved` (after atomic D1 consumption). */
export function approvePendingSend(
  pending: PendingApprovalSend,
  consumption: { readonly id: Ulid; readonly consumedAt: number; readonly actor: string },
): Result<ApprovedSend, PipelineError> {
  if (!constantTimeStringEqual(consumption.id, pending.approvalId)) {
    return err({ code: "DIGEST_MISMATCH", message: "consumed approval id mismatch" });
  }
  return ok(
    Object.freeze({
      [ApprovedSym]: "Approved" as const,
      kind: "agent" as const,
      approvalId: pending.approvalId,
      consumedAt: consumption.consumedAt,
      actor: consumption.actor,
      agentDid: pending.agentDid,
      sessionKey: pending.sessionKey,
      delegationCose: pending.delegationCose,
      delegationExp: pending.delegationExp,
      agentPkRaw: pending.agentPkRaw,
      message: pending.message,
      ...(pending.ownerProofHeaders !== undefined
        ? { ownerProofHeaders: pending.ownerProofHeaders }
        : {}),
      ...(pending.ownerDelegation !== undefined
        ? { ownerDelegation: pending.ownerDelegation }
        : {}),
    }),
  );
}

/** Stage 6d: `PendingApproval → Rejected` */
export function rejectPendingSend(
  pending: PendingApprovalSend,
  rejectedAt: number,
  actor: string,
): RejectedSend {
  return Object.freeze({
    [RejectedSym]: "Rejected" as const,
    approvalId: pending.approvalId,
    rejectedAt: Math.floor(rejectedAt),
    actor,
    preparedDigest: pending.message.preparedDigest,
  });
}

/** Stage 6e: `PendingApproval → Expired` */
export function expirePendingSend(pending: PendingApprovalSend, nowUnixSecs: number): ExpiredSend {
  return Object.freeze({
    [ExpiredSym]: "Expired" as const,
    approvalId: pending.approvalId,
    expiredAt: Math.floor(nowUnixSecs),
    preparedDigest: pending.message.preparedDigest,
  });
}

/**
 * Construct a `SystemClearedSend` token for uniform `X-MM-Proof` v4 signed
 * system notifications (approval requests sent to the mailbox owner).
 */
export async function prepareSystemClearedSend(input: {
  readonly serviceDid: string;
  readonly systemFrom: MailboxAddr;
  readonly ownerEmail: AddrSpec;
  readonly mailDomain: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly nowUnixSecs: number;
}): Promise<Result<SystemClearedSend, PipelineError>> {
  const msgRes = await buildPreparedMessageContent(input.systemFrom, input.nowUnixSecs, {
    mailDomain: input.mailDomain,
    to: [input.ownerEmail],
    cc: [],
    subject: input.subject,
    text: input.text,
    ...(input.html !== undefined ? { html: input.html } : {}),
    extraHeaders: [],
    attachments: [],
  });
  if (!msgRes.ok) {
    return msgRes;
  }
  return ok(
    Object.freeze({
      [ClearedSym]: "Cleared" as const,
      kind: "system" as const,
      serviceDid: input.serviceDid,
      message: msgRes.value,
    }),
  );
}
