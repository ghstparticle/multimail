/**
 * Stage 7 of the inbound typestate pipeline (`Envelope`) & versioned
 * `UntrustedEmailEnvelope` (`schema: "multimail.v2.untrusted-email/1"`, R-I8).
 *
 * Security invariants:
 * - Discriminated union statically enforces
 *   `provenance === "verified_agent_mldsa65" ⇔ trust_tier === "verified_agent_mldsa65"`.
 * - Builder accepts ONLY a sealed `Tiered` typestate (never raw unparsed bytes).
 * - Attachments ALWAYS use sanitized `SafeFilename` and content-addressed R2
 *   quarantine keys `quarantine/<mailbox>/<sha256>` (NEVER keyed by filename!).
 * - Runtime validator strictly rejects unknown fields and verifies the provenance/tier
 *   biconditional invariant.
 */

import {
  formatIsoUtc,
  makeQuarantineKey,
  makeRawKey,
  parseAddrSpec,
  parseHex32,
  parseIsoUtc,
  parseMailboxAddr,
  parseSafeFilename,
  parseUlid,
  type AddrSpec,
  type Hex32,
  type IsoUtc,
  type Kid,
  type MailboxAddr,
  type QuarantineKey,
  type RawKey,
  type SafeFilename,
  type Ulid,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import type { CfAuthResults } from "./auth-results.ts";
import type { ProofInvalidCode } from "./proof-stage.ts";
import type { TaintFlag, Tiered, TrustTier } from "./tier.ts";

export const UNTRUSTED_EMAIL_ENVELOPE_SCHEMA = "multimail.v2.untrusted-email/1";

export type ProofEnvelopeSummary =
  | {
      readonly status: "verified";
      readonly version: 4;
      readonly svc_did: string;
      readonly agent_did: string;
      readonly bound_from: AddrSpec;
      readonly bound_to: readonly AddrSpec[];
      readonly bound_cc: readonly AddrSpec[];
      readonly msg_sha256: Hex32;
      readonly dlg_hash: Kid;
      readonly kid: Kid;
      readonly iat: number;
      readonly exp: number;
      readonly verified_offline_pk: boolean;
    }
  | {
      readonly status: "expired";
      readonly reason_code: string;
      readonly message: string;
    }
  | {
      readonly status: "invalid";
      readonly reason_code: ProofInvalidCode;
      readonly message: string;
    };

export type OwnerApprovalEnvelopeStatus =
  | { readonly status: "absent" }
  | {
      readonly status: "verified";
      readonly approval_id: string;
      readonly action_kind: string;
      readonly action_digest: string;
      readonly nonce: string;
      readonly issued_at: number;
      readonly expires_at: number;
    }
  | {
      readonly status: "invalid";
      readonly reason_code: string;
      readonly message: string;
    };

export type OwnerDelegationEnvelopeSummary =
  | {
      readonly owner_delegation_verified: true;
      readonly owner_did: string;
      readonly subject_did: string;
      readonly leaf_digest: string;
      readonly depth: number;
      readonly capabilities: readonly string[];
      readonly requires_approval: boolean;
      readonly effective_not_before: number;
      readonly effective_expires_at: number;
      readonly approval_verified: boolean;
      readonly approval: OwnerApprovalEnvelopeStatus;
    }
  | {
      readonly owner_delegation_verified: false;
      readonly approval_verified: false;
      readonly reason_code: string;
      readonly message: string;
    };

export interface EnvelopeAttachment {
  readonly sha256: Hex32;
  readonly size: number;
  readonly declared_type: string;
  readonly sniffed_type: string;
  readonly filename: SafeFilename;
  readonly r2_key: QuarantineKey;
  readonly state: "quarantined";
}

export interface EnvelopeHeaders {
  readonly from: AddrSpec;
  readonly from_display?: string | undefined;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly date_raw: string;
  readonly message_id: string;
  readonly in_reply_to?: string | undefined;
  readonly references: readonly string[];
}

interface UntrustedEmailEnvelopeBase {
  readonly schema: typeof UNTRUSTED_EMAIL_ENVELOPE_SCHEMA;
  readonly id: Ulid;
  readonly mailbox: MailboxAddr;
  readonly received_at: IsoUtc;
  readonly taint_flags: readonly TaintFlag[];
  readonly auth: {
    readonly cf: CfAuthResults | "unavailable";
    readonly proof: ProofEnvelopeSummary | "absent";
    readonly owner_delegation?: OwnerDelegationEnvelopeSummary | undefined;
  };
  readonly headers: EnvelopeHeaders;
  readonly text_body: string | null;
  readonly html_sanitized: string | null;
  readonly attachments: readonly EnvelopeAttachment[];
  readonly raw: {
    readonly r2_key: RawKey;
    readonly sha256: Hex32;
    readonly size: number;
  };
}

export type VerifiedAgentEnvelope = UntrustedEmailEnvelopeBase & {
  readonly provenance: "verified_agent_mldsa65";
  readonly trust_tier: "verified_agent_mldsa65";
};

export type UnverifiedExternalEnvelope = UntrustedEmailEnvelopeBase & {
  readonly provenance: "untrusted_external";
  readonly trust_tier: "verified_domain_dkim" | "unverified_external";
};

/**
 * Discriminated union guaranteeing:
 * `provenance === "verified_agent_mldsa65" ⇔ trust_tier === "verified_agent_mldsa65"`.
 */
export type UntrustedEmailEnvelope = VerifiedAgentEnvelope | UnverifiedExternalEnvelope;

// ---------------------------------------------------------------------------
// Stage 7 Typestate: `Envelope` (constructible ONLY from `Tiered`)
// ---------------------------------------------------------------------------

const ENVELOPE_SEAL = Symbol("Envelope");

export class Envelope {
  private readonly _stageTag: typeof ENVELOPE_SEAL;
  readonly stage = "Envelope";
  readonly tieredStage: Tiered;
  readonly value: UntrustedEmailEnvelope;
  readonly proofIdHex?: Hex32 | undefined;

  constructor(
    seal: typeof ENVELOPE_SEAL,
    tieredStage: Tiered,
    value: UntrustedEmailEnvelope,
    proofIdHex: Hex32 | undefined,
  ) {
    if (seal !== ENVELOPE_SEAL) {
      throw new Error("Envelope can only be constructed by buildEnvelopeStage");
    }
    this._stageTag = seal;
    this.tieredStage = tieredStage;
    this.value = value;
    this.proofIdHex = proofIdHex;
  }

  get isSealedEnvelope(): boolean {
    return this._stageTag === ENVELOPE_SEAL;
  }
}

/**
 * Typestate transition `Tiered → Envelope`.
 */
export function buildEnvelopeStage(tiered: Tiered, id: Ulid): Envelope {
  if (!tiered.isSealedTiered) {
    throw new Error("invalid Tiered typestate");
  }

  const proofStage = tiered.proofStage;
  const authStage = proofStage.authStage;
  const mimeStage = authStage.mimeStage;
  const headersStage = mimeStage.headersStage;
  const raw = headersStage.raw;
  const hdrs = headersStage.parsedHeaders;

  const receivedAt = formatIsoUtc(raw.receivedAtMs);
  const rawKey = makeRawKey(raw.rcptTo, id);

  let proofSummary: ProofEnvelopeSummary | "absent";
  let proofIdHex: Hex32 | undefined;
  const status = proofStage.proofStatus;
  if (status.kind === "absent") {
    proofSummary = "absent";
  } else if (status.kind === "verified") {
    proofIdHex = status.proof.serviceClaim.msg;
    proofSummary = {
      status: "verified",
      version: status.proof.manifest.version,
      svc_did: status.proof.manifest.svcDid,
      agent_did: status.proof.manifest.agentDid,
      bound_from: status.proof.boundFrom,
      bound_to: status.proof.boundTo,
      bound_cc: status.proof.boundCc,
      msg_sha256: status.proof.serviceClaim.msg,
      dlg_hash: status.proof.serviceClaim.dlgHash,
      kid: status.proof.delegation.kid,
      iat: status.proof.serviceClaim.iat,
      exp: status.proof.serviceClaim.exp,
      verified_offline_pk: status.proof.verifiedOfflinePk,
    };
  } else if (status.kind === "expired") {
    proofSummary = {
      status: "expired",
      reason_code: status.code,
      message: status.message,
    };
  } else {
    proofSummary = {
      status: "invalid",
      reason_code: status.code,
      message: status.message,
    };
  }

  const attachments: EnvelopeAttachment[] = mimeStage.mime.attachments.map((att) => ({
    sha256: att.sha256,
    size: att.size,
    declared_type: att.declaredType,
    sniffed_type: att.sniffedType,
    filename: att.filename,
    r2_key: makeQuarantineKey(raw.rcptTo, att.sha256),
    state: "quarantined",
  }));

  let ownerDelegationSummary: OwnerDelegationEnvelopeSummary | undefined;
  const ownerStatus = proofStage.ownerDelegationStatus;
  if (ownerStatus.kind !== "absent") {
    if (tiered.tier !== "verified_agent_mldsa65") {
      // Fail-closed invariant: never mark owner_delegation_verified unless the final
      // envelope tier is verified_agent_mldsa65 (e.g. rejects replay/unaddressed downgrades).
      ownerDelegationSummary = {
        owner_delegation_verified: false,
        approval_verified: false,
        reason_code:
          ownerStatus.kind === "invalid" ? ownerStatus.code : "PROOF_TIER_NOT_VERIFIED",
        message:
          ownerStatus.kind === "invalid"
            ? ownerStatus.message
            : "owner delegation cannot be verified when message trust_tier is not verified_agent_mldsa65",
      };
    } else if (ownerStatus.kind === "invalid") {
      ownerDelegationSummary = {
        owner_delegation_verified: false,
        approval_verified: false,
        reason_code: ownerStatus.code,
        message: ownerStatus.message,
      };
    } else {
      let approvalSummary: OwnerApprovalEnvelopeStatus;
      if (ownerStatus.approvalStatus.kind === "absent") {
        approvalSummary = { status: "absent" };
      } else if (ownerStatus.approvalStatus.kind === "verified") {
        const va = ownerStatus.approvalStatus.verified;
        approvalSummary = {
          status: "verified",
          approval_id: va.approval.id,
          action_kind: va.actionKind,
          action_digest: va.actionDigest,
          nonce: va.nonce,
          issued_at: va.approval.issued_at,
          expires_at: va.approval.expires_at,
        };
      } else {
        approvalSummary = {
          status: "invalid",
          reason_code: ownerStatus.approvalStatus.code,
          message: ownerStatus.approvalStatus.message,
        };
      }

      ownerDelegationSummary = {
        owner_delegation_verified: true,
        owner_did: ownerStatus.chain.rootOwnerDid,
        subject_did: ownerStatus.chain.subjectDid,
        leaf_digest: ownerStatus.chain.leafDigest,
        depth: ownerStatus.chain.depth,
        capabilities: Object.freeze(ownerStatus.chain.effectiveScopes.map((s) => s.capability)),
        requires_approval: ownerStatus.matchedScope.requires_approval,
        effective_not_before: ownerStatus.chain.effectiveNotBefore,
        effective_expires_at: ownerStatus.chain.effectiveExpiresAt,
        approval_verified: ownerStatus.approvalStatus.kind === "verified",
        approval: approvalSummary,
      };
    }
  }

  const base: UntrustedEmailEnvelopeBase = {
    schema: UNTRUSTED_EMAIL_ENVELOPE_SCHEMA,
    id,
    mailbox: raw.rcptTo,
    received_at: receivedAt,
    taint_flags: tiered.taintFlags,
    auth: {
      cf: authStage.cfAuth,
      proof: proofSummary,
      ...(ownerDelegationSummary !== undefined ? { owner_delegation: ownerDelegationSummary } : {}),
    },
    headers: {
      from: hdrs.from,
      ...(hdrs.fromDisplay !== undefined ? { from_display: hdrs.fromDisplay } : {}),
      to: hdrs.to,
      cc: hdrs.cc,
      subject: hdrs.subject,
      date_raw: hdrs.dateRaw,
      message_id: hdrs.messageId,
      ...(hdrs.inReplyTo !== undefined ? { in_reply_to: hdrs.inReplyTo } : {}),
      references: hdrs.references,
    },
    text_body: mimeStage.mime.textBody,
    html_sanitized: mimeStage.mime.htmlSanitized,
    attachments: Object.freeze(attachments),
    raw: {
      r2_key: rawKey,
      sha256: raw.rawSha256,
      size: raw.size,
    },
  };

  let envelope: UntrustedEmailEnvelope;
  if (tiered.tier === "verified_agent_mldsa65") {
    envelope = {
      ...base,
      provenance: "verified_agent_mldsa65",
      trust_tier: "verified_agent_mldsa65",
    };
  } else {
    const nonAgentTier: "verified_domain_dkim" | "unverified_external" = tiered.tier;
    envelope = {
      ...base,
      provenance: "untrusted_external",
      trust_tier: nonAgentTier,
    };
  }

  return new Envelope(ENVELOPE_SEAL, tiered, envelope, proofIdHex);
}

// ---------------------------------------------------------------------------
// Strict Runtime Validator (rejects unknown top-level keys & enforces biconditional)
// ---------------------------------------------------------------------------

const ALLOWED_ENVELOPE_KEYS = new Set<string>([
  "schema",
  "id",
  "mailbox",
  "received_at",
  "provenance",
  "trust_tier",
  "taint_flags",
  "auth",
  "headers",
  "text_body",
  "html_sanitized",
  "attachments",
  "raw",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export type EnvelopeValidationError = {
  readonly code: "INVALID_ENVELOPE";
  readonly message: string;
};

/**
 * Runtime structural validator for serialized `UntrustedEmailEnvelope` payloads.
 * Strictly rejects unknown keys and checks:
 * - `schema === "multimail.v2.untrusted-email/1"`
 * - `provenance === "verified_agent_mldsa65" ⇔ trust_tier === "verified_agent_mldsa65"`
 * - Valid branded `id`, `mailbox`, `received_at`, `raw.sha256`, `raw.r2_key`,
 *   `headers.from`, and attachment `sha256`/`filename`/`r2_key` (`quarantine/<mailbox>/<sha256>`).
 */
export function validateUntrustedEmailEnvelope(
  input: unknown,
): Result<true, EnvelopeValidationError> {
  if (!isRecord(input)) {
    return err({ code: "INVALID_ENVELOPE", message: "envelope must be a JSON object" });
  }
  for (const key of Object.keys(input)) {
    if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
      return err({ code: "INVALID_ENVELOPE", message: `unknown envelope key '${key}'` });
    }
  }
  if (input["schema"] !== UNTRUSTED_EMAIL_ENVELOPE_SCHEMA) {
    return err({ code: "INVALID_ENVELOPE", message: "unexpected envelope schema version" });
  }
  if (typeof input["id"] !== "string" || !parseUlid(input["id"]).ok) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid envelope ULID" });
  }
  const mailboxRaw = input["mailbox"];
  if (typeof mailboxRaw !== "string") {
    return err({ code: "INVALID_ENVELOPE", message: "missing mailbox" });
  }
  const mailboxRes = parseMailboxAddr(mailboxRaw);
  if (!mailboxRes.ok) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid mailbox address" });
  }
  if (typeof input["received_at"] !== "string" || !parseIsoUtc(input["received_at"]).ok) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid received_at timestamp" });
  }

  const provenance = input["provenance"];
  const trustTier = input["trust_tier"];
  const validTier: boolean =
    trustTier === "verified_agent_mldsa65" ||
    trustTier === "verified_domain_dkim" ||
    trustTier === "unverified_external";
  if (!validTier) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid trust_tier" });
  }
  if (provenance !== "verified_agent_mldsa65" && provenance !== "untrusted_external") {
    return err({ code: "INVALID_ENVELOPE", message: "invalid provenance" });
  }
  const isVerifiedAgentProv = provenance === "verified_agent_mldsa65";
  const isVerifiedAgentTier = trustTier === "verified_agent_mldsa65";
  if (isVerifiedAgentProv !== isVerifiedAgentTier) {
    return err({
      code: "INVALID_ENVELOPE",
      message: `provenance (${provenance}) violates biconditional with trust_tier (${String(trustTier)})`,
    });
  }

  if (!Array.isArray(input["taint_flags"])) {
    return err({ code: "INVALID_ENVELOPE", message: "taint_flags must be an array" });
  }
  for (const tf of input["taint_flags"]) {
    if (typeof tf !== "string") {
      return err({ code: "INVALID_ENVELOPE", message: "taint_flags entries must be strings" });
    }
  }

  if (!isRecord(input["auth"])) {
    return err({ code: "INVALID_ENVELOPE", message: "auth must be an object" });
  }
  const ownerDlg = input["auth"]["owner_delegation"];
  if (ownerDlg !== undefined) {
    if (!isRecord(ownerDlg)) {
      return err({ code: "INVALID_ENVELOPE", message: "auth.owner_delegation must be an object" });
    }
    const verified = ownerDlg["owner_delegation_verified"];
    const appVerified = ownerDlg["approval_verified"];
    if (typeof verified !== "boolean" || typeof appVerified !== "boolean") {
      return err({
        code: "INVALID_ENVELOPE",
        message: "auth.owner_delegation booleans missing or malformed",
      });
    }
    if (verified) {
      if (!isVerifiedAgentTier) {
        return err({
          code: "INVALID_ENVELOPE",
          message: "owner_delegation_verified=true requires trust_tier=verified_agent_mldsa65",
        });
      }
      if (
        typeof ownerDlg["owner_did"] !== "string" ||
        typeof ownerDlg["subject_did"] !== "string" ||
        typeof ownerDlg["leaf_digest"] !== "string" ||
        !Array.isArray(ownerDlg["capabilities"]) ||
        typeof ownerDlg["requires_approval"] !== "boolean" ||
        !isRecord(ownerDlg["approval"])
      ) {
        return err({
          code: "INVALID_ENVELOPE",
          message: "verified auth.owner_delegation missing required fields",
        });
      }
      const approvalObj = ownerDlg["approval"];
      if (appVerified !== (approvalObj["status"] === "verified")) {
        return err({
          code: "INVALID_ENVELOPE",
          message: "auth.owner_delegation approval_verified disagrees with approval.status",
        });
      }
    } else {
      if (appVerified) {
        return err({
          code: "INVALID_ENVELOPE",
          message: "approval_verified cannot be true when owner_delegation_verified is false",
        });
      }
      if (typeof ownerDlg["reason_code"] !== "string" || typeof ownerDlg["message"] !== "string") {
        return err({
          code: "INVALID_ENVELOPE",
          message: "invalid auth.owner_delegation must include reason_code and message",
        });
      }
    }
  }

  if (!isRecord(input["headers"])) {
    return err({ code: "INVALID_ENVELOPE", message: "headers must be an object" });
  }
  if (
    typeof input["headers"]["from"] !== "string" ||
    !parseAddrSpec(input["headers"]["from"]).ok
  ) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid headers.from" });
  }
  if (typeof input["headers"]["subject"] !== "string") {
    return err({ code: "INVALID_ENVELOPE", message: "headers.subject must be a string" });
  }
  if (input["text_body"] !== null && typeof input["text_body"] !== "string") {
    return err({ code: "INVALID_ENVELOPE", message: "text_body must be string or null" });
  }
  if (input["html_sanitized"] !== null && typeof input["html_sanitized"] !== "string") {
    return err({ code: "INVALID_ENVELOPE", message: "html_sanitized must be string or null" });
  }

  if (!isRecord(input["raw"])) {
    return err({ code: "INVALID_ENVELOPE", message: "raw must be an object" });
  }
  const rawSha = input["raw"]["sha256"];
  if (typeof rawSha !== "string" || !parseHex32(rawSha).ok) {
    return err({ code: "INVALID_ENVELOPE", message: "invalid raw.sha256" });
  }
  const expectedRawKey = `raw/${mailboxRes.value}/${input["id"]}.eml`;
  if (input["raw"]["r2_key"] !== expectedRawKey) {
    return err({ code: "INVALID_ENVELOPE", message: "raw.r2_key must equal raw/<mailbox>/<ulid>.eml" });
  }

  if (!Array.isArray(input["attachments"])) {
    return err({ code: "INVALID_ENVELOPE", message: "attachments must be an array" });
  }
  for (const att of input["attachments"]) {
    if (!isRecord(att)) {
      return err({ code: "INVALID_ENVELOPE", message: "attachment must be an object" });
    }
    const sha = att["sha256"];
    if (typeof sha !== "string") {
      return err({ code: "INVALID_ENVELOPE", message: "attachment missing sha256" });
    }
    const shaRes = parseHex32(sha);
    if (!shaRes.ok) {
      return err({ code: "INVALID_ENVELOPE", message: "invalid attachment sha256" });
    }
    const fn = att["filename"];
    if (typeof fn !== "string" || !parseSafeFilename(fn).ok) {
      return err({ code: "INVALID_ENVELOPE", message: "invalid attachment SafeFilename" });
    }
    const expectedKey = makeQuarantineKey(mailboxRes.value, shaRes.value);
    if (att["r2_key"] !== expectedKey) {
      return err({
        code: "INVALID_ENVELOPE",
        message: "attachment r2_key must be content-addressed quarantine/<mailbox>/<sha256>",
      });
    }
    if (att["state"] !== "quarantined") {
      return err({ code: "INVALID_ENVELOPE", message: "inbound attachment state must be quarantined" });
    }
  }

  return ok(true);
}

/**
 * Helper predicate for tests & runtime assertions checking the envelope invariant.
 */
export function checkProvenanceTierBiconditional(
  provenance: UntrustedEmailEnvelope["provenance"],
  tier: TrustTier,
): boolean {
  return (provenance === "verified_agent_mldsa65") === (tier === "verified_agent_mldsa65");
}
