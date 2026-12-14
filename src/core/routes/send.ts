/**
 * Send & Owner Approval API routes + `SEND_RETRY_QUEUE` consumer for `mmv2-core` (PR3b):
 * - `POST /v2/mailboxes/:addr/messages`
 * - `GET  /v2/approvals/:id`            (read-only preview, ZERO state change; HTML or JSON)
 * - `POST /v2/approvals/:id/confirm`    (action-bound HMAC verify -> delegation+DID re-verify -> atomic consume -> sign -> send once)
 * - `POST /v2/approvals/:id/reject`     (action-bound HMAC verify -> atomic reject; 409 on repeat)
 * - `queue(batch)`                      (`SEND_RETRY_QUEUE` consumer with DO idempotency guard)
 *
 * Security contracts:
 * - Strict typestate chain:
 *   `Received → Authenticated → DelegationVerified → Prepared → PolicyEvaluated →`
 *   `(Cleared | PendingApproval → Approved | Rejected | Expired) → Signed → Submitted → (Accepted | TransportFailed)`.
 * - Fail closed (`503`) if `SERVICE_MLDSA_SEED` is missing/invalid.
 * - Reject `Bcc` (`400`), unsupported non-empty `attachments` (`400`), non-allowlisted headers (`400`),
 *   and CR/LF/NUL or RFC-2047 control-decoding `subject` (`400`).
 * - Single atomic `AgentDO.checkAndReserve(sessionKey, now, preparedDigest, limits)` reading
 *   strictly `.tainted`, deduplicating `'accepted'` (`202 idempotent`), and rejecting in-flight
 *   `'reserved' | 'submitted' | 'queued_for_retry'` with `409 Conflict`.
 * - Refuse emailing approval links to any agent-readable mailbox (`v2MailDomain`, D1 `mailboxes`, or `agent_bindings`) with `500`.
 * - Owner approval notifications are uniformly `X-MM-Proof` v4-signed (`src/core/system-mail.ts`).
 */

import {
  DEFAULT_MAX_SENDS_PER_DAY,
  DEFAULT_MAX_SENDS_PER_HOUR,
  formatAgentSessionKey,
} from "../../do/agent.ts";
import {
  consumeApprovalAtomic,
  consumeOwnerApprovalNonceAtomic,
  createApprovalLinkToken,
  createApprovalRecord,
  DEFAULT_APPROVAL_TTL_SECS,
  getApprovalById,
  getApprovalStatus,
  recordApprovalProviderMessageId,
  rejectApprovalAtomic,
  verifyApprovalLinkToken,
  type ApprovalRecord,
  type ApprovalTokenAction,
  type ConsumedOwnerApprovalV1,
} from "../../policy/approval.ts";
import {
  base64UrlDecodeNoPad,
  constantTimeStringEqual,
  utf8ByteLength,
  utf8DecodeStrict,
} from "../../proof/bytes.ts";
import {
  isCapabilitySubsetOf,
  verifyDelegationChainV2,
  type DelegationKeyResolver,
  type VerifiedDelegation,
} from "../../proof/delegation.ts";
import {
  EMAIL_SEND_ACTION_KIND_V1,
  encodeOwnerApprovalHeadersV1,
  encodeOwnerDelegationHeadersV1,
} from "../../proof/delegation-headers.ts";
import {
  createWebvhKeyResolver,
  findAuthorizingScopeV1,
  MAX_PARENT_CANDIDATES_V1,
  MAX_RECORD_JSON_BYTES_V1,
  validateApprovalV1,
  validateDelegationV1,
  verifyDelegationChain,
  verifyOwnerApproval,
  type ApprovalRecordV1,
  type DelegationRecordV1,
  type DelegationScopeV1,
  type VerifiedDelegationChainV1,
  type VerifiedOwnerApprovalV1,
} from "../../proof/delegation-v1.ts";
import { kidMatchesMlDsa65PublicKey } from "../../proof/kid.ts";
import type { OrderedHeader } from "../../proof/mm-proof.ts";
import { parseJsonNoDuplicateKeys } from "../../proof/webvh.ts";
import {
  parseAddrSpec,
  parseHex32,
  parseMailboxAddr,
  parseUlid,
  type AddrSpec,
  type Hex32,
  type MailboxAddr,
  type Ulid,
} from "../../shared/brand.ts";
import { err, ok, type Result } from "../../shared/result.ts";
import {
  submitSignedMessage,
  type OutboundTransport,
  type SendRetryQueueMessage,
} from "../../transport/types.ts";
import type { CoreRuntimeDeps } from "../env.ts";
import {
  verifyHttpRequestSignature,
  type AuthKeyResolver,
  type HttpSigError,
  type NonceReplayChecker,
  type VerifiedHttpSignature,
} from "../httpsig.ts";
import { resolveDidAuthenticationKey, verifyMailboxBinding } from "../identity.ts";
import {
  ALLOWED_CALLER_EXTRA_HEADERS,
  approvePendingSend,
  approveWithOwnerApproval,
  attachOwnerProofToPending,
  attachOwnerProofToPrepared,
  clearPolicyEvaluated,
  evaluateSendPolicy,
  holdForApproval,
  markAuthenticated,
  markDelegationVerified,
  prepareSendMessage,
  receiveSendRequest,
  rejectPendingSend,
  restorePendingApproval,
  serializePendingApprovalPayload,
  type ApprovedSend,
  type ClearedSend,
  type PreparedMessageContent,
} from "../pipeline.ts";
import {
  preflightAgentSendHeaders,
  signServiceClaim,
  verifySignerConfigured,
  type HeaderPreflightError,
} from "../signer.ts";
import { sendApprovalRequestEmail } from "../system-mail.ts";
import { jsonResponse } from "./read.ts";

export const SEND_CAPABILITY = "/email/send";
export const MAX_SEND_BODY_BYTES = 512 * 1024; // 512 KiB JSON request cap
export const MAX_OWNER_DELEGATION_BUNDLE_JSON_BYTES = 128 * 1024; // 128 KiB cap for leaf + <=16 parents
export const MAX_SEND_RETRY_ATTEMPTS = 8; // Must match wrangler.core.toml [[queues.consumers]].max_retries

const EMPTY_NONCE_SET: ReadonlySet<string> = new Set<string>();
const ALLOWED_OWNER_DELEGATION_BUNDLE_KEYS: ReadonlySet<string> = new Set(["leaf", "parents"]);

interface ParsedOwnerDelegationInput {
  readonly leaf: DelegationRecordV1;
  readonly parents: readonly DelegationRecordV1[];
}

interface ParsedSendBody {
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly extraHeaders: readonly OrderedHeader[];
  readonly delegationCose: Uint8Array;
  readonly approvalId?: Ulid | undefined;
  readonly ownerDelegation?: ParsedOwnerDelegationInput | undefined;
  readonly ownerApproval?: ApprovalRecordV1 | undefined;
  readonly attachOwnerApproval: boolean;
}

interface MailboxSendPolicy {
  readonly maxSendsPerHour: number;
  readonly maxSendsPerDay: number;
  readonly approvalTtlSecs: number;
  readonly ownerDid: string;
  readonly ownerEmail: AddrSpec | null;
}

interface AllowlistEntry {
  readonly pattern: string;
  readonly kind: "address" | "domain";
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function prefersHtmlResponse(request: Request): boolean {
  const accept = request.headers.get("accept");
  if (accept === null || accept.trim().length === 0) {
    return false;
  }
  const lower = accept.toLowerCase();
  const htmlIdx = lower.indexOf("text/html");
  if (htmlIdx < 0) {
    return false;
  }
  const jsonIdx = lower.indexOf("application/json");
  return jsonIdx < 0 || htmlIdx < jsonIdx;
}

function htmlResponse(html: string, status: number): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    },
  });
}

function parseDecodedMailboxParam(rawParam: string): Result<MailboxAddr, Response> {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawParam);
  } catch {
    return err(
      jsonResponse({ error: "INVALID_MAILBOX_ADDR", message: "invalid mailbox address" }, 400),
    );
  }
  const parsed = parseMailboxAddr(decoded);
  if (!parsed.ok) {
    return err(jsonResponse({ error: parsed.error.code, message: "invalid mailbox address" }, 400));
  }
  return ok(parsed.value);
}

function parseDecodedUlidParam(rawParam: string): Result<Ulid, Response> {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawParam);
  } catch {
    return err(jsonResponse({ error: "INVALID_ULID", message: "invalid approval id" }, 400));
  }
  const parsed = parseUlid(decoded);
  if (!parsed.ok) {
    return err(jsonResponse({ error: parsed.error.code, message: "invalid approval id" }, 400));
  }
  return ok(parsed.value);
}

async function authenticateAndAuthorizeSend(
  request: Request,
  mailbox: MailboxAddr,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<Result<VerifiedHttpSignature, Response>> {
  const keyResolver: AuthKeyResolver = {
    async resolve(kid, claimedDid, now) {
      const bindingRes = await verifyMailboxBinding(
        deps.configDb,
        claimedDid,
        mailbox,
        SEND_CAPABILITY,
      );
      if (!bindingRes.ok) {
        if (bindingRes.error.code === "DB_ERROR") {
          return err({
            code: "BINDING_STORE_UNAVAILABLE",
            message: "internal error",
          });
        }
        if (bindingRes.error.code === "INSUFFICIENT_CMD_SCOPE") {
          return err({
            code: "INSUFFICIENT_CMD_SCOPE",
            message: "access denied",
          });
        }
        return err({
          code: "MAILBOX_NOT_BOUND",
          message: "access denied",
        });
      }

      const res = await resolveDidAuthenticationKey(claimedDid, kid, deps.didResolver, now);
      if (!res.ok) {
        return err({
          code: "KEY_RESOLUTION_FAILED",
          message: "authentication failed",
        });
      }
      return ok(res.value);
    },
  };

  const replayChecker: NonceReplayChecker = {
    async consumeNonce(agentDid, keyid, nonce, expires, now) {
      try {
        const res = await deps.agentDo.consumeNonce(agentDid, keyid, nonce, expires, now);
        return ok(res.accepted);
      } catch {
        const error: HttpSigError = {
          code: "REPLAY_STORE_UNAVAILABLE",
          message: "internal error",
        };
        return err(error);
      }
    },
  };

  const authRes = await verifyHttpRequestSignature(request, {
    keyResolver,
    replayChecker,
    nowUnixSecs,
  });

  if (!authRes.ok) {
    const code = authRes.error.code;
    if (code === "REPLAY_STORE_UNAVAILABLE" || code === "BINDING_STORE_UNAVAILABLE") {
      return err(jsonResponse({ error: code, message: "internal error" }, 503));
    }
    if (code === "MAILBOX_NOT_BOUND" || code === "INSUFFICIENT_CMD_SCOPE") {
      return err(jsonResponse({ error: code, message: "access denied" }, 403));
    }
    return err(jsonResponse({ error: code, message: "authentication failed" }, 401));
  }

  return ok(authRes.value);
}

function parseSendJsonBody(rawBytes: Uint8Array): Result<ParsedSendBody, Response> {
  if (rawBytes.byteLength === 0) {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "request body is required" }, 400));
  }
  if (rawBytes.byteLength > MAX_SEND_BODY_BYTES) {
    return err(
      jsonResponse(
        { error: "PAYLOAD_TOO_LARGE", message: `request body exceeds ${MAX_SEND_BODY_BYTES} bytes` },
        413,
      ),
    );
  }
  const textRes = utf8DecodeStrict(rawBytes);
  if (!textRes.ok) {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "request body is not valid UTF-8" }, 400));
  }

  const parsedJsonRes = parseJsonNoDuplicateKeys(textRes.value);
  if (!parsedJsonRes.ok) {
    return err(
      jsonResponse(
        {
          error:
            parsedJsonRes.error.code === "DUPLICATE_JSON_KEY"
              ? "DUPLICATE_JSON_KEY"
              : "INVALID_REQUEST",
          message: parsedJsonRes.error.message,
        },
        400,
      ),
    );
  }
  const rawVal = parsedJsonRes.value;
  if (rawVal === null || typeof rawVal !== "object" || Array.isArray(rawVal)) {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "request body must be a JSON object" }, 400));
  }

  const obj: Record<string, unknown> = Object.fromEntries(Object.entries(rawVal));

  // Reject Bcc cleanly with 400: Bcc cannot be cryptographically bound in X-MM-Proof v4.
  if ("bcc" in obj && obj["bcc"] !== undefined) {
    return err(
      jsonResponse(
        {
          error: "BCC_NOT_SUPPORTED",
          message: "Bcc is not supported because Bcc recipients cannot be bound in X-MM-Proof v4",
        },
        400,
      ),
    );
  }

  // P2-6: Reject non-empty outbound attachments until MIME attachment transport is supported,
  // so X-MM-Proof never signs phantom mm-body-v1 leaves that aren't transmitted.
  const rawAttachments = obj["attachments"];
  if (rawAttachments !== undefined) {
    if (!Array.isArray(rawAttachments)) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'attachments' must be an array" }, 400));
    }
    if (rawAttachments.length > 0) {
      return err(
        jsonResponse(
          {
            error: "ATTACHMENTS_NOT_YET_SUPPORTED",
            message: "outbound attachments are not yet supported",
          },
          400,
        ),
      );
    }
  }

  const rawTo = obj["to"];
  if (!Array.isArray(rawTo) || rawTo.length === 0) {
    return err(
      jsonResponse({ error: "INVALID_REQUEST", message: "'to' must be a non-empty array of email addresses" }, 400),
    );
  }
  const to: AddrSpec[] = [];
  for (const item of rawTo) {
    if (typeof item !== "string") {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'to' entries must be strings" }, 400));
    }
    const parsed = parseAddrSpec(item);
    if (!parsed.ok) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: parsed.error.message }, 400));
    }
    to.push(parsed.value);
  }

  const cc: AddrSpec[] = [];
  const rawCc = obj["cc"];
  if (rawCc !== undefined) {
    if (!Array.isArray(rawCc)) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'cc' must be an array of email addresses" }, 400));
    }
    for (const item of rawCc) {
      if (typeof item !== "string") {
        return err(jsonResponse({ error: "INVALID_REQUEST", message: "'cc' entries must be strings" }, 400));
      }
      const parsed = parseAddrSpec(item);
      if (!parsed.ok) {
        return err(jsonResponse({ error: "INVALID_REQUEST", message: parsed.error.message }, 400));
      }
      cc.push(parsed.value);
    }
  }

  const subject = obj["subject"];
  if (typeof subject !== "string") {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "'subject' must be a string" }, 400));
  }

  const text = obj["text"];
  if (typeof text !== "string") {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "'text' must be a string" }, 400));
  }

  const html = obj["html"];
  if (html !== undefined && typeof html !== "string") {
    return err(jsonResponse({ error: "INVALID_REQUEST", message: "'html' must be a string when present" }, 400));
  }

  const extraHeaders: OrderedHeader[] = [];
  const inReplyTo = obj["in_reply_to"];
  if (inReplyTo !== undefined) {
    if (typeof inReplyTo !== "string" || inReplyTo.trim().length === 0) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'in_reply_to' must be a non-empty string" }, 400));
    }
    extraHeaders.push({ name: "In-Reply-To", value: inReplyTo });
  }
  const references = obj["references"];
  if (references !== undefined) {
    if (!Array.isArray(references) || !references.every((r) => typeof r === "string")) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'references' must be an array of strings" }, 400));
    }
    if (references.length > 0) {
      extraHeaders.push({ name: "References", value: references.join(" ") });
    }
  }
  const rawExtraHeaders = obj["extra_headers"];
  if (rawExtraHeaders !== undefined) {
    if (rawExtraHeaders === null || typeof rawExtraHeaders !== "object" || Array.isArray(rawExtraHeaders)) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'extra_headers' must be an object" }, 400));
    }
    for (const [k, v] of Object.entries(rawExtraHeaders)) {
      if (typeof v !== "string") {
        return err(jsonResponse({ error: "INVALID_REQUEST", message: `'extra_headers.${k}' must be a string` }, 400));
      }
      // P2-7: Strict outbound header allowlist (only In-Reply-To and References).
      if (!ALLOWED_CALLER_EXTRA_HEADERS.has(k.trim().toLowerCase())) {
        return err(
          jsonResponse(
            {
              error: "INVALID_HEADER",
              message: `header '${k}' is not in the outbound header allowlist`,
            },
            400,
          ),
        );
      }
      extraHeaders.push({ name: k, value: v });
    }
  }

  const rawDelegation = obj["delegation"];
  if (typeof rawDelegation !== "string" || rawDelegation.length === 0) {
    return err(jsonResponse({ error: "MISSING_DELEGATION", message: "'delegation' is required" }, 400));
  }
  const dlgBytesRes = base64UrlDecodeNoPad(rawDelegation);
  if (!dlgBytesRes.ok) {
    return err(
      jsonResponse({ error: "INVALID_DELEGATION_ENCODING", message: "delegation must be base64url" }, 400),
    );
  }

  let approvalId: Ulid | undefined;
  const rawApprovalId = obj["approval_id"];
  if (rawApprovalId !== undefined) {
    if (typeof rawApprovalId !== "string") {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "'approval_id' must be a ULID string" }, 400));
    }
    const parsedAppId = parseUlid(rawApprovalId);
    if (!parsedAppId.ok) {
      return err(jsonResponse({ error: "INVALID_ULID", message: "invalid approval_id" }, 400));
    }
    approvalId = parsedAppId.value;
  }

  let ownerDelegation: ParsedOwnerDelegationInput | undefined;
  const rawOwnerDelegation = obj["owner_delegation"];
  if (rawOwnerDelegation !== undefined) {
    if (
      rawOwnerDelegation === null ||
      typeof rawOwnerDelegation !== "object" ||
      Array.isArray(rawOwnerDelegation)
    ) {
      return err(
        jsonResponse(
          { error: "INVALID_OWNER_DELEGATION", message: "'owner_delegation' must be a JSON object" },
          400,
        ),
      );
    }
    const bundleBytes = utf8ByteLength(JSON.stringify(rawOwnerDelegation));
    if (bundleBytes > MAX_OWNER_DELEGATION_BUNDLE_JSON_BYTES) {
      return err(
        jsonResponse(
          {
            error: "OWNER_DELEGATION_TOO_LARGE",
            message: `owner_delegation exceeds ${MAX_OWNER_DELEGATION_BUNDLE_JSON_BYTES} bytes`,
          },
          400,
        ),
      );
    }
    const odObj: Record<string, unknown> = Object.fromEntries(Object.entries(rawOwnerDelegation));
    for (const k of Object.keys(odObj)) {
      if (!ALLOWED_OWNER_DELEGATION_BUNDLE_KEYS.has(k)) {
        return err(
          jsonResponse(
            {
              error: "INVALID_OWNER_DELEGATION",
              message: `unknown field '${k}' in owner_delegation (fail-closed)`,
            },
            400,
          ),
        );
      }
    }
    const rawLeaf = odObj["leaf"];
    if (rawLeaf === undefined) {
      return err(
        jsonResponse(
          { error: "INVALID_OWNER_DELEGATION", message: "'owner_delegation.leaf' is required" },
          400,
        ),
      );
    }
    if (utf8ByteLength(JSON.stringify(rawLeaf)) > MAX_RECORD_JSON_BYTES_V1) {
      return err(
        jsonResponse(
          {
            error: "OWNER_DELEGATION_TOO_LARGE",
            message: `owner_delegation.leaf exceeds ${MAX_RECORD_JSON_BYTES_V1} bytes`,
          },
          400,
        ),
      );
    }
    const leafRes = validateDelegationV1(rawLeaf);
    if (!leafRes.ok) {
      return err(
        jsonResponse(
          {
            error: "INVALID_OWNER_DELEGATION",
            reason: leafRes.error.code,
            message: leafRes.error.message,
          },
          400,
        ),
      );
    }

    const parents: DelegationRecordV1[] = [];
    const rawParents = odObj["parents"];
    if (rawParents !== undefined) {
      if (!Array.isArray(rawParents)) {
        return err(
          jsonResponse(
            {
              error: "INVALID_OWNER_DELEGATION",
              message: "'owner_delegation.parents' must be an array",
            },
            400,
          ),
        );
      }
      if (rawParents.length > MAX_PARENT_CANDIDATES_V1) {
        return err(
          jsonResponse(
            {
              error: "TOO_MANY_PARENT_PROOFS",
              reason: "TOO_MANY_PARENT_PROOFS",
              message: `owner_delegation.parents exceeds maximum count ${MAX_PARENT_CANDIDATES_V1}`,
            },
            400,
          ),
        );
      }
      for (const rawParent of rawParents) {
        if (utf8ByteLength(JSON.stringify(rawParent)) > MAX_RECORD_JSON_BYTES_V1) {
          return err(
            jsonResponse(
              {
                error: "OWNER_DELEGATION_TOO_LARGE",
                message: `owner_delegation parent exceeds ${MAX_RECORD_JSON_BYTES_V1} bytes`,
              },
              400,
            ),
          );
        }
        const parentRes = validateDelegationV1(rawParent);
        if (!parentRes.ok) {
          return err(
            jsonResponse(
              {
                error: "INVALID_OWNER_DELEGATION",
                reason: parentRes.error.code,
                message: parentRes.error.message,
              },
              400,
            ),
          );
        }
        parents.push(parentRes.value);
      }
    }

    ownerDelegation = {
      leaf: leafRes.value,
      parents: Object.freeze(parents),
    };
  }

  let ownerApproval: ApprovalRecordV1 | undefined;
  const rawOwnerApproval = obj["owner_approval"];
  if (rawOwnerApproval !== undefined) {
    if (ownerDelegation === undefined) {
      return err(
        jsonResponse(
          {
            error: "MISSING_OWNER_DELEGATION",
            message: "'owner_delegation' is required when 'owner_approval' is supplied",
          },
          400,
        ),
      );
    }
    if (utf8ByteLength(JSON.stringify(rawOwnerApproval)) > MAX_RECORD_JSON_BYTES_V1) {
      return err(
        jsonResponse(
          {
            error: "OWNER_APPROVAL_TOO_LARGE",
            message: `owner_approval exceeds ${MAX_RECORD_JSON_BYTES_V1} bytes`,
          },
          400,
        ),
      );
    }
    const appRes = validateApprovalV1(rawOwnerApproval);
    if (!appRes.ok) {
      return err(
        jsonResponse(
          {
            error: "INVALID_OWNER_APPROVAL",
            reason: appRes.error.code,
            message: appRes.error.message,
          },
          400,
        ),
      );
    }
    ownerApproval = appRes.value;
  }

  let attachOwnerApproval = false;
  const rawAttachOwnerApproval = obj["attach_owner_approval"];
  if (rawAttachOwnerApproval !== undefined) {
    if (typeof rawAttachOwnerApproval !== "boolean") {
      return err(
        jsonResponse(
          { error: "INVALID_REQUEST", message: "'attach_owner_approval' must be a boolean" },
          400,
        ),
      );
    }
    if (rawAttachOwnerApproval && ownerApproval === undefined) {
      return err(
        jsonResponse(
          {
            error: "INVALID_REQUEST",
            message: "'attach_owner_approval' requires 'owner_approval'",
          },
          400,
        ),
      );
    }
    attachOwnerApproval = rawAttachOwnerApproval;
  }

  return ok({
    to,
    cc,
    subject,
    text,
    ...(html !== undefined ? { html } : {}),
    extraHeaders,
    delegationCose: dlgBytesRes.value,
    ...(approvalId !== undefined ? { approvalId } : {}),
    ...(ownerDelegation !== undefined ? { ownerDelegation } : {}),
    ...(ownerApproval !== undefined ? { ownerApproval } : {}),
    attachOwnerApproval,
  });
}

async function loadMailboxSendPolicy(
  db: D1Database,
  mailbox: MailboxAddr,
  fallbackOwnerEmail: string | undefined,
): Promise<Result<MailboxSendPolicy, Response>> {
  try {
    const mbRow: unknown = await db
      .prepare("SELECT owner_did, owner_email FROM mailboxes WHERE mailbox = ?1 AND active = 1 LIMIT 1")
      .bind(mailbox)
      .first();
    if (mbRow === null || typeof mbRow !== "object") {
      return err(jsonResponse({ error: "MAILBOX_NOT_FOUND", message: "mailbox not found" }, 404));
    }
    const mbRec: Record<string, unknown> = Object.fromEntries(Object.entries(mbRow));
    const ownerDid = mbRec["owner_did"];
    const rawOwnerEmail = mbRec["owner_email"];
    if (typeof ownerDid !== "string") {
      return err(jsonResponse({ error: "POLICY_LOOKUP_FAILED", message: "internal error" }, 503));
    }

    let ownerEmail: AddrSpec | null = null;
    const candidateEmail =
      typeof rawOwnerEmail === "string" && rawOwnerEmail.trim().length > 0
        ? rawOwnerEmail
        : fallbackOwnerEmail;
    if (candidateEmail !== undefined && candidateEmail.trim().length > 0) {
      const parsedOwner = parseAddrSpec(candidateEmail);
      if (parsedOwner.ok) {
        ownerEmail = parsedOwner.value;
      }
    }

    const polRow: unknown = await db
      .prepare(
        "SELECT max_sends_per_hour, max_sends_per_day, approval_ttl_secs FROM policies WHERE mailbox = ?1 LIMIT 1",
      )
      .bind(mailbox)
      .first();

    let maxSendsPerHour = DEFAULT_MAX_SENDS_PER_HOUR;
    let maxSendsPerDay = DEFAULT_MAX_SENDS_PER_DAY;
    let approvalTtlSecs = DEFAULT_APPROVAL_TTL_SECS;

    if (polRow !== null && typeof polRow === "object") {
      const polRec: Record<string, unknown> = Object.fromEntries(Object.entries(polRow));
      const h = polRec["max_sends_per_hour"];
      const d = polRec["max_sends_per_day"];
      const ttl = polRec["approval_ttl_secs"];
      if (typeof h === "number" && Number.isFinite(h) && h >= 0) {
        maxSendsPerHour = Math.floor(h);
      }
      if (typeof d === "number" && Number.isFinite(d) && d >= 0) {
        maxSendsPerDay = Math.floor(d);
      }
      if (typeof ttl === "number" && Number.isFinite(ttl) && ttl > 0) {
        approvalTtlSecs = Math.floor(ttl);
      }
    }

    return ok({
      maxSendsPerHour,
      maxSendsPerDay,
      approvalTtlSecs,
      ownerDid,
      ownerEmail,
    });
  } catch {
    return err(jsonResponse({ error: "POLICY_LOOKUP_FAILED", message: "internal error" }, 503));
  }
}

/**
 * P2-5: Fail closed (`500`) if `ownerEmail` belongs to `v2MailDomain` OR exists in
 * D1 `mailboxes` or `agent_bindings`, preventing an agent from reading approval-link
 * HMAC tokens out of an agent-accessible mailbox and self-approving.
 */
async function assertOwnerEmailNotAgentReadable(
  db: D1Database,
  ownerEmail: AddrSpec,
  v2MailDomain: string,
): Promise<Result<void, Response>> {
  const atIdx = ownerEmail.lastIndexOf("@");
  const ownerDomain = atIdx >= 0 ? ownerEmail.slice(atIdx + 1).toLowerCase() : "";
  const agentDomain = v2MailDomain.trim().toLowerCase();

  if (
    agentDomain.length > 0 &&
    (ownerDomain === agentDomain || ownerDomain.endsWith(`.${agentDomain}`))
  ) {
    return err(
      jsonResponse(
        {
          error: "OWNER_EMAIL_AGENT_READABLE",
          message: "owner notification address cannot belong to the agent mail domain",
        },
        500,
      ),
    );
  }

  try {
    const mbHit: unknown = await db
      .prepare("SELECT 1 AS hit FROM mailboxes WHERE mailbox = ?1 LIMIT 1")
      .bind(ownerEmail)
      .first();
    if (mbHit !== null) {
      return err(
        jsonResponse(
          {
            error: "OWNER_EMAIL_AGENT_READABLE",
            message: "owner notification address cannot be a managed agent mailbox",
          },
          500,
        ),
      );
    }

    const bindHit: unknown = await db
      .prepare("SELECT 1 AS hit FROM agent_bindings WHERE mailbox = ?1 LIMIT 1")
      .bind(ownerEmail)
      .first();
    if (bindHit !== null) {
      return err(
        jsonResponse(
          {
            error: "OWNER_EMAIL_AGENT_READABLE",
            message: "owner notification address cannot be bound to an agent",
          },
          500,
        ),
      );
    }

    return ok(undefined);
  } catch {
    return err(
      jsonResponse(
        {
          error: "OWNER_EMAIL_CHECK_FAILED",
          message: "failed to verify owner notification address safety",
        },
        500,
      ),
    );
  }
}

async function loadRecipientAllowlist(
  db: D1Database,
  mailbox: MailboxAddr,
): Promise<Result<readonly AllowlistEntry[], Response>> {
  try {
    const res = await db
      .prepare("SELECT pattern, kind FROM recipient_allowlist WHERE mailbox = ?1")
      .bind(mailbox)
      .all();
    const entries: AllowlistEntry[] = [];
    for (const row of res.results) {
      const rec: Record<string, unknown> = Object.fromEntries(Object.entries(row));
      const pattern = rec["pattern"];
      const kind = rec["kind"];
      if (typeof pattern === "string" && (kind === "address" || kind === "domain")) {
        entries.push({ pattern: pattern.trim().toLowerCase(), kind });
      }
    }
    return ok(entries);
  } catch {
    return err(jsonResponse({ error: "ALLOWLIST_LOOKUP_FAILED", message: "internal error" }, 503));
  }
}

export function areAllRecipientsAllowlisted(
  recipients: readonly AddrSpec[],
  allowlist: readonly AllowlistEntry[],
): boolean {
  if (recipients.length === 0 || allowlist.length === 0) {
    return false;
  }
  for (const rcpt of recipients) {
    const atIdx = rcpt.lastIndexOf("@");
    const domain = atIdx >= 0 ? rcpt.slice(atIdx + 1) : "";
    let matched = false;
    for (const entry of allowlist) {
      if (entry.kind === "address" && rcpt === entry.pattern) {
        matched = true;
        break;
      }
      if (entry.kind === "domain" && domain === entry.pattern) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      return false;
    }
  }
  return true;
}

async function verifyCallerDelegation(
  delegationCose: Uint8Array,
  authenticatedAgentDid: string,
  mailbox: MailboxAddr,
  ownerDid: string,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<Result<VerifiedDelegation, Response>> {
  const resolveIssuerKey: DelegationKeyResolver = async (issuerDid, kidBytes) => {
    const resolved = await deps.didResolver.resolve(issuerDid, nowUnixSecs);
    if (!resolved.ok || resolved.value.deactivated) {
      return undefined;
    }
    for (const pk of resolved.value.currentMlDsa65Keys) {
      if (kidBytes === undefined) {
        return pk;
      }
      if (await kidMatchesMlDsa65PublicKey(kidBytes, pk)) {
        return pk;
      }
    }
    return undefined;
  };

  const trustedRoots = new Set<string>([authenticatedAgentDid, ownerDid]);
  const verifyRes = await verifyDelegationChainV2({
    leafCoseBytes: delegationCose,
    parentStore: new Map<string, Uint8Array>(),
    resolveIssuerKey,
    trustedRoots,
    expectedAudience: deps.serviceDid,
    expectedSubject: authenticatedAgentDid,
    policyCtx: { from: mailbox },
    nowUnixSecs,
  });

  if (!verifyRes.ok) {
    return err(
      jsonResponse(
        {
          error: "DELEGATION_INVALID",
          reason: verifyRes.error.code,
          message: "delegation verification failed",
        },
        403,
      ),
    );
  }

  const verified = verifyRes.value;
  if (!isCapabilitySubsetOf(SEND_CAPABILITY, verified.payload.cmd)) {
    return err(
      jsonResponse(
        {
          error: "DELEGATION_INSUFFICIENT_CMD",
          message: "delegation does not authorize /email/send",
        },
        403,
      ),
    );
  }
  if (verified.enforcedFrom !== mailbox) {
    return err(
      jsonResponse(
        {
          error: "DELEGATION_FROM_MISMATCH",
          message: "delegation must explicitly bind pol.from to this mailbox",
        },
        403,
      ),
    );
  }

  return ok(verified);
}

async function verifyOwnerDelegationForMailbox(
  input: ParsedOwnerDelegationInput,
  authenticatedAgentDid: string,
  mailbox: MailboxAddr,
  mailboxOwnerDid: string,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<
  Result<
    { readonly verifiedChain: VerifiedDelegationChainV1; readonly matchedScope: DelegationScopeV1 },
    Response
  >
> {
  const chainRes = await verifyDelegationChain({
    leaf: input.leaf,
    parents: input.parents,
    resolveIssuerKey: createWebvhKeyResolver(deps.didResolver, nowUnixSecs),
    trustedRoots: deps.trustedDelegationRoots,
    nowUnixSecs,
    expectedSubject: authenticatedAgentDid,
  });
  if (!chainRes.ok) {
    return err(
      jsonResponse(
        {
          error: "OWNER_DELEGATION_INVALID",
          reason: chainRes.error.code,
          message: chainRes.error.message,
        },
        403,
      ),
    );
  }

  const verifiedChain = chainRes.value;
  // Defense-in-depth (P0-1): an agent DID can never self-delegate as its own human owner.
  if (verifiedChain.rootOwnerDid === authenticatedAgentDid) {
    return err(
      jsonResponse(
        {
          error: "OWNER_DELEGATION_INVALID",
          reason: "SELF_DELEGATION_FORBIDDEN",
          message: "owner delegation root owner DID cannot equal the authenticated agent DID",
        },
        403,
      ),
    );
  }
  if (verifiedChain.rootOwnerDid !== mailboxOwnerDid) {
    return err(
      jsonResponse(
        {
          error: "OWNER_DELEGATION_INVALID",
          reason: "OWNER_DID_MISMATCH",
          message: "owner delegation root issuer does not match mailbox owner_did",
        },
        403,
      ),
    );
  }

  const matchedScope = findAuthorizingScopeV1(
    verifiedChain.effectiveScopes,
    EMAIL_SEND_ACTION_KIND_V1,
    mailbox,
  );
  if (matchedScope === undefined) {
    return err(
      jsonResponse(
        {
          error: "OWNER_DELEGATION_SCOPE_DENIED",
          reason: "SCOPE_NOT_AUTHORIZED",
          message: `owner delegation does not authorize ${EMAIL_SEND_ACTION_KIND_V1} for mailbox '${mailbox}'`,
        },
        403,
      ),
    );
  }

  return ok({ verifiedChain, matchedScope });
}

function transportUnavailableResponse(): Response {
  return jsonResponse(
    { error: "TRANSPORT_UNAVAILABLE", message: "outbound transport not configured" },
    503,
  );
}

function headerPreflightErrorResponse(e: HeaderPreflightError): Response {
  if (e.httpStatus === 503) {
    return jsonResponse({ error: "SIGNER_UNAVAILABLE", message: "service signer unavailable" }, 503);
  }
  return jsonResponse({ error: e.code, message: e.message }, e.httpStatus);
}

async function signAndDeliver(
  clearedOrApproved: ClearedSend | ApprovedSend,
  // Callers check transport availability in their pre-send gate, before any irreversible step.
  transport: OutboundTransport,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
  extraBodyFields?: Readonly<Record<string, unknown>>,
): Promise<{ readonly response: Response; readonly providerMessageId?: string | undefined }> {
  const agentDid = clearedOrApproved.kind === "agent" ? clearedOrApproved.agentDid : deps.serviceDid;
  const msg = clearedOrApproved.message;

  const signedRes = await signServiceClaim(clearedOrApproved, {
    serviceDid: deps.serviceDid,
    seedSecret: deps.serviceSeedSecret,
  });
  if (!signedRes.ok) {
    try {
      await deps.agentDo.recordSubmitted(
        agentDid,
        msg.preparedDigest,
        msg.from,
        msg.mmMsgId,
        "failed",
        nowUnixSecs,
      );
    } catch {
      // Best-effort cleanup of reserved state.
    }
    return {
      response: jsonResponse(
        {
          error: signedRes.error.code,
          message:
            signedRes.error.httpStatus === 503
              ? "service signer unavailable"
              : signedRes.error.message,
        },
        signedRes.error.httpStatus,
      ),
    };
  }
  const signed = signedRes.value;

  // Record submission intent before crossing transport boundary (idempotency CAS).
  try {
    await deps.agentDo.recordSubmitted(
      signed.agentDid,
      signed.preparedDigest,
      signed.from,
      signed.mmMsgId,
      "submitted",
      nowUnixSecs,
    );
  } catch {
    return {
      response: jsonResponse(
        { error: "IDEMPOTENCY_STORE_UNAVAILABLE", message: "internal error" },
        503,
      ),
    };
  }

  const outcome = await submitSignedMessage(signed, transport, nowUnixSecs);
  if (outcome.status === "accepted") {
    try {
      await deps.agentDo.recordSubmitted(
        signed.agentDid,
        signed.preparedDigest,
        signed.from,
        signed.mmMsgId,
        "accepted",
        outcome.acceptedAt,
        outcome.providerMessageId,
      );
    } catch {
      // Transport already accepted; residual at-least-once risk documented in docs/requirements.md (R-O5).
    }
    return {
      providerMessageId: outcome.providerMessageId,
      response: jsonResponse(
        {
          status: "accepted",
          message_id: signed.mmMsgId,
          provider_message_id: outcome.providerMessageId,
          prepared_digest: signed.preparedDigest,
          proof_includes_pk: signed.includesPk,
          ...(extraBodyFields ?? {}),
        },
        202,
      ),
    };
  }

  // P2-1 ordering guarantee: record `'queued_for_retry'` in AgentDO BEFORE enqueuing
  // onto `SEND_RETRY_QUEUE`, and roll back to `'failed'` if enqueue fails!
  let queuedForRetry = outcome.error.queuedForRetry;
  const retryPayload = outcome.error.retryMessage;
  if (
    outcome.error.retryable &&
    retryPayload !== undefined &&
    transport.enqueueRetry !== undefined
  ) {
    let markedQueued = false;
    try {
      await deps.agentDo.recordSubmitted(
        signed.agentDid,
        signed.preparedDigest,
        signed.from,
        signed.mmMsgId,
        "queued_for_retry",
        nowUnixSecs,
      );
      markedQueued = true;
    } catch {
      // Fall through with markedQueued = false.
    }

    if (markedQueued) {
      const delaySecs = outcome.error.retryAfterSecs ?? 60;
      let enqueued = false;
      try {
        enqueued = await transport.enqueueRetry(retryPayload, delaySecs);
      } catch {
        // Fall through with enqueued = false.
      }
      if (enqueued) {
        queuedForRetry = true;
      } else {
        queuedForRetry = false;
        try {
          await deps.agentDo.recordSubmitted(
            signed.agentDid,
            signed.preparedDigest,
            signed.from,
            signed.mmMsgId,
            "failed",
            nowUnixSecs,
          );
        } catch {
          // Best-effort rollback; bounded lease ensures no permanent wedge.
        }
      }
    } else {
      queuedForRetry = false;
      try {
        await deps.agentDo.recordSubmitted(
          signed.agentDid,
          signed.preparedDigest,
          signed.from,
          signed.mmMsgId,
          "failed",
          nowUnixSecs,
        );
      } catch {
        // Best-effort rollback; bounded lease ensures no permanent wedge.
      }
    }
  } else {
    const finalStatus = queuedForRetry ? "queued_for_retry" : "failed";
    try {
      await deps.agentDo.recordSubmitted(
        signed.agentDid,
        signed.preparedDigest,
        signed.from,
        signed.mmMsgId,
        finalStatus,
        nowUnixSecs,
      );
    } catch {
      // Best-effort status record update.
    }
  }

  const errCode = outcome.error.code;
  const httpStatus =
    errCode === "E_RECIPIENT_SUPPRESSED"
      ? 422
      : errCode === "E_HEADER_VALUE_TOO_LONG"
        ? 500
        : 503;

  return {
    response: jsonResponse(
      {
        status: "transport_failed",
        error: errCode,
        message: outcome.error.message,
        retryable: outcome.error.retryable,
        queued_for_retry: queuedForRetry,
        alert_required: outcome.error.alertRequired,
        ...(outcome.error.retryAfterSecs !== undefined
          ? { retry_after_secs: outcome.error.retryAfterSecs }
          : {}),
      },
      httpStatus,
    ),
  };
}

/**
 * `POST /v2/mailboxes/:addr/messages`
 */
export async function handleSendMessage(
  request: Request,
  rawAddrParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const mailboxRes = parseDecodedMailboxParam(rawAddrParam);
  if (!mailboxRes.ok) {
    return mailboxRes.error;
  }
  const mailbox = mailboxRes.value;
  const nowUnixSecs = deps.nowUnixSecs();

  // Fail closed immediately if the Worker lacks a valid SERVICE_MLDSA_SEED.
  const signerCheck = await verifySignerConfigured(deps.serviceSeedSecret);
  if (!signerCheck.ok) {
    return jsonResponse(
      { error: "SIGNER_UNAVAILABLE", message: "service signer unavailable" },
      503,
    );
  }

  // Buffer body bytes once before authenticating so RFC 9421 Content-Digest verifies exact bytes.
  const reqClone = request.clone();
  const rawBodyBytes = new Uint8Array(await reqClone.arrayBuffer());

  // Stage 1: Received
  const received = receiveSendRequest(mailbox, rawBodyBytes, nowUnixSecs);

  // Stage 2: Authenticated (RFC 9421 ML-DSA-65 sig2 + D1 agent_bindings for /email/send)
  const authRes = await authenticateAndAuthorizeSend(request, mailbox, deps, nowUnixSecs);
  if (!authRes.ok) {
    return authRes.error;
  }
  const sessionKey = formatAgentSessionKey(authRes.value.sessionId);
  const authenticated = markAuthenticated(received, authRes.value, sessionKey);

  // Parse and validate JSON body (`Bcc`, unsupported `attachments`, non-allowlisted headers rejected 400).
  const bodyRes = parseSendJsonBody(rawBodyBytes);
  if (!bodyRes.ok) {
    return bodyRes.error;
  }
  const parsedBody = bodyRes.value;

  // Load mailbox policy & allowlist from D1 (fail-closed 503 on DB failure).
  const policyRes = await loadMailboxSendPolicy(deps.configDb, mailbox, deps.ownerNotificationEmail);
  if (!policyRes.ok) {
    return policyRes.error;
  }
  const mailboxPolicy = policyRes.value;

  const allowlistRes = await loadRecipientAllowlist(deps.configDb, mailbox);
  if (!allowlistRes.ok) {
    return allowlistRes.error;
  }

  // Stage 3: DelegationVerified (COSE_Sign1 -49, cmd /email/send, aud === SERVICE_DID, pol.from === mailbox, TTL <= 86400)
  const dlgRes = await verifyCallerDelegation(
    parsedBody.delegationCose,
    authenticated.auth.agentDid,
    mailbox,
    mailboxPolicy.ownerDid,
    deps,
    nowUnixSecs,
  );
  if (!dlgRes.ok) {
    return dlgRes.error;
  }
  const delegationVerified = markDelegationVerified(
    authenticated,
    dlgRes.value,
    parsedBody.delegationCose,
  );

  // Stage 4: Prepared (`X-MM-Msg-Id`, `mm-body-v1`, canonical `prepared_digest` binding ALL caller fields)
  const atIdx = mailbox.indexOf("@");
  const mailDomain =
    deps.v2MailDomain.length > 0
      ? deps.v2MailDomain
      : atIdx >= 0
        ? mailbox.slice(atIdx + 1)
        : "agents.multimail.dev";

  const preparedRes = await prepareSendMessage(delegationVerified, {
    mailDomain,
    to: parsedBody.to,
    cc: parsedBody.cc,
    subject: parsedBody.subject,
    text: parsedBody.text,
    ...(parsedBody.html !== undefined ? { html: parsedBody.html } : {}),
    extraHeaders: parsedBody.extraHeaders,
    attachments: [],
  });
  if (!preparedRes.ok) {
    return jsonResponse({ error: preparedRes.error.code, message: preparedRes.error.message }, 400);
  }
  let prepared = preparedRes.value;

  // Optional `layr0-delegation-v1` & `layr0-approval-v1` cryptographic owner authorization.
  // When absent, the send path remains 100% unchanged and bit-identical.
  let effectiveMaxSendsPerHour = mailboxPolicy.maxSendsPerHour;
  let effectiveMaxSendsPerDay = mailboxPolicy.maxSendsPerDay;
  let verifiedOwnerChain: VerifiedDelegationChainV1 | undefined;
  let verifiedOwnerApproval: VerifiedOwnerApprovalV1 | undefined;
  let consumedOwnerApproval: ConsumedOwnerApprovalV1 | undefined;

  if (parsedBody.ownerDelegation !== undefined) {
    const ownerDlgRes = await verifyOwnerDelegationForMailbox(
      parsedBody.ownerDelegation,
      authenticated.auth.agentDid,
      mailbox,
      mailboxPolicy.ownerDid,
      deps,
      nowUnixSecs,
    );
    if (!ownerDlgRes.ok) {
      return ownerDlgRes.error;
    }
    verifiedOwnerChain = ownerDlgRes.value.verifiedChain;
    const matchedScope = ownerDlgRes.value.matchedScope;

    if (matchedScope.max_per_hour !== undefined) {
      effectiveMaxSendsPerHour = Math.min(effectiveMaxSendsPerHour, matchedScope.max_per_hour);
    }
    if (matchedScope.max_per_day !== undefined) {
      effectiveMaxSendsPerDay = Math.min(effectiveMaxSendsPerDay, matchedScope.max_per_day);
    }

    const encodedDlgRes = await encodeOwnerDelegationHeadersV1(
      verifiedOwnerChain.leaf,
      verifiedOwnerChain.chain.slice(1),
    );
    if (!encodedDlgRes.ok) {
      return jsonResponse(
        {
          error: "HEADER_BUDGET_EXCEEDED",
          reason: encodedDlgRes.error.code,
          message: encodedDlgRes.error.message,
        },
        422,
      );
    }

    const ownerProofHeaders: OrderedHeader[] = [...encodedDlgRes.value.headers];

    if (parsedBody.ownerApproval !== undefined) {
      // Verify ML-DSA-65 approval signature, chain freshness, owner/agent/delegation/action
      // digest bindings (using the digest sealed inside `prepared.message`), and scope BEFORE
      // touching AgentDO or the D1 single-use nonce store so forged junk can NEVER poison nonces.
      const approvalVerifyRes = await verifyOwnerApproval({
        approval: parsedBody.ownerApproval,
        verifiedDelegation: verifiedOwnerChain,
        resolveOwnerKey: createWebvhKeyResolver(deps.didResolver, nowUnixSecs),
        expectedActionKind: EMAIL_SEND_ACTION_KIND_V1,
        expectedActionDigest: prepared.message.emailActionDigest,
        expectedAgentDid: authenticated.auth.agentDid,
        actionResource: mailbox,
        nowUnixSecs,
        usedNonces: EMPTY_NONCE_SET,
      });
      if (!approvalVerifyRes.ok) {
        return jsonResponse(
          {
            error: "OWNER_APPROVAL_INVALID",
            reason: approvalVerifyRes.error.code,
            message: approvalVerifyRes.error.message,
          },
          403,
        );
      }

      if (parsedBody.attachOwnerApproval) {
        const encodedAppRes = await encodeOwnerApprovalHeadersV1(approvalVerifyRes.value.approval);
        if (!encodedAppRes.ok) {
          return jsonResponse(
            {
              error: "HEADER_BUDGET_EXCEEDED",
              reason: encodedAppRes.error.code,
              message: encodedAppRes.error.message,
            },
            422,
          );
        }
        ownerProofHeaders.push(...encodedAppRes.value.headers);
      }

      verifiedOwnerApproval = approvalVerifyRes.value;
    } else if (matchedScope.requires_approval) {
      return jsonResponse(
        {
          error: "OWNER_APPROVAL_REQUIRED",
          reason: "REQUIRES_APPROVAL",
          message: "delegated email:send scope requires a cryptographic layr0-approval-v1 record",
        },
        403,
      );
    }

    prepared = attachOwnerProofToPrepared(prepared, {
      ownerProofHeaders,
      ownerDelegation: {
        leaf: verifiedOwnerChain.leaf,
        parents: verifiedOwnerChain.chain.slice(1),
        ownerDid: verifiedOwnerChain.rootOwnerDid,
        leafDigest: verifiedOwnerChain.leafDigest,
      },
    });
  }

  // Deterministic pre-send gate, run BEFORE any irreversible step (AgentDO rate token,
  // owner approval nonce). Failures here are retryable with the SAME unburned approval:
  // - no outbound transport -> 503 TRANSPORT_UNAVAILABLE (no outcome of this request can deliver);
  // - exact Cloudflare custom header set (X-MM-Msg-Id + extra + X-MM-Delegation* +
  //   X-MM-Approval* + X-MM-Proof*) over 16,384 B -> 422 HEADER_BUDGET_EXCEEDED.
  // The preflight measures exactly what `signServiceClaim` will emit, including headers a
  // pending approval will later carry through `/confirm`.
  if (deps.outboundTransport === undefined) {
    return transportUnavailableResponse();
  }
  const preflightRes = await preflightAgentSendHeaders(
    {
      agentDid: authenticated.auth.agentDid,
      message: prepared.message,
      delegationCose: prepared.delegationCose,
      delegationExp: prepared.delegation.payload.exp,
      agentPkRaw: prepared.delegation.verifiedMlDsa65Pk,
      ownerProofHeaders: prepared.ownerProofHeaders,
    },
    { serviceDid: deps.serviceDid, seedSecret: deps.serviceSeedSecret },
  );
  if (!preflightRes.ok) {
    return headerPreflightErrorResponse(preflightRes.error);
  }

  // Atomic AgentDO call (P1-2):
  // - reads strictly `.tainted`
  // - returns `existingStatus: "accepted"` -> 202 idempotent (0 tokens spent)
  // - returns `existingStatus: "in_flight"` (`reserved|submitted|queued_for_retry`) -> 409 Conflict (0 tokens spent)
  // - otherwise reserves rate token AND atomically persists `'reserved'` in ONE transactionSync!
  // Executed BEFORE `consumeOwnerApprovalNonceAtomic` (P3-1) so transient 503/409/429/202
  // outcomes never permanently burn the human owner's single-use approval nonce.
  let reserveRes;
  try {
    reserveRes = await deps.agentDo.checkAndReserve(
      authenticated.auth.agentDid,
      sessionKey,
      nowUnixSecs,
      prepared.message.preparedDigest,
      {
        mailbox,
        maxSendsPerHour: effectiveMaxSendsPerHour,
        maxSendsPerDay: effectiveMaxSendsPerDay,
      },
    );
  } catch {
    return jsonResponse({ error: "AGENT_DO_UNAVAILABLE", message: "internal error" }, 503);
  }

  if (reserveRes.existingStatus === "accepted" && reserveRes.idempotentExisting !== null) {
    return jsonResponse(
      {
        status: "accepted",
        idempotent: true,
        message_id: reserveRes.idempotentExisting.messageId,
        provider_message_id: reserveRes.idempotentExisting.providerMessageId,
        prepared_digest: prepared.message.preparedDigest,
      },
      202,
    );
  }

  if (reserveRes.existingStatus === "in_flight") {
    return jsonResponse(
      {
        error: "SEND_IN_FLIGHT",
        message: "a send for this prepared_digest is already in progress or queued for retry",
        prepared_digest: prepared.message.preparedDigest,
        existing_status: reserveRes.idempotentExisting?.status ?? "reserved",
      },
      409,
    );
  }

  if (!reserveRes.reserved) {
    return jsonResponse(
      { error: "RATE_LIMIT_EXCEEDED", message: "send deferred due to rate limit" },
      429,
    );
  }

  // Atomically record single-use `(owner_did, nonce)` in D1 ONLY AFTER ML-DSA-65 verification
  // AND AgentDO reservation both succeeded (P3-1). Release the `'reserved'` slot on failure
  // so the digest never wedges at `409 SEND_IN_FLIGHT`.
  if (verifiedOwnerApproval !== undefined) {
    const nonceConsumeRes = await consumeOwnerApprovalNonceAtomic(
      deps.configDb,
      verifiedOwnerApproval,
      mailbox,
      nowUnixSecs,
    );
    if (!nonceConsumeRes.ok) {
      try {
        await deps.agentDo.recordSubmitted(
          authenticated.auth.agentDid,
          prepared.message.preparedDigest,
          mailbox,
          prepared.message.mmMsgId,
          "failed",
          nowUnixSecs,
        );
      } catch {
        // Best-effort release of reserved slot (bounded lease also ensures recovery).
      }
      if (nonceConsumeRes.error.code === "REPLAYED_NONCE") {
        return jsonResponse(
          {
            error: "APPROVAL_NONCE_REPLAYED",
            reason: "REPLAYED_NONCE",
            message: nonceConsumeRes.error.message,
          },
          409,
        );
      }
      return jsonResponse({ error: "APPROVAL_STORE_UNAVAILABLE", message: "internal error" }, 503);
    }
    consumedOwnerApproval = nonceConsumeRes.value;
  }

  // SECURITY INVARIANT (R-T4 / R-T5): An agent-authenticated POST to `/messages`
  // can NEVER self-approve by passing an unconfirmed `approval_id`. Only either
  // (a) the owner-authenticated `POST /v2/approvals/:id/confirm` endpoint, OR
  // (b) a sealed, ML-DSA-65 verified & atomically nonce-consumed `layr0-approval-v1`
  // signed by the mailbox's root owner DID (`consumedOwnerApproval`) satisfies approval.
  const allRecipients = [...prepared.message.to, ...prepared.message.cc];
  const allRecipientsAllowlisted = areAllRecipientsAllowlisted(allRecipients, allowlistRes.value);

  // Stage 5: PolicyEvaluated (pure `authorize(ctx)` matching Lean `SendGate.lean` 96/96!)
  const evaluated = evaluateSendPolicy(prepared, {
    sessionTainted: reserveRes.tainted,
    allRecipientsAllowlisted,
    withinRateLimit: reserveRes.reserved,
    ...(consumedOwnerApproval !== undefined ? { consumedOwnerApproval } : {}),
  });

  if (evaluated.decision === "deny") {
    try {
      await deps.agentDo.recordSubmitted(
        authenticated.auth.agentDid,
        prepared.message.preparedDigest,
        mailbox,
        prepared.message.mmMsgId,
        "failed",
        nowUnixSecs,
      );
    } catch {
      // Best-effort release.
    }
    return jsonResponse({ error: "POLICY_DENIED", message: "send denied by policy" }, 403);
  }

  if (evaluated.decision === "deferred") {
    return jsonResponse(
      { error: "RATE_LIMIT_EXCEEDED", message: "send deferred due to rate limit" },
      429,
    );
  }

  // Stage 6b: PendingApproval -> store D1 record + send uniformly X-MM-Proof signed owner email + ZERO recipient transport call!
  if (evaluated.decision === "pending_approval") {
    // P2-5: Refuse sending approval notification tokens to any agent-readable mailbox (500 fail-closed!).
    if (mailboxPolicy.ownerEmail !== null) {
      const ownerSafeRes = await assertOwnerEmailNotAgentReadable(
        deps.configDb,
        mailboxPolicy.ownerEmail,
        mailDomain,
      );
      if (!ownerSafeRes.ok) {
        try {
          await deps.agentDo.recordSubmitted(
            authenticated.auth.agentDid,
            prepared.message.preparedDigest,
            mailbox,
            prepared.message.mmMsgId,
            "failed",
            nowUnixSecs,
          );
        } catch {
          // Best-effort release.
        }
        return ownerSafeRes.error;
      }
    }

    const payloadJson = serializePendingApprovalPayload(prepared);
    const createdAppRes = await createApprovalRecord(deps.configDb, {
      mailbox,
      agentDid: authenticated.auth.agentDid,
      sessionKey,
      actionClass: "send",
      preparedDigest: prepared.message.preparedDigest,
      payloadJson,
      nowUnixSecs,
      ttlSecs: mailboxPolicy.approvalTtlSecs,
    });
    if (!createdAppRes.ok) {
      try {
        await deps.agentDo.recordSubmitted(
          authenticated.auth.agentDid,
          prepared.message.preparedDigest,
          mailbox,
          prepared.message.mmMsgId,
          "failed",
          nowUnixSecs,
        );
      } catch {
        // Best-effort release.
      }
      return jsonResponse({ error: "APPROVAL_STORE_UNAVAILABLE", message: "internal error" }, 503);
    }
    const approvalRec = createdAppRes.value;

    const pendingRes = holdForApproval(evaluated, approvalRec);
    if (!pendingRes.ok) {
      try {
        await deps.agentDo.recordSubmitted(
          authenticated.auth.agentDid,
          prepared.message.preparedDigest,
          mailbox,
          prepared.message.mmMsgId,
          "failed",
          nowUnixSecs,
        );
      } catch {
        // Best-effort release on holdForApproval error (P2-2).
      }
      return jsonResponse({ error: pendingRes.error.code, message: pendingRes.error.message }, 500);
    }

    // P2-2: Extend AgentDO `'reserved'` lease to `approvalRec.expiresAt * 1000` (72h)
    // so an expired approval automatically becomes reclaimable instead of wedging at 409.
    try {
      await deps.agentDo.recordSubmitted(
        authenticated.auth.agentDid,
        prepared.message.preparedDigest,
        mailbox,
        prepared.message.mmMsgId,
        "reserved",
        nowUnixSecs,
        undefined,
        approvalRec.expiresAt * 1000,
      );
    } catch {
      // Initial 5-minute lease remains in place.
    }

    // Mint action-bound `"preview"` HMAC-SHA-256 token (24h TTL, capped at approval expires_at)
    // and send uniformly X-MM-Proof v4-signed owner approval email.
    let ownerNotified = false;
    let approvalNotificationMessageId: string | undefined;
    const previewTokenRes = await createApprovalLinkToken(
      deps.approvalHmacSecret,
      approvalRec.id,
      approvalRec.preparedDigest,
      "preview",
      nowUnixSecs,
      approvalRec.expiresAt,
    );
    if (previewTokenRes.ok && mailboxPolicy.ownerEmail !== null) {
      const sysFromParsed = parseMailboxAddr(deps.systemMailFrom);
      // `deps.outboundTransport` is defined here (pre-send gate above), so a fallback always exists.
      const sysTransport = deps.systemMailTransport ?? deps.outboundTransport;
      if (sysFromParsed.ok) {
        const baseUrl = deps.approvalBaseUrl.replace(/\/+$/, "");
        const approvalLinkUrl = `${baseUrl}/v2/approvals/${approvalRec.id}?token=${encodeURIComponent(previewTokenRes.value.token)}`;
        const notifyRes = await sendApprovalRequestEmail({
          approval: approvalRec,
          preparedMessage: prepared.message,
          ownerEmail: mailboxPolicy.ownerEmail,
          approvalLinkUrl,
          systemFrom: sysFromParsed.value,
          mailDomain,
          signerConfig: {
            serviceDid: deps.serviceDid,
            seedSecret: deps.serviceSeedSecret,
          },
          transport: sysTransport,
          nowUnixSecs,
        });
        if (notifyRes.ok) {
          ownerNotified = true;
          approvalNotificationMessageId = notifyRes.value.signedMessage.mmMsgId;
        }
      }
    }

    return jsonResponse(
      {
        status: "pending_approval",
        approval_id: approvalRec.id,
        prepared_digest: approvalRec.preparedDigest,
        expires_at: approvalRec.expiresAt,
        owner_notified: ownerNotified,
        ...(approvalNotificationMessageId !== undefined
          ? { notification_message_id: approvalNotificationMessageId }
          : {}),
      },
      202,
    );
  }

  // Stage 6a: Cleared (or Approved via cryptographic `layr0-approval-v1`)
  const extraResponseFields: Record<string, unknown> | undefined =
    verifiedOwnerChain !== undefined
      ? {
          owner_delegation_verified: true,
          owner_did: verifiedOwnerChain.rootOwnerDid,
          ...(consumedOwnerApproval !== undefined
            ? {
                owner_approval_verified: true,
                owner_approval_id: consumedOwnerApproval.verified.approval.id,
              }
            : {}),
        }
      : undefined;

  if (consumedOwnerApproval !== undefined) {
    const approvedRes = approveWithOwnerApproval(evaluated, consumedOwnerApproval);
    if (!approvedRes.ok) {
      return jsonResponse({ error: approvedRes.error.code, message: approvedRes.error.message }, 403);
    }
    const delivered = await signAndDeliver(
      approvedRes.value,
      deps.outboundTransport,
      deps,
      nowUnixSecs,
      extraResponseFields,
    );
    return delivered.response;
  }

  const clearedRes = clearPolicyEvaluated(evaluated);
  if (!clearedRes.ok) {
    return jsonResponse({ error: clearedRes.error.code, message: clearedRes.error.message }, 403);
  }

  // Stage 7 -> 8 -> 9: Cleared -> Signed -> Submitted -> Accepted | TransportFailed
  const delivered = await signAndDeliver(
    clearedRes.value,
    deps.outboundTransport,
    deps,
    nowUnixSecs,
    extraResponseFields,
  );
  return delivered.response;
}

// ---------------------------------------------------------------------------
// Owner Approval Endpoints (`GET /v2/approvals/:id`, `POST .../confirm|reject`)
// ---------------------------------------------------------------------------

async function extractTokenAndOptionalDigest(request: Request): Promise<
  Result<{ readonly token: string; readonly suppliedDigest?: Hex32 | undefined }, Response>
> {
  const url = new URL(request.url);
  let token = url.searchParams.get("token") ?? request.headers.get("x-approval-token") ?? undefined;
  let suppliedDigest: Hex32 | undefined;

  if (request.method === "POST") {
    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    const rawBytes = new Uint8Array(await request.arrayBuffer());
    const decodedRes = utf8DecodeStrict(rawBytes);
    if (!decodedRes.ok) {
      return err(jsonResponse({ error: "INVALID_REQUEST", message: "invalid UTF-8 body" }, 400));
    }
    const bodyText = decodedRes.value;
    if (bodyText.trim().length > 0) {
      if (contentType.includes("application/x-www-form-urlencoded")) {
        const params = new URLSearchParams(bodyText);
        const formToken = params.get("token");
        if (formToken !== null && formToken.length > 0) {
          token = formToken;
        }
        const formDigest = params.get("prepared_digest");
        if (formDigest !== null && formDigest.length > 0) {
          const dRes = parseHex32(formDigest);
          if (!dRes.ok) {
            return err(
              jsonResponse({ error: "INVALID_HEX32", message: "prepared_digest must be Hex32" }, 400),
            );
          }
          suppliedDigest = dRes.value;
        }
      } else {
        let parsed: unknown;
        try {
          parsed = JSON.parse(bodyText);
        } catch {
          return err(jsonResponse({ error: "INVALID_REQUEST", message: "invalid JSON body" }, 400));
        }
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          const rec: Record<string, unknown> = Object.fromEntries(Object.entries(parsed));
          if (typeof rec["token"] === "string" && rec["token"].length > 0) {
            token = rec["token"];
          }
          if (rec["prepared_digest"] !== undefined) {
            if (typeof rec["prepared_digest"] !== "string") {
              return err(
                jsonResponse({ error: "INVALID_REQUEST", message: "prepared_digest must be Hex32" }, 400),
              );
            }
            const dRes = parseHex32(rec["prepared_digest"]);
            if (!dRes.ok) {
              return err(
                jsonResponse({ error: "INVALID_HEX32", message: "prepared_digest must be Hex32" }, 400),
              );
            }
            suppliedDigest = dRes.value;
          }
        }
      }
    }
  }

  if (token === undefined || token.length === 0) {
    return err(
      jsonResponse({ error: "MISSING_APPROVAL_TOKEN", message: "approval token is required" }, 401),
    );
  }

  return ok({ token, ...(suppliedDigest !== undefined ? { suppliedDigest } : {}) });
}

async function loadAndVerifyApprovalRequest(
  rawIdParam: string,
  token: string,
  expectedAction: ApprovalTokenAction,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<Result<ApprovalRecord, Response>> {
  const idRes = parseDecodedUlidParam(rawIdParam);
  if (!idRes.ok) {
    return idRes;
  }
  const approvalId = idRes.value;

  const recRes = await getApprovalById(deps.configDb, approvalId);
  if (!recRes.ok) {
    return err(jsonResponse({ error: "APPROVAL_STORE_UNAVAILABLE", message: "internal error" }, 503));
  }
  if (recRes.value === null) {
    return err(jsonResponse({ error: "APPROVAL_NOT_FOUND", message: "approval not found" }, 404));
  }
  const approval = recRes.value;

  const tokRes = await verifyApprovalLinkToken(
    deps.approvalHmacSecret,
    token,
    approval.id,
    approval.preparedDigest,
    expectedAction,
    nowUnixSecs,
  );
  if (!tokRes.ok) {
    if (tokRes.error.code === "APPROVAL_SECRET_UNAVAILABLE") {
      return err(
        jsonResponse({ error: "APPROVAL_SECRET_UNAVAILABLE", message: "approval verification unavailable" }, 503),
      );
    }
    return err(jsonResponse({ error: tokRes.error.code, message: "invalid or expired approval token" }, 401));
  }

  return ok(approval);
}

function renderApprovalPreviewHtml(input: {
  readonly approval: ApprovalRecord;
  readonly status: string;
  readonly msg: PreparedMessageContent | undefined;
  readonly confirmToken: string | undefined;
  readonly rejectToken: string | undefined;
}): string {
  const { approval, status, msg, confirmToken, rejectToken } = input;
  const escapedId = escapeHtml(approval.id);
  const escapedDigest = escapeHtml(approval.preparedDigest);
  const headersHtml =
    msg !== undefined && msg.extraHeaders.length > 0
      ? `<ul>${msg.extraHeaders
          .map((h) => `<li><code>${escapeHtml(h.name)}: ${escapeHtml(h.value)}</code></li>`)
          .join("")}</ul>`
      : "<p><em>None</em></p>";

  const htmlBodySection =
    msg !== undefined && msg.html !== undefined
      ? `<h2>HTML Body (raw source)</h2><pre>${escapeHtml(msg.html)}</pre>`
      : "<h2>HTML Body</h2><p><em>None</em></p>";

  const actionsSection =
    status === "pending" && confirmToken !== undefined && rejectToken !== undefined
      ? `<form method="POST" action="/v2/approvals/${escapedId}/confirm">` +
        `<input type="hidden" name="token" value="${escapeHtml(confirmToken)}">` +
        `<input type="hidden" name="prepared_digest" value="${escapedDigest}">` +
        `<button type="submit">Approve &amp; Send</button>` +
        `</form>` +
        `<form method="POST" action="/v2/approvals/${escapedId}/reject">` +
        `<input type="hidden" name="token" value="${escapeHtml(rejectToken)}">` +
        `<button type="submit">Reject</button>` +
        `</form>`
      : `<p>Status: <strong>${escapeHtml(status)}</strong> (no action available).</p>`;

  return (
    `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>MultiMail Approval ${escapedId}</title></head><body>` +
    `<h1>MultiMail v2 Approval Preview</h1>` +
    `<dl>` +
    `<dt>Approval ID</dt><dd><code>${escapedId}</code></dd>` +
    `<dt>Status</dt><dd>${escapeHtml(status)}</dd>` +
    `<dt>Prepared Digest</dt><dd><code>${escapedDigest}</code></dd>` +
    `<dt>Agent DID</dt><dd><code>${escapeHtml(approval.agentDid)}</code></dd>` +
    `<dt>From</dt><dd>${escapeHtml(msg?.from ?? approval.mailbox)}</dd>` +
    `<dt>To</dt><dd>${escapeHtml(msg !== undefined ? msg.to.join(", ") : "")}</dd>` +
    `<dt>Cc</dt><dd>${escapeHtml(msg !== undefined ? msg.cc.join(", ") : "")}</dd>` +
    `<dt>Subject</dt><dd>${escapeHtml(msg?.decodedSubject ?? "")}</dd>` +
    `</dl>` +
    `<h2>Extra Headers</h2>${headersHtml}` +
    `<h2>Text Body</h2><pre>${escapeHtml(msg?.text ?? "")}</pre>` +
    htmlBodySection +
    actionsSection +
    `</body></html>`
  );
}

/**
 * `GET /v2/approvals/:id?token=<preview_token>`
 *
 * Read-only digest-bound preview showing ALL caller-controlled fields (`from`, `to`,
 * `cc`, `subject`, full `text`, full `html`, all `extra_headers`, `prepared_digest`).
 * Performs **ZERO** state changes so email link-scanner prefetches can never approve
 * or reject a message (R-T5, P1-1, P2-4, P2-12).
 */
export async function handleGetApprovalPreview(
  request: Request,
  rawIdParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const nowUnixSecs = deps.nowUnixSecs();
  const tokInput = await extractTokenAndOptionalDigest(request);
  if (!tokInput.ok) {
    return tokInput.error;
  }

  const approvalRes = await loadAndVerifyApprovalRequest(
    rawIdParam,
    tokInput.value.token,
    "preview",
    deps,
    nowUnixSecs,
  );
  if (!approvalRes.ok) {
    return approvalRes.error;
  }
  const approval = approvalRes.value;
  const restored = await restorePendingApproval(approval, nowUnixSecs);
  const status = getApprovalStatus(approval, nowUnixSecs);

  // Mint action-bound `"confirm"` and `"reject"` tokens (ZERO DB mutation!).
  let confirmToken: string | undefined;
  let rejectToken: string | undefined;
  if (status === "pending") {
    const cRes = await createApprovalLinkToken(
      deps.approvalHmacSecret,
      approval.id,
      approval.preparedDigest,
      "confirm",
      nowUnixSecs,
      approval.expiresAt,
    );
    const rRes = await createApprovalLinkToken(
      deps.approvalHmacSecret,
      approval.id,
      approval.preparedDigest,
      "reject",
      nowUnixSecs,
      approval.expiresAt,
    );
    if (cRes.ok) {
      confirmToken = cRes.value.token;
    }
    if (rRes.ok) {
      rejectToken = rRes.value.token;
    }
  }

  if (prefersHtmlResponse(request)) {
    const html = renderApprovalPreviewHtml({
      approval,
      status,
      msg: restored.ok ? restored.value.message : undefined,
      confirmToken,
      rejectToken,
    });
    return htmlResponse(html, 200);
  }

  return jsonResponse(
    {
      id: approval.id,
      status,
      mailbox: approval.mailbox,
      agent_did: approval.agentDid,
      action_class: approval.actionClass,
      prepared_digest: approval.preparedDigest,
      created_at: approval.createdAt,
      expires_at: approval.expiresAt,
      consumed_at: approval.consumedAt,
      rejected_at: approval.rejectedAt,
      confirm_method: "POST",
      ...(confirmToken !== undefined ? { confirm_token: confirmToken } : {}),
      ...(rejectToken !== undefined ? { reject_token: rejectToken } : {}),
      ...(restored.ok
        ? {
            preview: {
              from: restored.value.message.from,
              to: restored.value.message.to,
              cc: restored.value.message.cc,
              subject: restored.value.message.decodedSubject,
              text: restored.value.message.text,
              html: restored.value.message.html ?? null,
              extra_headers: restored.value.message.extraHeaders,
              prepared_digest: restored.value.message.preparedDigest,
            },
          }
        : {}),
    },
    200,
  );
}

/**
 * `POST /v2/approvals/:id/confirm`
 *
 * Verifies action-bound `"confirm"` HMAC token, verifies exact digest binding,
 * re-verifies active agent binding AND stored delegation COSE_Sign1 + live DID
 * resolution (P2-11), atomically consumes the single-use approval in D1
 * (`409 Conflict` on double-click), advances `PendingApproval → Approved → Signed → Submitted`,
 * and sends **exactly one** message.
 */
export async function handleConfirmApproval(
  request: Request,
  rawIdParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const nowUnixSecs = deps.nowUnixSecs();

  const signerCheck = await verifySignerConfigured(deps.serviceSeedSecret);
  if (!signerCheck.ok) {
    return jsonResponse(
      { error: "SIGNER_UNAVAILABLE", message: "service signer unavailable" },
      503,
    );
  }

  const tokInput = await extractTokenAndOptionalDigest(request);
  if (!tokInput.ok) {
    return tokInput.error;
  }

  const approvalRes = await loadAndVerifyApprovalRequest(
    rawIdParam,
    tokInput.value.token,
    "confirm",
    deps,
    nowUnixSecs,
  );
  if (!approvalRes.ok) {
    return approvalRes.error;
  }
  const approval = approvalRes.value;

  // If caller supplied a prepared_digest, enforce exact match BEFORE consuming.
  const expectedDigest = tokInput.value.suppliedDigest ?? approval.preparedDigest;
  if (!constantTimeStringEqual(expectedDigest, approval.preparedDigest)) {
    return jsonResponse(
      {
        error: "DIGEST_MISMATCH",
        message: "supplied prepared_digest does not match approval record digest",
      },
      409,
    );
  }

  if (approval.actionClass !== "send") {
    return jsonResponse(
      {
        error: "UNSUPPORTED_ACTION_CLASS",
        message: `approval action_class '${approval.actionClass}' cannot be sent`,
      },
      400,
    );
  }

  // Re-verify active mailbox & agent binding BEFORE consuming approval.
  const policyRes = await loadMailboxSendPolicy(
    deps.configDb,
    approval.mailbox,
    deps.ownerNotificationEmail,
  );
  if (!policyRes.ok) {
    return policyRes.error;
  }

  const releaseIdempotencyOnPreConsumeFailure = async (msgId: string): Promise<void> => {
    try {
      await deps.agentDo.recordSubmitted(
        approval.agentDid,
        approval.preparedDigest,
        approval.mailbox,
        msgId,
        "failed",
        nowUnixSecs,
      );
    } catch {
      // Best-effort release (P2-2).
    }
  };

  const bindingCheck = await verifyMailboxBinding(
    deps.configDb,
    approval.agentDid,
    approval.mailbox,
    SEND_CAPABILITY,
  );
  if (!bindingCheck.ok) {
    if (bindingCheck.error.code === "DB_ERROR") {
      return jsonResponse({ error: "BINDING_STORE_UNAVAILABLE", message: "internal error" }, 503);
    }
    await releaseIdempotencyOnPreConsumeFailure(approval.id);
    return jsonResponse(
      { error: bindingCheck.error.code, message: "agent binding is no longer active" },
      403,
    );
  }

  // Rehydrate & re-verify stored payload digest integrity BEFORE atomic consumption.
  const pendingRes = await restorePendingApproval(approval, nowUnixSecs);
  if (!pendingRes.ok) {
    const status = pendingRes.error.code === "DIGEST_MISMATCH" ? 409 : 500;
    return jsonResponse({ error: pendingRes.error.code, message: pendingRes.error.message }, status);
  }

  if (Math.floor(nowUnixSecs) > pendingRes.value.delegationExp) {
    await releaseIdempotencyOnPreConsumeFailure(pendingRes.value.message.mmMsgId);
    return jsonResponse(
      {
        error: "DELEGATION_EXPIRED",
        message: "underlying agent delegation has expired; cannot sign service claim",
      },
      410,
    );
  }

  // P2-11: Re-verify the stored delegation COSE_Sign1 signature AND re-resolve
  // the agent's did:webvh DID (rejecting deactivated DIDs or revoked keys) BEFORE
  // atomically consuming the approval!
  const reverifyDlgRes = await verifyCallerDelegation(
    pendingRes.value.delegationCose,
    approval.agentDid,
    approval.mailbox,
    policyRes.value.ownerDid,
    deps,
    nowUnixSecs,
  );
  if (!reverifyDlgRes.ok) {
    await releaseIdempotencyOnPreConsumeFailure(pendingRes.value.message.mmMsgId);
    return reverifyDlgRes.error;
  }

  // Re-verify any stored `layr0-delegation-v1` chain against live did:webvh & freshness BEFORE consuming.
  let pendingForApprove = pendingRes.value;
  if (pendingForApprove.storedOwnerDelegation !== undefined) {
    const ownerReverifyRes = await verifyOwnerDelegationForMailbox(
      pendingForApprove.storedOwnerDelegation,
      approval.agentDid,
      approval.mailbox,
      policyRes.value.ownerDid,
      deps,
      nowUnixSecs,
    );
    if (!ownerReverifyRes.ok) {
      await releaseIdempotencyOnPreConsumeFailure(pendingForApprove.message.mmMsgId);
      return ownerReverifyRes.error;
    }
    const encodedDlgRes = await encodeOwnerDelegationHeadersV1(
      ownerReverifyRes.value.verifiedChain.leaf,
      ownerReverifyRes.value.verifiedChain.chain.slice(1),
    );
    if (!encodedDlgRes.ok) {
      await releaseIdempotencyOnPreConsumeFailure(pendingForApprove.message.mmMsgId);
      return jsonResponse(
        {
          error: "HEADER_BUDGET_EXCEEDED",
          reason: encodedDlgRes.error.code,
          message: encodedDlgRes.error.message,
        },
        422,
      );
    }
    pendingForApprove = attachOwnerProofToPending(pendingForApprove, {
      ownerProofHeaders: encodedDlgRes.value.headers,
      ownerDelegation: {
        leaf: ownerReverifyRes.value.verifiedChain.leaf,
        parents: ownerReverifyRes.value.verifiedChain.chain.slice(1),
        ownerDid: ownerReverifyRes.value.verifiedChain.rootOwnerDid,
        leafDigest: ownerReverifyRes.value.verifiedChain.leafDigest,
      },
    });
  }

  // Deterministic pre-send gate BEFORE the single-use approval is consumed, so a missing
  // transport or an oversized header set never burns the owner's confirmation. A missing
  // transport leaves the approval pending and the reservation intact for a later retry.
  if (deps.outboundTransport === undefined) {
    return transportUnavailableResponse();
  }
  const confirmPreflightRes = await preflightAgentSendHeaders(pendingForApprove, {
    serviceDid: deps.serviceDid,
    seedSecret: deps.serviceSeedSecret,
  });
  if (!confirmPreflightRes.ok) {
    if (confirmPreflightRes.error.httpStatus !== 503) {
      await releaseIdempotencyOnPreConsumeFailure(pendingForApprove.message.mmMsgId);
    }
    return headerPreflightErrorResponse(confirmPreflightRes.error);
  }

  // Single-statement atomic D1 consume (prevents double-click double-send).
  const actor = "owner:hmac-link";
  const consumeRes = await consumeApprovalAtomic(
    deps.configDb,
    approval.id,
    expectedDigest,
    actor,
    nowUnixSecs,
  );
  if (!consumeRes.ok) {
    const code = consumeRes.error.code;
    if (code === "ALREADY_CONSUMED" || code === "ALREADY_REJECTED" || code === "DIGEST_MISMATCH") {
      return jsonResponse({ error: code, message: consumeRes.error.message }, 409);
    }
    if (code === "APPROVAL_EXPIRED") {
      return jsonResponse({ error: code, message: consumeRes.error.message }, 410);
    }
    if (code === "APPROVAL_NOT_FOUND") {
      return jsonResponse({ error: code, message: consumeRes.error.message }, 404);
    }
    return jsonResponse({ error: "APPROVAL_STORE_UNAVAILABLE", message: "internal error" }, 503);
  }

  // PendingApproval -> Approved
  const approvedRes = approvePendingSend(pendingForApprove, {
    id: consumeRes.value.id,
    consumedAt: consumeRes.value.consumedAt,
    actor,
  });
  if (!approvedRes.ok) {
    return jsonResponse({ error: approvedRes.error.code, message: approvedRes.error.message }, 409);
  }

  // Approved -> Signed -> Submitted -> Accepted | TransportFailed
  const delivered = await signAndDeliver(
    approvedRes.value,
    deps.outboundTransport,
    deps,
    nowUnixSecs,
    { approval_id: approval.id },
  );

  if (delivered.providerMessageId !== undefined) {
    await recordApprovalProviderMessageId(deps.configDb, approval.id, delivered.providerMessageId);
  }

  return delivered.response;
}

/**
 * `POST /v2/approvals/:id/reject`
 *
 * Verifies action-bound `"reject"` HMAC token and atomically marks a pending
 * approval rejected (`409 Conflict` if already consumed or rejected).
 */
export async function handleRejectApproval(
  request: Request,
  rawIdParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const nowUnixSecs = deps.nowUnixSecs();
  const tokInput = await extractTokenAndOptionalDigest(request);
  if (!tokInput.ok) {
    return tokInput.error;
  }

  const approvalRes = await loadAndVerifyApprovalRequest(
    rawIdParam,
    tokInput.value.token,
    "reject",
    deps,
    nowUnixSecs,
  );
  if (!approvalRes.ok) {
    return approvalRes.error;
  }
  const approval = approvalRes.value;

  const pendingRes = await restorePendingApproval(approval, nowUnixSecs);
  const actor = "owner:hmac-link";
  const rejectRes = await rejectApprovalAtomic(
    deps.configDb,
    approval.id,
    approval.preparedDigest,
    actor,
    nowUnixSecs,
  );
  if (!rejectRes.ok) {
    const code = rejectRes.error.code;
    if (code === "ALREADY_CONSUMED" || code === "ALREADY_REJECTED" || code === "DIGEST_MISMATCH") {
      return jsonResponse({ error: code, message: rejectRes.error.message }, 409);
    }
    if (code === "APPROVAL_EXPIRED") {
      return jsonResponse({ error: code, message: rejectRes.error.message }, 410);
    }
    if (code === "APPROVAL_NOT_FOUND") {
      return jsonResponse({ error: code, message: rejectRes.error.message }, 404);
    }
    return jsonResponse({ error: "APPROVAL_STORE_UNAVAILABLE", message: "internal error" }, 503);
  }

  // Release idempotency slot on rejection so the digest is not left wedged in 'reserved'.
  try {
    await deps.agentDo.recordSubmitted(
      approval.agentDid,
      approval.preparedDigest,
      approval.mailbox,
      pendingRes.ok ? pendingRes.value.message.mmMsgId : approval.id,
      "failed",
      rejectRes.value.rejectedAt,
    );
  } catch {
    // Best-effort release.
  }

  const rejectedStage = pendingRes.ok
    ? rejectPendingSend(pendingRes.value, rejectRes.value.rejectedAt, actor)
    : undefined;

  return jsonResponse(
    {
      status: "rejected",
      approval_id: approval.id,
      prepared_digest: rejectedStage?.preparedDigest ?? approval.preparedDigest,
      rejected_at: rejectRes.value.rejectedAt,
    },
    200,
  );
}

// ---------------------------------------------------------------------------
// P1-3: `SEND_RETRY_QUEUE` Consumer
// ---------------------------------------------------------------------------

function parseRetryQueueMessage(raw: unknown): SendRetryQueueMessage | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rec: Record<string, unknown> = Object.fromEntries(Object.entries(raw));
  if (rec["schema"] !== "multimail.v2.send-retry/1") {
    return null;
  }
  const agentDid = rec["agentDid"];
  const mmMsgId = rec["mmMsgId"];
  const rawDigest = rec["preparedDigest"];
  const rawFrom = rec["from"];
  const rawTo = rec["to"];
  const rawCc = rec["cc"];
  const subject = rec["subject"];
  const text = rec["text"];
  const rawHtml = rec["html"];
  const rawHeaders = rec["headers"];
  const attempt = rec["attempt"];
  const reason = rec["reason"];
  const enqueuedAt = rec["enqueuedAt"];

  if (
    typeof agentDid !== "string" ||
    agentDid.length === 0 ||
    typeof mmMsgId !== "string" ||
    mmMsgId.length === 0 ||
    typeof rawDigest !== "string" ||
    typeof rawFrom !== "string" ||
    !Array.isArray(rawTo) ||
    !rawTo.every((t) => typeof t === "string") ||
    !Array.isArray(rawCc) ||
    !rawCc.every((c) => typeof c === "string") ||
    typeof subject !== "string" ||
    typeof text !== "string" ||
    (rawHtml !== undefined && typeof rawHtml !== "string") ||
    rawHeaders === null ||
    typeof rawHeaders !== "object" ||
    Array.isArray(rawHeaders) ||
    typeof attempt !== "number" ||
    (reason !== "E_DAILY_LIMIT_EXCEEDED" && reason !== "E_RATE_LIMIT_EXCEEDED") ||
    typeof enqueuedAt !== "number"
  ) {
    return null;
  }

  const digestRes = parseHex32(rawDigest);
  const fromRes = parseMailboxAddr(rawFrom);
  if (!digestRes.ok || !fromRes.ok) {
    return null;
  }

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (typeof v !== "string") {
      return null;
    }
    headers[k] = v;
  }

  return {
    schema: "multimail.v2.send-retry/1",
    agentDid,
    mmMsgId,
    preparedDigest: digestRes.value,
    from: fromRes.value,
    to: rawTo,
    cc: rawCc,
    subject,
    text,
    ...(rawHtml !== undefined ? { html: rawHtml } : {}),
    headers,
    attempt,
    reason,
    enqueuedAt,
  };
}

function computeRetryBackoffSecs(
  code: "E_DAILY_LIMIT_EXCEEDED" | "E_RATE_LIMIT_EXCEEDED",
  attempts: number,
): number {
  const safeStep = Math.max(0, Math.min(Math.floor(attempts) - 1, 5));
  if (code === "E_DAILY_LIMIT_EXCEEDED") {
    return Math.max(3600, Math.min(14_400, 1800 * 2 ** Math.min(safeStep, 3)));
  }
  return Math.min(14_400, 300 * 2 ** safeStep);
}

/**
 * Consume a batch of retry messages from `SEND_RETRY_QUEUE` (P1-3, Residual P1, P2-1).
 *
 * For each message:
 * - Atomically claim via `AgentDO.claimQueuedRetry` (CAS `'queued_for_retry' -> 'submitted'`)
 *   BEFORE invoking `transport.submitRetry` (prevents at-least-once double-send).
 * - On success: `recordSubmitted("accepted")` + `msg.ack()`.
 * - On transient quota error (`E_DAILY_LIMIT_EXCEEDED` / `E_RATE_LIMIT_EXCEEDED`):
 *   - If `msg.attempts >= MAX_SEND_RETRY_ATTEMPTS`: log structured alert, record `'failed'`
 *     so the digest is never permanently wedged at `409`, and `msg.ack()`.
 *   - Otherwise: transition back to `'queued_for_retry'` and `msg.retry({ delaySeconds })`.
 * - On permanent error (`E_HEADER_VALUE_TOO_LONG` / `E_RECIPIENT_SUPPRESSED` / other):
 *   `recordSubmitted("failed")` + `msg.ack()`.
 */
export async function handleSendRetryBatch(
  batch: MessageBatch,
  deps: CoreRuntimeDeps,
): Promise<void> {
  const nowUnixSecs = deps.nowUnixSecs();
  const nowMs = Math.floor(nowUnixSecs) * 1000;
  const transport = deps.outboundTransport;

  for (const msg of batch.messages) {
    const parsed = parseRetryQueueMessage(msg.body);
    if (parsed === null) {
      msg.ack();
      continue;
    }

    // P2-1: Atomic CAS claim BEFORE calling transport.submitRetry (prevents double-send).
    let claimRes;
    try {
      claimRes = await deps.agentDo.claimQueuedRetry(parsed.agentDid, parsed.preparedDigest, nowMs);
    } catch {
      msg.retry({ delaySeconds: 60 });
      continue;
    }

    if (!claimRes.claimed) {
      // Already accepted, already claimed by another consumer, or failed -> skip & ack.
      msg.ack();
      continue;
    }

    if (transport === undefined || transport.submitRetry === undefined) {
      try {
        await deps.agentDo.recordSubmitted(
          parsed.agentDid,
          parsed.preparedDigest,
          parsed.from,
          parsed.mmMsgId,
          "queued_for_retry",
          nowUnixSecs,
        );
      } catch {
        // Bounded lease ensures recovery even if DO write fails.
      }
      msg.retry({ delaySeconds: 60 });
      continue;
    }

    const res = await transport.submitRetry(parsed);
    if (res.ok) {
      try {
        await deps.agentDo.recordSubmitted(
          parsed.agentDid,
          parsed.preparedDigest,
          parsed.from,
          parsed.mmMsgId,
          "accepted",
          res.value.acceptedAt,
          res.value.providerMessageId,
        );
      } catch {
        // Transport already accepted; residual at-least-once risk documented in docs/requirements.md (R-O5).
      }
      msg.ack();
      continue;
    }

    if (
      res.error.code === "E_DAILY_LIMIT_EXCEEDED" ||
      res.error.code === "E_RATE_LIMIT_EXCEEDED"
    ) {
      if (msg.attempts >= MAX_SEND_RETRY_ATTEMPTS) {
        // Residual P1: Exhausted retry budget -> record `'failed'` + alert + ack so digest never wedges at 409!
        console.error(
          "[mmv2-retry-exhausted]",
          JSON.stringify({
            agentDid: parsed.agentDid,
            mmMsgId: parsed.mmMsgId,
            preparedDigest: parsed.preparedDigest,
            attempts: msg.attempts,
            code: res.error.code,
          }),
        );
        try {
          await deps.agentDo.recordSubmitted(
            parsed.agentDid,
            parsed.preparedDigest,
            parsed.from,
            parsed.mmMsgId,
            "failed",
            nowUnixSecs,
          );
        } catch {
          // Bounded lease expires cleanly if DO write fails.
        }
        msg.ack();
        continue;
      }

      const delaySeconds = computeRetryBackoffSecs(res.error.code, msg.attempts);
      try {
        await deps.agentDo.recordSubmitted(
          parsed.agentDid,
          parsed.preparedDigest,
          parsed.from,
          parsed.mmMsgId,
          "queued_for_retry",
          nowUnixSecs,
        );
      } catch {
        // Bounded lease ensures recovery if DO write fails.
      }
      msg.retry({ delaySeconds });
      continue;
    }

    try {
      await deps.agentDo.recordSubmitted(
        parsed.agentDid,
        parsed.preparedDigest,
        parsed.from,
        parsed.mmMsgId,
        "failed",
        nowUnixSecs,
      );
    } catch {
      // Bounded lease expires cleanly if DO write fails.
    }
    msg.ack();
  }
}
