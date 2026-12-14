/**
 * Digest-bound, single-use owner approvals (`R-T5`) & signed short-TTL
 * HMAC-SHA-256 approval-link tokens.
 *
 * Security invariants:
 * - Every approval row is keyed by ULID `id` and bound to `prepared_digest` (`Hex32`).
 * - Atomic single-use consumption executes a SINGLE conditional D1 statement:
 *   `UPDATE approvals SET consumed_at = ?, actor = ? WHERE id = ? AND prepared_digest = ? AND consumed_at IS NULL AND rejected_at IS NULL AND expires_at > ? RETURNING id`
 *   so concurrent/double-click confirm POSTs succeed at most once (`409 Conflict` on repeat).
 * - Approval-link tokens use HMAC-SHA-256 keyed by a dedicated `APPROVAL_HMAC_SECRET`
 *   Worker secret (>= 32 UTF-8 bytes), verified in constant time, binding `id`,
 *   `prepared_digest`, and short `exp` (default 15 minutes, capped at approval `expires_at`).
 * - `GET /v2/approvals/:id` performs ZERO database writes (safe against link scanners).
 */

import {
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  constantTimeEqual,
  constantTimeStringEqual,
  utf8Encode,
} from "../proof/bytes.ts";
import {
  isSealedOwnerApprovalV1,
  type VerifiedOwnerApprovalV1,
} from "../proof/delegation-v1.ts";
import {
  generateUlid,
  parseHex32,
  parseMailboxAddr,
  parseUlid,
  type Hex32,
  type MailboxAddr,
  type Ulid,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import type { ActionClass } from "./authorize.ts";

export const DEFAULT_APPROVAL_TTL_SECS = 72 * 3600; // 72 hours (259,200 s)
export const DEFAULT_APPROVAL_TOKEN_TTL_SECS = 24 * 3600; // 24 hours (86,400 s, P2-12)
export const MIN_APPROVAL_HMAC_SECRET_BYTES = 32;

const APPROVAL_TOKEN_DOMAIN = "mmv2-approval-link-v2";
const APPROVAL_TOKEN_VERSION = "v2";

export type ApprovalTokenAction = "preview" | "confirm" | "reject";
export type ApprovalStatus = "pending" | "consumed" | "rejected" | "expired";

export type ApprovalErrorCode =
  | "APPROVAL_SECRET_UNAVAILABLE"
  | "INVALID_TOKEN"
  | "TOKEN_EXPIRED"
  | "APPROVAL_NOT_FOUND"
  | "DIGEST_MISMATCH"
  | "ALREADY_CONSUMED"
  | "ALREADY_REJECTED"
  | "APPROVAL_EXPIRED"
  | "UNVERIFIED_OWNER_APPROVAL"
  | "REPLAYED_NONCE"
  | "DB_ERROR";

export type ApprovalError = {
  readonly code: ApprovalErrorCode;
  readonly message: string;
};

export interface ApprovalRecord {
  readonly id: Ulid;
  readonly mailbox: MailboxAddr;
  readonly agentDid: string;
  readonly sessionKey: string;
  readonly actionClass: ActionClass;
  readonly preparedDigest: Hex32;
  readonly payloadJson: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly consumedAt: number | null;
  readonly rejectedAt: number | null;
  readonly actor: string | null;
  readonly providerMessageId: string | null;
}

export interface CreateApprovalInput {
  readonly mailbox: MailboxAddr;
  readonly agentDid: string;
  readonly sessionKey: string;
  readonly actionClass: ActionClass;
  readonly preparedDigest: Hex32;
  readonly payloadJson: string;
  readonly nowUnixSecs: number;
  readonly ttlSecs?: number | undefined;
}

export interface VerifiedApprovalToken {
  readonly approvalId: Ulid;
  readonly preparedDigest: Hex32;
  readonly action: ApprovalTokenAction;
  readonly expiresAt: number;
}

// ---------------------------------------------------------------------------
// HMAC-SHA-256 Approval-Link Token Sign & Constant-Time Verify
// ---------------------------------------------------------------------------

async function importApprovalHmacKey(secret: string | undefined): Promise<Result<CryptoKey, ApprovalError>> {
  if (secret === undefined) {
    return err({
      code: "APPROVAL_SECRET_UNAVAILABLE",
      message: "APPROVAL_HMAC_SECRET is not configured",
    });
  }
  const secretBytes = utf8Encode(secret);
  if (secretBytes.byteLength < MIN_APPROVAL_HMAC_SECRET_BYTES) {
    return err({
      code: "APPROVAL_SECRET_UNAVAILABLE",
      message: `APPROVAL_HMAC_SECRET must be at least ${MIN_APPROVAL_HMAC_SECRET_BYTES} bytes`,
    });
  }
  const owned = new Uint8Array(secretBytes.byteLength);
  owned.set(secretBytes);
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      owned,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    return ok(key);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "APPROVAL_SECRET_UNAVAILABLE",
      message: `failed to import APPROVAL_HMAC_SECRET: ${detail}`,
    });
  }
}

function buildApprovalTokenInput(
  approvalId: Ulid,
  preparedDigest: Hex32,
  action: ApprovalTokenAction,
  expiresAt: number,
): Uint8Array {
  return utf8Encode(
    `${APPROVAL_TOKEN_DOMAIN}\n${approvalId}\n${preparedDigest}\n${action}\n${expiresAt}`,
  );
}

async function computeApprovalMac(
  key: CryptoKey,
  approvalId: Ulid,
  preparedDigest: Hex32,
  action: ApprovalTokenAction,
  expiresAt: number,
): Promise<Uint8Array> {
  const input = buildApprovalTokenInput(approvalId, preparedDigest, action, expiresAt);
  const owned = new Uint8Array(input.byteLength);
  owned.set(input);
  const macBuf = await crypto.subtle.sign("HMAC", key, owned);
  return new Uint8Array(macBuf);
}

/**
 * Create an action-bound HMAC-SHA-256 approval-link token bound to
 * `(approvalId, preparedDigest, action, expiresAt)` where `action ∈ {"preview", "confirm", "reject"}`
 * and `expiresAt = min(approvalExpiresAt, now + 86_400)` by default (P2-4, P2-12).
 */
export async function createApprovalLinkToken(
  secret: string | undefined,
  approvalId: Ulid,
  preparedDigest: Hex32,
  action: ApprovalTokenAction,
  nowUnixSecs: number,
  approvalExpiresAt: number,
  tokenTtlSecs: number = DEFAULT_APPROVAL_TOKEN_TTL_SECS,
): Promise<Result<{ readonly token: string; readonly expiresAt: number }, ApprovalError>> {
  const keyRes = await importApprovalHmacKey(secret);
  if (!keyRes.ok) {
    return keyRes;
  }
  const safeNow = Math.floor(nowUnixSecs);
  const safeTtl = Math.max(60, Math.floor(tokenTtlSecs));
  const expiresAt = Math.min(Math.floor(approvalExpiresAt), safeNow + safeTtl);
  const mac = await computeApprovalMac(keyRes.value, approvalId, preparedDigest, action, expiresAt);
  const token = `${APPROVAL_TOKEN_VERSION}.${action}.${expiresAt}.${base64UrlEncodeNoPad(mac)}`;
  return ok({ token, expiresAt });
}

/**
 * Constant-time verification of an action-bound HMAC-SHA-256 approval-link token
 * against expected `(approvalId, preparedDigest, expectedAction)` and current timestamp.
 * A token minted for one action (`"preview"`) is strictly rejected on other actions
 * (`"confirm"` / `"reject"`).
 */
export async function verifyApprovalLinkToken(
  secret: string | undefined,
  token: string,
  expectedApprovalId: Ulid,
  expectedDigest: Hex32,
  expectedAction: ApprovalTokenAction,
  nowUnixSecs: number,
): Promise<Result<VerifiedApprovalToken, ApprovalError>> {
  const keyRes = await importApprovalHmacKey(secret);
  if (!keyRes.ok) {
    return keyRes;
  }

  const parts = token.split(".");
  if (parts.length !== 4) {
    return err({ code: "INVALID_TOKEN", message: "malformed approval token" });
  }
  const [ver, actionRaw, expStr, macB64] = parts;
  if (
    ver !== APPROVAL_TOKEN_VERSION ||
    (actionRaw !== "preview" && actionRaw !== "confirm" && actionRaw !== "reject") ||
    expStr === undefined ||
    !/^[1-9]\d*$/.test(expStr) ||
    macB64 === undefined ||
    macB64.length === 0
  ) {
    return err({ code: "INVALID_TOKEN", message: "invalid approval token format" });
  }
  if (actionRaw !== expectedAction) {
    return err({
      code: "INVALID_TOKEN",
      message: `approval token action '${actionRaw}' is not valid for '${expectedAction}'`,
    });
  }
  const expiresAt = Number(expStr);
  if (!Number.isSafeInteger(expiresAt)) {
    return err({ code: "INVALID_TOKEN", message: "invalid approval token expiry" });
  }

  const suppliedMacRes = base64UrlDecodeNoPad(macB64);
  if (!suppliedMacRes.ok || suppliedMacRes.value.byteLength !== 32) {
    return err({ code: "INVALID_TOKEN", message: "invalid approval token MAC encoding" });
  }

  const expectedMac = await computeApprovalMac(
    keyRes.value,
    expectedApprovalId,
    expectedDigest,
    expectedAction,
    expiresAt,
  );
  if (!constantTimeEqual(expectedMac, suppliedMacRes.value)) {
    return err({ code: "INVALID_TOKEN", message: "approval token MAC verification failed" });
  }

  if (Math.floor(nowUnixSecs) >= expiresAt) {
    return err({ code: "TOKEN_EXPIRED", message: "approval token has expired" });
  }

  return ok({
    approvalId: expectedApprovalId,
    preparedDigest: expectedDigest,
    action: expectedAction,
    expiresAt,
  });
}

// ---------------------------------------------------------------------------
// D1 Approval Persistence & Atomic Single-Use Consumption
// ---------------------------------------------------------------------------

function asOptionalNumber(val: unknown): number | null {
  if (val === null || val === undefined) {
    return null;
  }
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

function asOptionalString(val: unknown): string | null {
  if (val === null || val === undefined) {
    return null;
  }
  return typeof val === "string" ? val : null;
}

function parseActionClass(raw: unknown): ActionClass | null {
  if (raw === "send" || raw === "admin" || raw === "release_attachment") {
    return raw;
  }
  return null;
}

function parseApprovalRow(row: unknown): Result<ApprovalRecord, ApprovalError> {
  if (row === null || typeof row !== "object") {
    return err({ code: "DB_ERROR", message: "malformed approval row" });
  }
  const rec: Record<string, unknown> = Object.fromEntries(Object.entries(row));
  const rawId = rec["id"];
  const rawMailbox = rec["mailbox"];
  const agentDid = rec["agent_did"];
  const sessionKey = rec["session_key"];
  const actionClass = parseActionClass(rec["action_class"]);
  const rawDigest = rec["prepared_digest"];
  const payloadJson = rec["payload_json"];
  const createdAt = rec["created_at"];
  const expiresAt = rec["expires_at"];

  if (
    typeof rawId !== "string" ||
    typeof rawMailbox !== "string" ||
    typeof agentDid !== "string" ||
    typeof sessionKey !== "string" ||
    actionClass === null ||
    typeof rawDigest !== "string" ||
    typeof payloadJson !== "string" ||
    typeof createdAt !== "number" ||
    typeof expiresAt !== "number"
  ) {
    return err({ code: "DB_ERROR", message: "approval row missing required fields" });
  }

  const idRes = parseUlid(rawId);
  const mbRes = parseMailboxAddr(rawMailbox);
  const digestRes = parseHex32(rawDigest);
  if (!idRes.ok || !mbRes.ok || !digestRes.ok) {
    return err({ code: "DB_ERROR", message: "approval row contains invalid branded identifiers" });
  }

  return ok({
    id: idRes.value,
    mailbox: mbRes.value,
    agentDid,
    sessionKey,
    actionClass,
    preparedDigest: digestRes.value,
    payloadJson,
    createdAt,
    expiresAt,
    consumedAt: asOptionalNumber(rec["consumed_at"]),
    rejectedAt: asOptionalNumber(rec["rejected_at"]),
    actor: asOptionalString(rec["actor"]),
    providerMessageId: asOptionalString(rec["provider_message_id"]),
  });
}

export function getApprovalStatus(rec: ApprovalRecord, nowUnixSecs: number): ApprovalStatus {
  if (rec.consumedAt !== null) {
    return "consumed";
  }
  if (rec.rejectedAt !== null) {
    return "rejected";
  }
  if (Math.floor(nowUnixSecs) >= rec.expiresAt) {
    return "expired";
  }
  return "pending";
}

export async function createApprovalRecord(
  db: D1Database,
  input: CreateApprovalInput,
): Promise<Result<ApprovalRecord, ApprovalError>> {
  const nowInt = Math.floor(input.nowUnixSecs);
  const ttlSecs =
    input.ttlSecs !== undefined && Number.isFinite(input.ttlSecs) && input.ttlSecs > 0
      ? Math.floor(input.ttlSecs)
      : DEFAULT_APPROVAL_TTL_SECS;
  const expiresAt = nowInt + ttlSecs;
  const id = generateUlid(nowInt * 1000);

  try {
    await db
      .prepare(
        `INSERT INTO approvals(
           id, mailbox, agent_did, session_key, action_class,
           prepared_digest, payload_json, created_at, expires_at,
           consumed_at, rejected_at, actor, provider_message_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, NULL)`,
      )
      .bind(
        id,
        input.mailbox,
        input.agentDid,
        input.sessionKey,
        input.actionClass,
        input.preparedDigest,
        input.payloadJson,
        nowInt,
        expiresAt,
      )
      .run();

    return ok({
      id,
      mailbox: input.mailbox,
      agentDid: input.agentDid,
      sessionKey: input.sessionKey,
      actionClass: input.actionClass,
      preparedDigest: input.preparedDigest,
      payloadJson: input.payloadJson,
      createdAt: nowInt,
      expiresAt,
      consumedAt: null,
      rejectedAt: null,
      actor: null,
      providerMessageId: null,
    });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "DB_ERROR", message: `failed to create approval record: ${detail}` });
  }
}

/**
 * Pure read of an approval record (ZERO state change; safe for `GET /v2/approvals/:id`).
 */
export async function getApprovalById(
  db: D1Database,
  id: Ulid,
): Promise<Result<ApprovalRecord | null, ApprovalError>> {
  try {
    const row: unknown = await db
      .prepare(
        `SELECT id, mailbox, agent_did, session_key, action_class,
                prepared_digest, payload_json, created_at, expires_at,
                consumed_at, rejected_at, actor, provider_message_id
         FROM approvals
         WHERE id = ?1
         LIMIT 1`,
      )
      .bind(id)
      .first();
    if (row === null) {
      return ok(null);
    }
    return parseApprovalRow(row);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "DB_ERROR", message: `failed to load approval: ${detail}` });
  }
}

/**
 * Check whether an approval exists and is currently valid (pending, unexpired,
 * and bound to `expectedMailbox` + `expectedDigest`) without consuming it.
 */
export async function checkApprovalValidForDigest(
  db: D1Database,
  id: Ulid,
  expectedMailbox: MailboxAddr,
  expectedDigest: Hex32,
  nowUnixSecs: number,
): Promise<Result<boolean, ApprovalError>> {
  const recRes = await getApprovalById(db, id);
  if (!recRes.ok) {
    return recRes;
  }
  const rec = recRes.value;
  if (rec === null) {
    return ok(false);
  }
  if (rec.mailbox !== expectedMailbox) {
    return ok(false);
  }
  if (!constantTimeStringEqual(rec.preparedDigest, expectedDigest)) {
    return ok(false);
  }
  return ok(getApprovalStatus(rec, nowUnixSecs) === "pending");
}

/**
 * Atomically consume an approval in ONE conditional D1 statement:
 * `UPDATE approvals SET consumed_at = ?1, actor = ?2 WHERE id = ?3 AND prepared_digest = ?4 AND consumed_at IS NULL AND rejected_at IS NULL AND expires_at > ?5 RETURNING id`
 *
 * Guarantees single-use execution even under concurrent/double-click POSTs.
 */
export async function consumeApprovalAtomic(
  db: D1Database,
  id: Ulid,
  expectedDigest: Hex32,
  actor: string,
  nowUnixSecs: number,
): Promise<Result<{ readonly id: Ulid; readonly consumedAt: number }, ApprovalError>> {
  const nowInt = Math.floor(nowUnixSecs);
  try {
    const updated: unknown = await db
      .prepare(
        `UPDATE approvals
         SET consumed_at = ?1, actor = ?2
         WHERE id = ?3
           AND prepared_digest = ?4
           AND consumed_at IS NULL
           AND rejected_at IS NULL
           AND expires_at > ?5
         RETURNING id`,
      )
      .bind(nowInt, actor, id, expectedDigest, nowInt)
      .first();

    if (updated !== null && typeof updated === "object") {
      return ok({ id, consumedAt: nowInt });
    }

    // Determine exact rejection reason for clean HTTP status mapping (404 / 409 / 410).
    const existingRes = await getApprovalById(db, id);
    if (!existingRes.ok) {
      return existingRes;
    }
    const existing = existingRes.value;
    if (existing === null) {
      return err({ code: "APPROVAL_NOT_FOUND", message: "approval not found" });
    }
    if (!constantTimeStringEqual(existing.preparedDigest, expectedDigest)) {
      return err({
        code: "DIGEST_MISMATCH",
        message: "approval prepared_digest does not match message digest",
      });
    }
    if (existing.consumedAt !== null) {
      return err({ code: "ALREADY_CONSUMED", message: "approval was already consumed" });
    }
    if (existing.rejectedAt !== null) {
      return err({ code: "ALREADY_REJECTED", message: "approval was already rejected" });
    }
    return err({ code: "APPROVAL_EXPIRED", message: "approval has expired" });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "DB_ERROR", message: `failed to consume approval: ${detail}` });
  }
}

/**
 * Atomically reject a pending approval (`409` if already consumed or rejected).
 */
export async function rejectApprovalAtomic(
  db: D1Database,
  id: Ulid,
  expectedDigest: Hex32,
  actor: string,
  nowUnixSecs: number,
): Promise<Result<{ readonly id: Ulid; readonly rejectedAt: number }, ApprovalError>> {
  const nowInt = Math.floor(nowUnixSecs);
  try {
    const updated: unknown = await db
      .prepare(
        `UPDATE approvals
         SET rejected_at = ?1, actor = ?2
         WHERE id = ?3
           AND prepared_digest = ?4
           AND consumed_at IS NULL
           AND rejected_at IS NULL
           AND expires_at > ?5
         RETURNING id`,
      )
      .bind(nowInt, actor, id, expectedDigest, nowInt)
      .first();

    if (updated !== null && typeof updated === "object") {
      return ok({ id, rejectedAt: nowInt });
    }

    const existingRes = await getApprovalById(db, id);
    if (!existingRes.ok) {
      return existingRes;
    }
    const existing = existingRes.value;
    if (existing === null) {
      return err({ code: "APPROVAL_NOT_FOUND", message: "approval not found" });
    }
    if (!constantTimeStringEqual(existing.preparedDigest, expectedDigest)) {
      return err({
        code: "DIGEST_MISMATCH",
        message: "approval prepared_digest does not match",
      });
    }
    if (existing.consumedAt !== null) {
      return err({ code: "ALREADY_CONSUMED", message: "approval was already consumed" });
    }
    if (existing.rejectedAt !== null) {
      return err({ code: "ALREADY_REJECTED", message: "approval was already rejected" });
    }
    return err({ code: "APPROVAL_EXPIRED", message: "approval has expired" });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "DB_ERROR", message: `failed to reject approval: ${detail}` });
  }
}

/**
 * Record the provider message ID on a consumed approval after outbound send succeeds.
 */
export async function recordApprovalProviderMessageId(
  db: D1Database,
  id: Ulid,
  providerMessageId: string,
): Promise<Result<void, ApprovalError>> {
  try {
    await db
      .prepare("UPDATE approvals SET provider_message_id = ?1 WHERE id = ?2")
      .bind(providerMessageId, id)
      .run();
    return ok(undefined);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "DB_ERROR", message: `failed to update approval provider id: ${detail}` });
  }
}

// ---------------------------------------------------------------------------
// Cryptographic `layr0-approval-v1` Single-Use Nonce Consumption (D1)
// ---------------------------------------------------------------------------

const CONSUMED_OWNER_APPROVAL_SYM: unique symbol = Symbol("ConsumedOwnerApprovalV1");
const SEALED_CONSUMED_OWNER_APPROVALS = new WeakSet<ConsumedOwnerApprovalV1>();

/**
 * Unforgeable runtime-sealed token proving a cryptographically verified
 * `layr0-approval-v1` record had its single-use `(owner_did, nonce)` atomically
 * consumed in D1 `owner_approval_nonces`.
 */
export interface ConsumedOwnerApprovalV1 {
  readonly [CONSUMED_OWNER_APPROVAL_SYM]: true;
  readonly verified: VerifiedOwnerApprovalV1;
  readonly mailbox: MailboxAddr;
  readonly consumedAt: number;
}

export function isSealedConsumedOwnerApprovalV1(
  value: ConsumedOwnerApprovalV1,
): boolean {
  return SEALED_CONSUMED_OWNER_APPROVALS.has(value);
}

/**
 * Atomically consume a single-use `layr0-approval-v1` nonce in D1 `owner_approval_nonces`.
 *
 * Security invariants:
 * - Rejects any unsealed `VerifiedOwnerApprovalV1` BEFORE touching D1 so forged
 *   records can NEVER poison valid nonces.
 * - Executes a single atomic conditional insert:
 *   `INSERT INTO owner_approval_nonces(...) VALUES (...) ON CONFLICT(owner_did, nonce) DO NOTHING RETURNING nonce`
 * - Returns `REPLAYED_NONCE` on any duplicate `(owner_did, nonce)` across concurrent calls.
 */
export async function consumeOwnerApprovalNonceAtomic(
  db: D1Database,
  verified: VerifiedOwnerApprovalV1,
  mailbox: MailboxAddr,
  nowUnixSecs: number,
): Promise<Result<ConsumedOwnerApprovalV1, ApprovalError>> {
  if (!isSealedOwnerApprovalV1(verified)) {
    return err({
      code: "UNVERIFIED_OWNER_APPROVAL",
      message: "cannot consume nonce for unsealed owner approval (verifyOwnerApproval required)",
    });
  }

  const nowInt = Math.floor(nowUnixSecs);
  try {
    const inserted: unknown = await db
      .prepare(
        `INSERT INTO owner_approval_nonces(
           owner_did, nonce, approval_id, agent_did, mailbox, action_digest, consumed_at, expires_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(owner_did, nonce) DO NOTHING
         RETURNING nonce`,
      )
      .bind(
        verified.ownerDid,
        verified.nonce,
        verified.approval.id,
        verified.agentDid,
        mailbox,
        verified.actionDigest,
        nowInt,
        verified.approval.expires_at,
      )
      .first();

    if (inserted === null || typeof inserted !== "object") {
      return err({
        code: "REPLAYED_NONCE",
        message: `approval nonce '${verified.nonce}' has already been consumed`,
      });
    }

    const token: ConsumedOwnerApprovalV1 = Object.freeze({
      [CONSUMED_OWNER_APPROVAL_SYM]: true as const,
      verified,
      mailbox,
      consumedAt: nowInt,
    });
    SEALED_CONSUMED_OWNER_APPROVALS.add(token);
    return ok(token);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "DB_ERROR",
      message: `failed to record owner approval nonce: ${detail}`,
    });
  }
}
