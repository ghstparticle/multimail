/**
 * SQLite-backed `MailboxDO` (per mailbox; single-writer by Durable Object construction).
 *
 * Concurrency & integrity guarantees (PR2 concurrency topology):
 * 1. `proof_seen`: inside ONE `transactionSync`, executes
 *    `INSERT INTO proof_seen(proof_id, raw_sha256, message_id, first_seen)
 *     VALUES (?, ?, ?, ?) ON CONFLICT(proof_id) DO NOTHING RETURNING proof_id`
 *    and branches on row count + constant-time `raw_sha256` comparison:
 *    - 1 row returned: fresh proof -> insert `freshEnvelope`.
 *    - 0 rows + same `raw_sha256`: idempotent SMTP redelivery -> drop without duplicate row.
 *    - 0 rows + different `raw_sha256`: `proof_replay` tamper -> store `replayEnvelope`
 *      (`unverified_external` + `proof_replay`) and append `proof_replay` audit entry.
 * 2. `messages`: `UNIQUE(raw_sha256)` enforces idempotent redelivery for non-proof messages;
 *    state transitions use compare-and-set (`WHERE id = ? AND state = ?`).
 * 3. `audit`: hash-chained append-only log where `seq = max + 1`, `prev = lastHash`,
 *    and `hash = sha256Sync(...)` are computed and inserted inside the SAME `transactionSync`.
 */

import { DurableObject } from "cloudflare:workers";
import type {
  OwnerDelegationEnvelopeSummary,
  UntrustedEmailEnvelope,
} from "../ingress/envelope.ts";
import type { MalformedReasonCode } from "../ingress/rejected.ts";
import type { TrustTier } from "../ingress/tier.ts";
import { concatBytes, constantTimeEqual, hexEncodeLower, utf8Encode } from "../proof/bytes.ts";
import type { ForensicKey, Hex32, RawKey, Ulid } from "../shared/brand.ts";
import { sha256Sync } from "../shared/sha256-sync.ts";

export type MessageState = "unread" | "read" | "archived" | "rejected_malformed";

export interface StoreInboundRequest {
  readonly id: Ulid;
  readonly receivedAtUnixSecs: number;
  readonly rawSha256: Hex32;
  readonly rawKey: RawKey;
  readonly proofIdHex?: Hex32 | undefined;
  readonly freshEnvelope: UntrustedEmailEnvelope;
  /**
   * Required whenever `proofIdHex !== undefined`: the downgraded envelope built
   * through `computeTierStage(..., { isReplay: true }) → buildEnvelopeStage(...)`.
   */
  readonly replayEnvelope?: UntrustedEmailEnvelope | undefined;
}

export type StoreInboundResult =
  | {
      readonly outcome: "stored";
      readonly messageId: string;
      readonly tier: TrustTier;
      readonly envelope: UntrustedEmailEnvelope;
    }
  | {
      readonly outcome: "replay";
      readonly messageId: string;
      readonly originalMessageId: string;
      readonly tier: "unverified_external";
      readonly envelope: UntrustedEmailEnvelope;
    }
  | {
      readonly outcome: "redelivery";
      readonly messageId: string;
      readonly tier: string;
      /** True when the original delivery persisted to DO but queue notification never completed. */
      readonly needsNotification: boolean;
    };

export interface StoreRejectedRequest {
  readonly id: Ulid;
  readonly receivedAtUnixSecs: number;
  readonly rawSha256: Hex32;
  readonly rawKey: ForensicKey | RawKey;
  readonly code: MalformedReasonCode;
  readonly message: string;
}

export interface StoreRejectedResult {
  readonly outcome: "stored_rejected" | "redelivery";
  readonly messageId: string;
}

export interface StoredMessageRow {
  readonly id: string;
  readonly received_at: number;
  readonly tier: string;
  readonly raw_sha256_hex: string;
  readonly raw_key: string;
  readonly envelope_json: string;
  readonly state: string;
  readonly notified_at: number | null;
}

export interface ListMessagesOptions {
  readonly includeRejected?: boolean | undefined;
  readonly limit?: number | undefined;
  /** Keyset pagination cursor encoded as `"<received_at>:<id>"`. */
  readonly cursor?: string | undefined;
}

export interface ListMessagesPage {
  readonly items: readonly StoredMessageRow[];
  readonly nextCursor: string | null;
}

export interface AuditEntryRow {
  readonly seq: number;
  readonly ts: number;
  readonly kind: string;
  readonly body: string;
  readonly prev_hex: string;
  readonly hash_hex: string;
}

export interface AuditChainVerification {
  readonly ok: boolean;
  readonly count: number;
  readonly lastSeq: number;
  readonly error?: string | undefined;
}

const AUDIT_DOMAIN_PREFIX = "multimail.v2.audit/1\n";
const GENESIS_PREV = new Uint8Array(32);

function hexToBytes32(hex: string): Uint8Array {
  if (hex.length !== 64) {
    throw new Error(`expected 64-char hex digest, got length ${hex.length}`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error("invalid hex byte in digest");
    }
    out[i] = byte;
  }
  return out;
}

function toUint8Array(val: SqlStorageValue | undefined): Uint8Array | undefined {
  if (val instanceof ArrayBuffer) {
    return new Uint8Array(val);
  }
  return undefined;
}

function toSqlBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function computeAuditHash(
  seq: number,
  ts: number,
  kind: string,
  body: string,
  prev: Uint8Array,
): Uint8Array {
  const meta = utf8Encode(`${AUDIT_DOMAIN_PREFIX}${seq}\n${ts}\n${kind}\n${body}\n`);
  return sha256Sync(concatBytes([meta, prev]));
}

export class MailboxDO extends DurableObject<unknown> {
  public constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env);
    this.initSchema();
  }

  private initSchema(): void {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS messages (
          id TEXT PRIMARY KEY,
          received_at INTEGER NOT NULL,
          tier TEXT NOT NULL,
          raw_sha256 BLOB NOT NULL,
          raw_key TEXT NOT NULL,
          envelope_json TEXT NOT NULL,
          state TEXT NOT NULL,
          notified_at INTEGER
        );
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS proof_seen (
          proof_id BLOB PRIMARY KEY,
          raw_sha256 BLOB NOT NULL,
          message_id TEXT NOT NULL,
          first_seen INTEGER NOT NULL
        );
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS owner_approval_nonces_seen (
          owner_did TEXT NOT NULL,
          nonce TEXT NOT NULL,
          raw_sha256 BLOB NOT NULL,
          message_id TEXT NOT NULL,
          first_seen INTEGER NOT NULL,
          PRIMARY KEY (owner_did, nonce)
        );
      `);
      this.ctx.storage.sql.exec(`
        CREATE UNIQUE INDEX IF NOT EXISTS messages_raw ON messages(raw_sha256);
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS audit (
          seq INTEGER PRIMARY KEY,
          ts INTEGER NOT NULL,
          kind TEXT NOT NULL,
          body TEXT NOT NULL,
          prev BLOB NOT NULL,
          hash BLOB NOT NULL
        );
      `);
    });
  }

  /**
   * Append a hash-chained audit entry. MUST be invoked inside an active `transactionSync`.
   */
  private appendAuditSync(ts: number, kind: string, bodyObj: Record<string, unknown>): void {
    const body = JSON.stringify(bodyObj);
    const lastRows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1",
      )
      .toArray();
    const last = lastRows[0];
    let nextSeq = 1;
    let prev: Uint8Array = GENESIS_PREV;
    if (last !== undefined) {
      const seqVal = last["seq"];
      const hashVal = toUint8Array(last["hash"]);
      if (typeof seqVal !== "number" || hashVal === undefined || hashVal.byteLength !== 32) {
        throw new Error("corrupt audit table head");
      }
      nextSeq = seqVal + 1;
      prev = hashVal;
    }
    const hash = computeAuditHash(nextSeq, ts, kind, body, prev);
    this.ctx.storage.sql.exec(
      "INSERT INTO audit(seq, ts, kind, body, prev, hash) VALUES (?, ?, ?, ?, ?, ?)",
      nextSeq,
      ts,
      kind,
      body,
      toSqlBuffer(prev),
      toSqlBuffer(hash),
    );
  }

  private findMessageByRawSha256Sync(
    rawSha256Buf: ArrayBuffer,
  ): { readonly id: string; readonly tier: string; readonly notifiedAt: number | null } | undefined {
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT id, tier, notified_at FROM messages WHERE raw_sha256 = ? LIMIT 1",
        rawSha256Buf,
      )
      .toArray();
    const row = rows[0];
    if (row === undefined) return undefined;
    const id = row["id"];
    const tier = row["tier"];
    const notifiedVal = row["notified_at"];
    if (typeof id === "string" && typeof tier === "string") {
      return {
        id,
        tier,
        notifiedAt: typeof notifiedVal === "number" ? notifiedVal : null,
      };
    }
    return undefined;
  }

  /**
   * Atomically enforce `proof_seen` anti-replay / SMTP redelivery deduplication,
   * insert the envelope into `messages`, and append to the hash-chained `audit` log.
   */
  public storeInbound(req: StoreInboundRequest): StoreInboundResult {
    const rawSha256Bytes = hexToBytes32(req.rawSha256);
    const rawSha256Buf = toSqlBuffer(rawSha256Bytes);

    return this.ctx.storage.transactionSync((): StoreInboundResult => {
      if (req.proofIdHex !== undefined) {
        const proofIdBytes = hexToBytes32(req.proofIdHex);
        const proofIdBuf = toSqlBuffer(proofIdBytes);

        // Single atomic conflict-guarded INSERT (no read-then-write gap).
        const insertedProof = this.ctx.storage.sql
          .exec<Record<string, SqlStorageValue>>(
            "INSERT INTO proof_seen(proof_id, raw_sha256, message_id, first_seen) VALUES (?, ?, ?, ?) ON CONFLICT(proof_id) DO NOTHING RETURNING proof_id",
            proofIdBuf,
            rawSha256Buf,
            req.id,
            req.receivedAtUnixSecs,
          )
          .toArray();

        if (insertedProof.length === 0) {
          // Conflict on `proof_id`: distinguish redelivery (same raw_sha256) vs replay (different raw_sha256).
          const existingRows = this.ctx.storage.sql
            .exec<Record<string, SqlStorageValue>>(
              "SELECT raw_sha256, message_id FROM proof_seen WHERE proof_id = ? LIMIT 1",
              proofIdBuf,
            )
            .toArray();
          const existing = existingRows[0];
          const existingRaw = existing !== undefined ? toUint8Array(existing["raw_sha256"]) : undefined;
          const existingMsgId =
            existing !== undefined && typeof existing["message_id"] === "string"
              ? existing["message_id"]
              : req.id;

          if (existingRaw !== undefined && constantTimeEqual(existingRaw, rawSha256Bytes)) {
            // Same proof_id + same raw_sha256 -> idempotent SMTP redelivery drop!
            const existingMsg = this.findMessageByRawSha256Sync(rawSha256Buf);
            return {
              outcome: "redelivery",
              messageId: existingMsg?.id ?? existingMsgId,
              tier: existingMsg?.tier ?? req.freshEnvelope.trust_tier,
              needsNotification: existingMsg !== undefined && existingMsg.notifiedAt === null,
            };
          }

          // Same proof_id + DIFFERENT raw_sha256 -> `proof_replay` tamper!
          const replayEnv = req.replayEnvelope;
          if (
            replayEnv === undefined ||
            replayEnv.trust_tier !== "unverified_external" ||
            !replayEnv.taint_flags.includes("proof_replay")
          ) {
            throw new Error(
              "fail-closed: replayEnvelope must be unverified_external with proof_replay taint flag",
            );
          }

          const insertedReplay = this.ctx.storage.sql
            .exec<Record<string, SqlStorageValue>>(
              "INSERT INTO messages(id, received_at, tier, raw_sha256, raw_key, envelope_json, state) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(raw_sha256) DO NOTHING RETURNING id",
              req.id,
              req.receivedAtUnixSecs,
              replayEnv.trust_tier,
              rawSha256Buf,
              req.rawKey,
              JSON.stringify(replayEnv),
              "unread",
            )
            .toArray();

          if (insertedReplay.length === 0) {
            const existingMsg = this.findMessageByRawSha256Sync(rawSha256Buf);
            return {
              outcome: "redelivery",
              messageId: existingMsg?.id ?? req.id,
              tier: existingMsg?.tier ?? "unverified_external",
              needsNotification: existingMsg !== undefined && existingMsg.notifiedAt === null,
            };
          }

          this.appendAuditSync(req.receivedAtUnixSecs, "proof_replay", {
            message_id: req.id,
            original_message_id: existingMsgId,
            proof_id: req.proofIdHex,
            raw_sha256: req.rawSha256,
            tier: "unverified_external",
          });

          return {
            outcome: "replay",
            messageId: req.id,
            originalMessageId: existingMsgId,
            tier: "unverified_external",
            envelope: replayEnv,
          };
        }

        // Fresh proof_id inserted (1 row): enforce single-use `(owner_did, nonce)`
        // anti-replay for verified `layr0-approval-v1` headers BEFORE storing the envelope.
        let effectiveEnvelope: UntrustedEmailEnvelope = req.freshEnvelope;
        let approvalNonceReplayAudit:
          | {
              readonly originalMessageId: string;
              readonly ownerDid: string;
              readonly nonce: string;
            }
          | undefined;

        const ownerDlg = req.freshEnvelope.auth.owner_delegation;
        if (
          req.freshEnvelope.provenance === "verified_agent_mldsa65" &&
          ownerDlg !== undefined &&
          ownerDlg.owner_delegation_verified &&
          ownerDlg.approval.status === "verified"
        ) {
          const ownerDid = ownerDlg.owner_did;
          const nonce = ownerDlg.approval.nonce;
          const insertedNonce = this.ctx.storage.sql
            .exec<Record<string, SqlStorageValue>>(
              "INSERT INTO owner_approval_nonces_seen(owner_did, nonce, raw_sha256, message_id, first_seen) VALUES (?, ?, ?, ?, ?) ON CONFLICT(owner_did, nonce) DO NOTHING RETURNING nonce",
              ownerDid,
              nonce,
              rawSha256Buf,
              req.id,
              req.receivedAtUnixSecs,
            )
            .toArray();

          if (insertedNonce.length === 0) {
            const existingNonceRows = this.ctx.storage.sql
              .exec<Record<string, SqlStorageValue>>(
                "SELECT raw_sha256, message_id FROM owner_approval_nonces_seen WHERE owner_did = ? AND nonce = ? LIMIT 1",
                ownerDid,
                nonce,
              )
              .toArray();
            const existingNonce = existingNonceRows[0];
            const existingNonceRaw =
              existingNonce !== undefined ? toUint8Array(existingNonce["raw_sha256"]) : undefined;
            const existingNonceMsgId =
              existingNonce !== undefined && typeof existingNonce["message_id"] === "string"
                ? existingNonce["message_id"]
                : req.id;

            const isSameRawRedelivery =
              existingNonceRaw !== undefined && constantTimeEqual(existingNonceRaw, rawSha256Bytes);
            if (!isSameRawRedelivery) {
              // Replay/transplant of a single-use X-MM-Approval nonce onto a distinct message:
              // downgrade approval to REPLAYED_NONCE while preserving verified_agent_mldsa65 & owner_delegation_verified.
              const downgradedOwnerDlg: OwnerDelegationEnvelopeSummary = {
                ...ownerDlg,
                approval_verified: false,
                approval: {
                  status: "invalid",
                  reason_code: "REPLAYED_NONCE",
                  message: `owner approval nonce '${nonce}' was already consumed by message '${existingNonceMsgId}'`,
                },
              };
              effectiveEnvelope = {
                ...req.freshEnvelope,
                auth: {
                  ...req.freshEnvelope.auth,
                  owner_delegation: downgradedOwnerDlg,
                },
              };
              approvalNonceReplayAudit = {
                originalMessageId: existingNonceMsgId,
                ownerDid,
                nonce,
              };
            }
          }
        }

        const insertedMsg = this.ctx.storage.sql
          .exec<Record<string, SqlStorageValue>>(
            "INSERT INTO messages(id, received_at, tier, raw_sha256, raw_key, envelope_json, state) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(raw_sha256) DO NOTHING RETURNING id",
            req.id,
            req.receivedAtUnixSecs,
            effectiveEnvelope.trust_tier,
            rawSha256Buf,
            req.rawKey,
            JSON.stringify(effectiveEnvelope),
            "unread",
          )
          .toArray();

        if (insertedMsg.length === 0) {
          const existingMsg = this.findMessageByRawSha256Sync(rawSha256Buf);
          return {
            outcome: "redelivery",
            messageId: existingMsg?.id ?? req.id,
            tier: existingMsg?.tier ?? effectiveEnvelope.trust_tier,
            needsNotification: existingMsg !== undefined && existingMsg.notifiedAt === null,
          };
        }

        if (approvalNonceReplayAudit !== undefined) {
          this.appendAuditSync(req.receivedAtUnixSecs, "owner_approval_nonce_replay", {
            message_id: req.id,
            original_message_id: approvalNonceReplayAudit.originalMessageId,
            owner_did: approvalNonceReplayAudit.ownerDid,
            nonce: approvalNonceReplayAudit.nonce,
            raw_sha256: req.rawSha256,
          });
        }

        this.appendAuditSync(req.receivedAtUnixSecs, "message_stored", {
          message_id: req.id,
          tier: effectiveEnvelope.trust_tier,
          proof_id: req.proofIdHex,
          raw_sha256: req.rawSha256,
        });

        return {
          outcome: "stored",
          messageId: req.id,
          tier: effectiveEnvelope.trust_tier,
          envelope: effectiveEnvelope,
        };
      }

      // No verified proof: deduplicate strictly by `UNIQUE(raw_sha256)`.
      const inserted = this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(
          "INSERT INTO messages(id, received_at, tier, raw_sha256, raw_key, envelope_json, state) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(raw_sha256) DO NOTHING RETURNING id",
          req.id,
          req.receivedAtUnixSecs,
          req.freshEnvelope.trust_tier,
          rawSha256Buf,
          req.rawKey,
          JSON.stringify(req.freshEnvelope),
          "unread",
        )
        .toArray();

      if (inserted.length === 0) {
        const existingMsg = this.findMessageByRawSha256Sync(rawSha256Buf);
        return {
          outcome: "redelivery",
          messageId: existingMsg?.id ?? req.id,
          tier: existingMsg?.tier ?? req.freshEnvelope.trust_tier,
          needsNotification: existingMsg !== undefined && existingMsg.notifiedAt === null,
        };
      }

      this.appendAuditSync(req.receivedAtUnixSecs, "message_stored", {
        message_id: req.id,
        tier: req.freshEnvelope.trust_tier,
        raw_sha256: req.rawSha256,
      });

      return {
        outcome: "stored",
        messageId: req.id,
        tier: req.freshEnvelope.trust_tier,
        envelope: req.freshEnvelope,
      };
    });
  }

  /**
   * Store a forensic record for a rejected malformed message.
   * Stored with `state = "rejected_malformed"` and NEVER returned in agent inbox listings.
   */
  public storeRejectedMalformed(req: StoreRejectedRequest): StoreRejectedResult {
    const rawSha256Bytes = hexToBytes32(req.rawSha256);
    const rawSha256Buf = toSqlBuffer(rawSha256Bytes);
    const forensicJson = JSON.stringify({
      kind: "RejectedMalformed",
      code: req.code,
      message: req.message,
      raw_key: req.rawKey,
      raw_sha256: req.rawSha256,
    });

    return this.ctx.storage.transactionSync((): StoreRejectedResult => {
      const inserted = this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(
          "INSERT INTO messages(id, received_at, tier, raw_sha256, raw_key, envelope_json, state) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(raw_sha256) DO NOTHING RETURNING id",
          req.id,
          req.receivedAtUnixSecs,
          "rejected_malformed",
          rawSha256Buf,
          req.rawKey,
          forensicJson,
          "rejected_malformed",
        )
        .toArray();

      if (inserted.length === 0) {
        const existing = this.findMessageByRawSha256Sync(rawSha256Buf);
        return {
          outcome: "redelivery",
          messageId: existing?.id ?? req.id,
        };
      }

      this.appendAuditSync(req.receivedAtUnixSecs, "rejected_malformed", {
        message_id: req.id,
        code: req.code,
        raw_sha256: req.rawSha256,
        raw_key: req.rawKey,
      });

      return {
        outcome: "stored_rejected",
        messageId: req.id,
      };
    });
  }

  /**
   * Compare-and-set state update (`unread` -> `read` -> `archived`).
   * Refuses transitions out of `rejected_malformed`.
   */
  public updateMessageState(
    id: string,
    expectedState: Exclude<MessageState, "rejected_malformed">,
    nextState: Exclude<MessageState, "rejected_malformed">,
    nowUnixSecs: number,
  ): boolean {
    return this.ctx.storage.transactionSync((): boolean => {
      const updated = this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(
          "UPDATE messages SET state = ? WHERE id = ? AND state = ? RETURNING id",
          nextState,
          id,
          expectedState,
        )
        .toArray();
      if (updated.length === 0) {
        return false;
      }
      this.appendAuditSync(nowUnixSecs, "state_transition", {
        message_id: id,
        from: expectedState,
        to: nextState,
      });
      return true;
    });
  }

  /**
   * Mark a stored message as notified on `INGRESS_QUEUE` (idempotent outbox completion).
   */
  public markNotified(id: string, notifiedAtUnixSecs: number): boolean {
    return this.ctx.storage.transactionSync((): boolean => {
      const updated = this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(
          "UPDATE messages SET notified_at = ? WHERE id = ? AND notified_at IS NULL RETURNING id",
          notifiedAtUnixSecs,
          id,
        )
        .toArray();
      return updated.length > 0;
    });
  }

  /**
   * Retrieve a single stored message row by ID (excludes `rejected_malformed` unless `includeRejected`).
   */
  public getMessage(
    id: string,
    options?: { readonly includeRejected?: boolean | undefined },
  ): StoredMessageRow | null {
    const query =
      options?.includeRejected === true
        ? "SELECT id, received_at, tier, raw_sha256, raw_key, envelope_json, state, notified_at FROM messages WHERE id = ? LIMIT 1"
        : "SELECT id, received_at, tier, raw_sha256, raw_key, envelope_json, state, notified_at FROM messages WHERE id = ? AND state != 'rejected_malformed' LIMIT 1";
    const rows = this.ctx.storage.sql.exec<Record<string, SqlStorageValue>>(query, id).toArray();
    const row = rows[0];
    return row !== undefined ? this.mapMessageRow(row) : null;
  }

  /**
   * List delivered messages in reverse chronological order with keyset cursor pagination
   * (`cursor = "<received_at>:<id>"`), matching PR3a's `MailboxReader` contract.
   */
  public listMessagesPage(options?: ListMessagesOptions): ListMessagesPage {
    const limit = Math.max(1, Math.min(options?.limit ?? 100, 500));
    const includeRejected = options?.includeRejected === true;

    let cursorTs: number | undefined;
    let cursorId: string | undefined;
    if (options?.cursor !== undefined && options.cursor.length > 0) {
      const colonIdx = options.cursor.indexOf(":");
      if (colonIdx > 0) {
        const tsNum = Number(options.cursor.slice(0, colonIdx));
        const idStr = options.cursor.slice(colonIdx + 1);
        if (Number.isInteger(tsNum) && idStr.length > 0) {
          cursorTs = tsNum;
          cursorId = idStr;
        }
      }
    }

    const whereClauses: string[] = [];
    const bindings: SqlStorageValue[] = [];
    if (!includeRejected) {
      whereClauses.push("state != 'rejected_malformed'");
    }
    if (cursorTs !== undefined && cursorId !== undefined) {
      whereClauses.push("(received_at < ? OR (received_at = ? AND id < ?))");
      bindings.push(cursorTs, cursorTs, cursorId);
    }
    const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";
    const query = `SELECT id, received_at, tier, raw_sha256, raw_key, envelope_json, state, notified_at FROM messages ${whereSql} ORDER BY received_at DESC, id DESC LIMIT ?`;
    bindings.push(limit + 1);

    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(query, ...bindings)
      .toArray();
    const mapped: StoredMessageRow[] = [];
    for (const r of rows) {
      const item = this.mapMessageRow(r);
      if (item !== null) {
        mapped.push(item);
      }
    }

    const hasMore = mapped.length > limit;
    const items = hasMore ? mapped.slice(0, limit) : mapped;
    const last = items[items.length - 1];
    const nextCursor = hasMore && last !== undefined ? `${last.received_at}:${last.id}` : null;
    return { items, nextCursor };
  }

  /**
   * List delivered messages in reverse chronological order (excludes `rejected_malformed` by default).
   */
  public listMessages(options?: ListMessagesOptions): readonly StoredMessageRow[] {
    return this.listMessagesPage(options).items;
  }

  public getAuditEntries(): readonly AuditEntryRow[] {
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT seq, ts, kind, body, prev, hash FROM audit ORDER BY seq ASC",
      )
      .toArray();
    const out: AuditEntryRow[] = [];
    for (const r of rows) {
      const seq = r["seq"];
      const ts = r["ts"];
      const kind = r["kind"];
      const body = r["body"];
      const prev = toUint8Array(r["prev"]);
      const hash = toUint8Array(r["hash"]);
      if (
        typeof seq === "number" &&
        typeof ts === "number" &&
        typeof kind === "string" &&
        typeof body === "string" &&
        prev !== undefined &&
        hash !== undefined
      ) {
        out.push({
          seq,
          ts,
          kind,
          body,
          prev_hex: hexEncodeLower(prev),
          hash_hex: hexEncodeLower(hash),
        });
      }
    }
    return out;
  }

  /**
   * Verify complete integrity of the hash-chained `audit` log from genesis (`seq = 1`).
   */
  public verifyAuditChain(): AuditChainVerification {
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT seq, ts, kind, body, prev, hash FROM audit ORDER BY seq ASC",
      )
      .toArray();
    let expectedSeq = 1;
    let expectedPrev: Uint8Array = GENESIS_PREV;

    for (const r of rows) {
      const seq = r["seq"];
      const ts = r["ts"];
      const kind = r["kind"];
      const body = r["body"];
      const prev = toUint8Array(r["prev"]);
      const hash = toUint8Array(r["hash"]);

      if (
        typeof seq !== "number" ||
        typeof ts !== "number" ||
        typeof kind !== "string" ||
        typeof body !== "string" ||
        prev === undefined ||
        hash === undefined
      ) {
        return { ok: false, count: rows.length, lastSeq: expectedSeq - 1, error: "malformed audit row" };
      }
      if (seq !== expectedSeq) {
        return {
          ok: false,
          count: rows.length,
          lastSeq: expectedSeq - 1,
          error: `audit sequence gap: expected ${expectedSeq}, got ${seq}`,
        };
      }
      if (!constantTimeEqual(prev, expectedPrev)) {
        return {
          ok: false,
          count: rows.length,
          lastSeq: expectedSeq - 1,
          error: `audit prev hash mismatch at seq ${seq}`,
        };
      }
      const recomputed = computeAuditHash(seq, ts, kind, body, prev);
      if (!constantTimeEqual(hash, recomputed)) {
        return {
          ok: false,
          count: rows.length,
          lastSeq: expectedSeq - 1,
          error: `audit hash mismatch at seq ${seq}`,
        };
      }
      expectedPrev = hash;
      expectedSeq += 1;
    }

    return { ok: true, count: rows.length, lastSeq: expectedSeq - 1 };
  }

  public getProofSeenCount(): number {
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT COUNT(*) AS cnt FROM proof_seen")
      .toArray();
    const cnt = rows[0]?.["cnt"];
    return typeof cnt === "number" ? cnt : 0;
  }

  private mapMessageRow(row: Record<string, SqlStorageValue>): StoredMessageRow | null {
    const id = row["id"];
    const receivedAt = row["received_at"];
    const tier = row["tier"];
    const rawSha = toUint8Array(row["raw_sha256"]);
    const rawKey = row["raw_key"];
    const envelopeJson = row["envelope_json"];
    const state = row["state"];
    const notifiedVal = row["notified_at"];

    if (
      typeof id !== "string" ||
      typeof receivedAt !== "number" ||
      typeof tier !== "string" ||
      rawSha === undefined ||
      typeof rawKey !== "string" ||
      typeof envelopeJson !== "string" ||
      typeof state !== "string"
    ) {
      return null;
    }

    return {
      id,
      received_at: receivedAt,
      tier,
      raw_sha256_hex: hexEncodeLower(rawSha),
      raw_key: rawKey,
      envelope_json: envelopeJson,
      state,
      notified_at: typeof notifiedVal === "number" ? notifiedVal : null,
    };
  }
}
