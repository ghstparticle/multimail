/**
 * `AgentDO` — SQLite-backed Durable Object partitioned one-per-agent-DID.
 *
 * Responsibilities:
 * 1. Atomic RFC 9421 replay nonce store (`nonces` table) using single-statement
 *    `INSERT ... ON CONFLICT DO NOTHING RETURNING 1` with hardened retention
 *    `min(now + 24h, max(now + 121s, (expires + 305) * 1000))` and strict
 *    `exp < nowMs` purging so exact `t = expires + 300` replays are impossible.
 * 2. Sticky server-side multi-session + coarse DID taint tracking (`sessions` table):
 *    - Scoped read (`session:<id>`): atomically marks BOTH `session:<id>` AND
 *      `__did_coarse__` tainted in a single `transactionSync`.
 *    - Unscoped read (omitted `layr0-session`): atomically marks BOTH
 *      `__did_coarse__` AND `__did_unscoped__` tainted in a single `transactionSync`.
 *    - `getTaintStatus`:
 *      * for `__did_coarse__`: tainted iff `__did_coarse__` OR ANY unexpired
 *        tainted session row exists;
 *      * for `session:<id>`: tainted iff `session:<id>` OR `__did_unscoped__`
 *        is unexpired and tainted.
 *    - `ownerClearTaint`: clears taint ONLY via an explicit owner-authorized
 *      internal/approval RPC path (NEVER exposed on any agent HTTP route).
 * 3. Token-bucket rate-limit storage (`rate_buckets` table) ready for PR3b.
 */

import { DurableObject } from "cloudflare:workers";

export const DEFAULT_TAINT_TTL_SECS = 86_400;
export const MAX_TAINT_TTL_SECS = 30 * 86_400;
export const MIN_NONCE_RETENTION_MS = 121_000;
/**
 * Clock skew (`300 s`) + `5 s` safety margin so a valid signature at the exact
 * boundary `now === expires + 300` can NEVER be replayed after expiry purge.
 */
export const NONCE_SKEW_RETENTION_SECS = 305;
export const MAX_NONCE_RETENTION_MS = 86_400_000;

/**
 * Coarse DID-level taint key marked on EVERY read (both scoped and unscoped).
 * Caller-supplied `layr0-session` headers are always namespaced under `session:<raw>`.
 */
export const COARSE_DID_SESSION_KEY = "__did_coarse__";

/**
 * Unscoped DID-level taint key marked when an authenticated caller omits
 * `layr0-session` (R-T1 coarse DID fallback that conservatively taints all
 * sessions for that DID until cleared or expired).
 */
export const UNSCOPED_DID_SESSION_KEY = "__did_unscoped__";

export function formatAgentSessionKey(rawSessionHeader: string | undefined): string {
  if (rawSessionHeader === undefined) {
    return COARSE_DID_SESSION_KEY;
  }
  return `session:${rawSessionHeader}`;
}

export interface NonceConsumeResult {
  readonly accepted: boolean;
  readonly retainedUntilMs: number;
}

export interface TaintMarkResult {
  readonly sessionId: string;
  readonly tainted: true;
  readonly taintedAt: number;
  readonly expiresAt: number;
}

export interface TaintStatusResult {
  readonly sessionId: string;
  readonly tainted: boolean;
  readonly sessionTainted: boolean;
  readonly coarseTainted: boolean;
  readonly unscopedTainted: boolean;
  readonly taintedAt: number | null;
  readonly expiresAt: number | null;
  readonly clearedBy: string | null;
  readonly clearedAt: number | null;
}

export interface OwnerClearTaintResult {
  readonly sessionId: string;
  readonly cleared: boolean;
  readonly clearedBy: string;
  readonly clearedAt: number;
}

export interface RateBucketSnapshot {
  readonly bucketKey: string;
  readonly tokens: number;
  readonly capacity: number;
  readonly refillPerSec: number;
  readonly updatedAt: number;
}

export const DEFAULT_MAX_SENDS_PER_HOUR = 30;
export const DEFAULT_MAX_SENDS_PER_DAY = 100;
export const DEFAULT_SEND_LEASE_MS = 300_000; // 5-minute lease for immediate reserved/submitted sends

export interface CheckAndReserveRateLimits {
  readonly mailbox: string;
  readonly maxSendsPerHour: number;
  readonly maxSendsPerDay: number;
}

export type SendIdempotencyStatus =
  | "reserved"
  | "submitted"
  | "queued_for_retry"
  | "accepted"
  | "failed";

export interface IdempotentSendRecord {
  readonly preparedDigest: string;
  readonly mailbox: string;
  readonly messageId: string;
  readonly status: SendIdempotencyStatus;
  readonly providerMessageId: string | null;
  readonly submittedAt: number | null;
  readonly reservedUntilMs: number | null;
}

export interface ClaimQueuedRetryResult {
  readonly claimed: boolean;
  readonly leaseUntilMs: number | null;
}

export interface CheckAndReserveResult {
  readonly tainted: boolean;
  readonly reserved: boolean;
  readonly existingStatus: "none" | "accepted" | "in_flight";
  readonly idempotentExisting: IdempotentSendRecord | null;
}

export interface RecordSubmittedResult {
  readonly preparedDigest: string;
  readonly messageId: string;
  readonly status: SendIdempotencyStatus;
  readonly providerMessageId: string | null;
  readonly updatedAt: number;
}

interface ParsedSessionRow {
  readonly sessionId: string;
  readonly tainted: number;
  readonly taintedAt: number | null;
  readonly expiresAt: number;
  readonly clearedBy: string | null;
  readonly clearedAt: number | null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function parseSessionRow(row: Record<string, unknown>): ParsedSessionRow | null {
  const sessionId = asString(row["session_id"]);
  const tainted = asNumber(row["tainted"]);
  const expiresAt = asNumber(row["expires_at"]);
  if (sessionId === null || tainted === null || expiresAt === null) {
    return null;
  }
  const taintedAt = asNumber(row["tainted_at"]);
  const clearedBy = asString(row["cleared_by"]);
  const clearedAt = asNumber(row["cleared_at"]);
  return {
    sessionId,
    tainted,
    taintedAt,
    expiresAt,
    clearedBy,
    clearedAt,
  };
}

export function computeNonceRetentionMs(expiresUnixSecs: number, nowUnixSecs: number): number {
  const nowMs = Math.floor(nowUnixSecs * 1000);
  const minRetainMs = nowMs + MIN_NONCE_RETENTION_MS;
  const sigWindowMs = Math.floor((expiresUnixSecs + NONCE_SKEW_RETENTION_SECS) * 1000);
  const maxRetainMs = nowMs + MAX_NONCE_RETENTION_MS;
  return Math.min(maxRetainMs, Math.max(minRetainMs, sigWindowMs));
}

export class AgentDO extends DurableObject<unknown> {
  public constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env);
    this.initializeSchema();
  }

  private initializeSchema(): void {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS nonces (
          keyid TEXT NOT NULL,
          nonce TEXT NOT NULL,
          exp INTEGER NOT NULL,
          PRIMARY KEY (keyid, nonce)
        );
        CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(exp);

        CREATE TABLE IF NOT EXISTS sessions (
          session_id TEXT PRIMARY KEY,
          tainted INTEGER NOT NULL CHECK (tainted IN (0, 1)),
          tainted_at INTEGER,
          expires_at INTEGER NOT NULL,
          cleared_by TEXT,
          cleared_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

        CREATE TABLE IF NOT EXISTS rate_buckets (
          bucket_key TEXT PRIMARY KEY,
          tokens REAL NOT NULL,
          capacity REAL NOT NULL,
          refill_per_sec REAL NOT NULL,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS send_idempotency (
          prepared_digest TEXT PRIMARY KEY,
          mailbox TEXT NOT NULL,
          message_id TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('reserved', 'submitted', 'queued_for_retry', 'accepted', 'failed')),
          provider_message_id TEXT,
          created_at INTEGER NOT NULL,
          submitted_at INTEGER,
          updated_at INTEGER NOT NULL,
          reserved_until_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_send_idempotency_updated_at ON send_idempotency(updated_at);
      `);

      // Idempotent column migration for existing AgentDO SQLite instances.
      const cols = this.ctx.storage.sql.exec("PRAGMA table_info(send_idempotency)").toArray();
      const hasLeaseCol = cols.some((c) => asString(c["name"]) === "reserved_until_ms");
      if (!hasLeaseCol) {
        this.ctx.storage.sql.exec("ALTER TABLE send_idempotency ADD COLUMN reserved_until_ms INTEGER");
      }
    });
  }

  private upsertSessionRowTainted(
    targetKey: string,
    nowInt: number,
    expiresAt: number,
  ): ParsedSessionRow {
    const rows = this.ctx.storage.sql
      .exec(
        `INSERT INTO sessions(session_id, tainted, tainted_at, expires_at, cleared_by, cleared_at)
         VALUES (?, 1, ?, ?, NULL, NULL)
         ON CONFLICT(session_id) DO UPDATE SET
           tainted = 1,
           tainted_at = CASE
             WHEN sessions.tainted = 1 AND sessions.expires_at > excluded.tainted_at
             THEN sessions.tainted_at
             ELSE excluded.tainted_at
           END,
           expires_at = MAX(sessions.expires_at, excluded.expires_at),
           cleared_by = NULL,
           cleared_at = NULL
         RETURNING session_id, tainted, tainted_at, expires_at, cleared_by, cleared_at`,
        targetKey,
        nowInt,
        expiresAt,
      )
      .toArray();

    const first = rows[0];
    if (first === undefined) {
      throw new Error(`markTainted failed to return persisted row for ${targetKey}`);
    }
    const parsed = parseSessionRow(first);
    if (parsed === null || parsed.tainted !== 1 || parsed.taintedAt === null) {
      throw new Error(`markTainted persisted invalid row for ${targetKey}`);
    }
    return parsed;
  }

  private selectSessionRow(targetKey: string): ParsedSessionRow | null {
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT session_id, tainted, tainted_at, expires_at, cleared_by, cleared_at FROM sessions WHERE session_id = ?",
        targetKey,
      )
      .toArray();
    const first = rows[0];
    if (first === undefined) {
      return null;
    }
    return parseSessionRow(first);
  }

  /**
   * Atomically record `(keyid, nonce)` if unseen and unexpired.
   * Purges strictly expired rows (`exp < nowMs`) so a valid signature at the
   * exact boundary `now = expires + 300` can never replay.
   * Returns `{ accepted: false }` on replay (`0` rows returned from `RETURNING 1`).
   */
  public consumeNonce(
    keyid: string,
    nonce: string,
    expiresUnixSecs: number,
    nowUnixSecs: number,
  ): NonceConsumeResult {
    if (
      keyid.length === 0 ||
      nonce.length === 0 ||
      !Number.isFinite(expiresUnixSecs) ||
      !Number.isFinite(nowUnixSecs)
    ) {
      throw new Error("Invalid nonce consumption parameters");
    }

    const nowMs = Math.floor(nowUnixSecs * 1000);
    const retainedUntilMs = computeNonceRetentionMs(expiresUnixSecs, nowUnixSecs);

    const inserted = this.ctx.storage.transactionSync(() => {
      // Strict `<` purge: nonces retained until `(expires + 305) * 1000` survive exact `expires + 300`.
      this.ctx.storage.sql.exec("DELETE FROM nonces WHERE exp < ?", nowMs);

      const rows = this.ctx.storage.sql
        .exec(
          "INSERT INTO nonces(keyid, nonce, exp) VALUES (?, ?, ?) ON CONFLICT(keyid, nonce) DO NOTHING RETURNING 1",
          keyid,
          nonce,
          retainedUntilMs,
        )
        .toArray();

      return rows.length === 1;
    });

    return { accepted: inserted, retainedUntilMs };
  }

  /**
   * Atomically mark a session tainted (sticky):
   * - Scoped read (`session:<id>`): marks BOTH `session:<id>` AND `__did_coarse__`.
   * - Unscoped read (`__did_coarse__` / `__did_unscoped__`): marks BOTH
   *   `__did_coarse__` AND `__did_unscoped__`.
   */
  public markTainted(
    sessionId: string,
    nowUnixSecs: number,
    ttlSecs: number = DEFAULT_TAINT_TTL_SECS,
  ): TaintMarkResult {
    if (sessionId.length === 0) {
      throw new Error("sessionId must be non-empty");
    }
    if (!Number.isFinite(nowUnixSecs) || !Number.isFinite(ttlSecs) || ttlSecs <= 0) {
      throw new Error("Invalid timestamp or TTL for markTainted");
    }
    const clampedTtl = Math.min(Math.floor(ttlSecs), MAX_TAINT_TTL_SECS);
    const nowInt = Math.floor(nowUnixSecs);
    const expiresAt = nowInt + clampedTtl;
    const isUnscoped =
      sessionId === COARSE_DID_SESSION_KEY || sessionId === UNSCOPED_DID_SESSION_KEY;

    return this.ctx.storage.transactionSync(() => {
      let primaryRow: ParsedSessionRow;
      if (isUnscoped) {
        const coarseRow = this.upsertSessionRowTainted(COARSE_DID_SESSION_KEY, nowInt, expiresAt);
        const unscopedRow = this.upsertSessionRowTainted(
          UNSCOPED_DID_SESSION_KEY,
          nowInt,
          expiresAt,
        );
        primaryRow = sessionId === UNSCOPED_DID_SESSION_KEY ? unscopedRow : coarseRow;
      } else {
        primaryRow = this.upsertSessionRowTainted(sessionId, nowInt, expiresAt);
        this.upsertSessionRowTainted(COARSE_DID_SESSION_KEY, nowInt, expiresAt);
      }

      if (primaryRow.taintedAt === null) {
        throw new Error("markTainted persisted null taintedAt");
      }

      return {
        sessionId: primaryRow.sessionId,
        tainted: true,
        taintedAt: primaryRow.taintedAt,
        expiresAt: primaryRow.expiresAt,
      };
    });
  }

  private evaluateTaintStatusInTx(sessionId: string, nowInt: number): TaintStatusResult {
    // Auto-expire all stale rows atomically before evaluating status.
    this.ctx.storage.sql.exec(
      "UPDATE sessions SET tainted = 0 WHERE tainted = 1 AND expires_at <= ?",
      nowInt,
    );

    const sessionRow = this.selectSessionRow(sessionId);
    const sessionTainted = sessionRow !== null && sessionRow.tainted === 1;

    const unscopedRow =
      sessionId === UNSCOPED_DID_SESSION_KEY
        ? sessionRow
        : this.selectSessionRow(UNSCOPED_DID_SESSION_KEY);
    const unscopedTainted = unscopedRow !== null && unscopedRow.tainted === 1;

    if (sessionId === COARSE_DID_SESSION_KEY) {
      // Coarse DID check: tainted if __did_coarse__ OR ANY unexpired tainted session row exists.
      const anyRows = this.ctx.storage.sql
        .exec(
          `SELECT session_id, tainted, tainted_at, expires_at, cleared_by, cleared_at
           FROM sessions
           WHERE tainted = 1 AND expires_at > ?
           ORDER BY expires_at DESC
           LIMIT 1`,
          nowInt,
        )
        .toArray();
      const firstAny = anyRows[0];
      const anyTaintedRow = firstAny !== undefined ? parseSessionRow(firstAny) : null;
      const coarseTainted = sessionTainted || anyTaintedRow !== null;
      const effectiveRow = sessionTainted ? sessionRow : anyTaintedRow ?? sessionRow;

      return {
        sessionId,
        tainted: coarseTainted,
        sessionTainted,
        coarseTainted,
        unscopedTainted,
        taintedAt: effectiveRow?.taintedAt ?? null,
        expiresAt: effectiveRow?.expiresAt ?? null,
        clearedBy: sessionRow?.clearedBy ?? null,
        clearedAt: sessionRow?.clearedAt ?? null,
      };
    }

    if (sessionId === UNSCOPED_DID_SESSION_KEY) {
      const coarseRow = this.selectSessionRow(COARSE_DID_SESSION_KEY);
      const coarseTainted = (coarseRow !== null && coarseRow.tainted === 1) || unscopedTainted;
      return {
        sessionId,
        tainted: unscopedTainted,
        sessionTainted: unscopedTainted,
        coarseTainted,
        unscopedTainted,
        taintedAt: unscopedRow?.taintedAt ?? null,
        expiresAt: unscopedRow?.expiresAt ?? null,
        clearedBy: unscopedRow?.clearedBy ?? null,
        clearedAt: unscopedRow?.clearedAt ?? null,
      };
    }

    // Scoped session (`session:<id>`): tainted iff `session:<id>` OR `__did_unscoped__` is tainted.
    const coarseRow = this.selectSessionRow(COARSE_DID_SESSION_KEY);
    const coarseTainted =
      (coarseRow !== null && coarseRow.tainted === 1) || sessionTainted || unscopedTainted;
    const effectiveTainted = sessionTainted || unscopedTainted;
    const effectiveRow = sessionTainted ? sessionRow : unscopedTainted ? unscopedRow : sessionRow;

    return {
      sessionId,
      tainted: effectiveTainted,
      sessionTainted,
      coarseTainted,
      unscopedTainted,
      taintedAt: effectiveRow?.taintedAt ?? null,
      expiresAt: effectiveRow?.expiresAt ?? null,
      clearedBy: sessionRow?.clearedBy ?? null,
      clearedAt: sessionRow?.clearedAt ?? null,
    };
  }

  /**
   * Read current server-side taint status for `sessionId` at `nowUnixSecs`.
   * Auto-expires stale rows cleanly when `nowUnixSecs >= expires_at`.
   *
   * Semantics (R-T1 / R-T2 / P1-2):
   * - For `__did_coarse__`: tainted iff `__did_coarse__` OR ANY unexpired tainted
   *   session row exists for this agent DID.
   * - For `session:<id>`: tainted iff `session:<id>` OR `__did_unscoped__` is
   *   unexpired and tainted.
   */
  public getTaintStatus(sessionId: string, nowUnixSecs: number): TaintStatusResult {
    if (sessionId.length === 0 || !Number.isFinite(nowUnixSecs)) {
      throw new Error("Invalid parameters for getTaintStatus");
    }
    const nowInt = Math.floor(nowUnixSecs);

    return this.ctx.storage.transactionSync(() => this.evaluateTaintStatusInTx(sessionId, nowInt));
  }

  private selectSendIdempotency(preparedDigest: string): IdempotentSendRecord | null {
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT prepared_digest, mailbox, message_id, status, provider_message_id, submitted_at, reserved_until_ms
         FROM send_idempotency
         WHERE prepared_digest = ?
         LIMIT 1`,
        preparedDigest,
      )
      .toArray();
    const first = rows[0];
    if (first === undefined) {
      return null;
    }
    const digest = asString(first["prepared_digest"]);
    const mailbox = asString(first["mailbox"]);
    const messageId = asString(first["message_id"]);
    const rawStatus = asString(first["status"]);
    const providerMessageId = asString(first["provider_message_id"]);
    const submittedAt = asNumber(first["submitted_at"]);
    const reservedUntilMs = asNumber(first["reserved_until_ms"]);
    if (
      digest === null ||
      mailbox === null ||
      messageId === null ||
      (rawStatus !== "reserved" &&
        rawStatus !== "submitted" &&
        rawStatus !== "queued_for_retry" &&
        rawStatus !== "accepted" &&
        rawStatus !== "failed")
    ) {
      return null;
    }
    return {
      preparedDigest: digest,
      mailbox,
      messageId,
      status: rawStatus,
      providerMessageId,
      submittedAt,
      reservedUntilMs,
    };
  }

  private computeRefilledTokens(
    bucketKey: string,
    capacity: number,
    refillPerSec: number,
    nowInt: number,
  ): number {
    if (capacity <= 0) {
      return 0;
    }
    const existing = this.getRateBucket(bucketKey);
    if (existing === null) {
      return capacity;
    }
    const elapsed = Math.max(0, nowInt - existing.updatedAt);
    return Math.min(capacity, existing.tokens + elapsed * refillPerSec);
  }

  private upsertRateBucket(
    bucketKey: string,
    tokens: number,
    capacity: number,
    refillPerSec: number,
    nowInt: number,
  ): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_buckets(bucket_key, tokens, capacity, refill_per_sec, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET
         tokens = excluded.tokens,
         capacity = excluded.capacity,
         refill_per_sec = excluded.refill_per_sec,
         updated_at = excluded.updated_at`,
      bucketKey,
      tokens,
      capacity,
      refillPerSec,
      nowInt,
    );
  }

  /**
   * Atomically read effective session taint (`.tainted`, NEVER `.coarseTainted`
   * directly for scoped sessions), check send idempotency for `preparedDigest`,
   * reserve 1 token from the hourly and daily rate buckets, and persist status
   * `'reserved'` in ONE DO `transactionSync` (P1-2).
   *
   * - If digest status is `'accepted'` -> `existingStatus: "accepted"` (0 tokens spent).
   * - If digest status is `'reserved' | 'submitted' | 'queued_for_retry'` ->
   *   `existingStatus: "in_flight"` (0 tokens spent; caller returns 409 Conflict).
   * - Otherwise (absent or `'failed'`) -> check & deduct rate token and atomically
   *   insert/update row with status `'reserved'`.
   */
  public checkAndReserve(
    sessionKey: string,
    nowUnixSecs: number,
    preparedDigest: string,
    rateLimits?: CheckAndReserveRateLimits,
  ): CheckAndReserveResult {
    if (sessionKey.length === 0 || preparedDigest.length === 0 || !Number.isFinite(nowUnixSecs)) {
      throw new Error("Invalid parameters for checkAndReserve");
    }
    const nowInt = Math.floor(nowUnixSecs);
    const nowMs = nowInt * 1000;
    const leaseUntilMs = nowMs + DEFAULT_SEND_LEASE_MS;
    const mailboxKey = rateLimits?.mailbox ?? "__default__";
    const maxHour = Math.max(0, Math.floor(rateLimits?.maxSendsPerHour ?? DEFAULT_MAX_SENDS_PER_HOUR));
    const maxDay = Math.max(0, Math.floor(rateLimits?.maxSendsPerDay ?? DEFAULT_MAX_SENDS_PER_DAY));
    const hourBucketKey = `send:hour:${mailboxKey}`;
    const dayBucketKey = `send:day:${mailboxKey}`;
    const hourRefill = maxHour / 3600;
    const dayRefill = maxDay / 86400;

    return this.ctx.storage.transactionSync(() => {
      // PR3a P3-1: ALWAYS read `.tainted` (never `.coarseTainted` directly for scoped sessions).
      const taintStatus = this.evaluateTaintStatusInTx(sessionKey, nowInt);

      const existing = this.selectSendIdempotency(preparedDigest);
      if (existing !== null && existing.status === "accepted") {
        return {
          tainted: taintStatus.tainted,
          reserved: true,
          existingStatus: "accepted" as const,
          idempotentExisting: existing,
        };
      }
      if (existing !== null && existing.status === "queued_for_retry") {
        return {
          tainted: taintStatus.tainted,
          reserved: false,
          existingStatus: "in_flight" as const,
          idempotentExisting: existing,
        };
      }
      if (
        existing !== null &&
        (existing.status === "reserved" || existing.status === "submitted")
      ) {
        // P2-2: Treat `'reserved'` / `'submitted'` whose lease has expired (`reserved_until_ms <= nowMs`)
        // as reclaimable so a Worker crash or expired 72h approval never wedges a digest permanently!
        const leaseExpired = existing.reservedUntilMs !== null && existing.reservedUntilMs <= nowMs;
        if (!leaseExpired) {
          return {
            tainted: taintStatus.tainted,
            reserved: false,
            existingStatus: "in_flight" as const,
            idempotentExisting: existing,
          };
        }
      }

      const hourTokens = this.computeRefilledTokens(hourBucketKey, maxHour, hourRefill, nowInt);
      const dayTokens = this.computeRefilledTokens(dayBucketKey, maxDay, dayRefill, nowInt);

      if (hourTokens < 1 || dayTokens < 1) {
        return {
          tainted: taintStatus.tainted,
          reserved: false,
          existingStatus: "none" as const,
          idempotentExisting: null,
        };
      }

      this.upsertRateBucket(hourBucketKey, hourTokens - 1, maxHour, hourRefill, nowInt);
      this.upsertRateBucket(dayBucketKey, dayTokens - 1, maxDay, dayRefill, nowInt);

      // Atomically mark digest `'reserved'` with a bounded lease inside the SAME transactionSync (P1-2, P2-2).
      this.ctx.storage.sql.exec(
        `INSERT INTO send_idempotency(
           prepared_digest, mailbox, message_id, status,
           provider_message_id, created_at, submitted_at, updated_at, reserved_until_ms
         ) VALUES (?, ?, '', 'reserved', NULL, ?, NULL, ?, ?)
         ON CONFLICT(prepared_digest) DO UPDATE SET
           mailbox = excluded.mailbox,
           status = 'reserved',
           provider_message_id = NULL,
           updated_at = excluded.updated_at,
           reserved_until_ms = excluded.reserved_until_ms`,
        preparedDigest,
        mailboxKey,
        nowInt,
        nowInt,
        leaseUntilMs,
      );

      return {
        tainted: taintStatus.tainted,
        reserved: true,
        existingStatus: "none" as const,
        idempotentExisting: null,
      };
    });
  }

  /**
   * P2-1: Atomic CAS claiming a `'queued_for_retry'` send before the queue consumer
   * invokes `transport.submitRetry`. Only ONE worker may transition `'queued_for_retry'`
   * to `'submitted'` (with a bounded lease), preventing at-least-once double-sends.
   */
  public claimQueuedRetry(preparedDigest: string, nowMs: number): ClaimQueuedRetryResult {
    if (preparedDigest.length === 0 || !Number.isFinite(nowMs)) {
      throw new Error("Invalid parameters for claimQueuedRetry");
    }
    const safeNowMs = Math.floor(nowMs);
    const nowInt = Math.floor(safeNowMs / 1000);
    const leaseUntilMs = safeNowMs + DEFAULT_SEND_LEASE_MS;

    return this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql
        .exec(
          `UPDATE send_idempotency
           SET status = 'submitted',
               submitted_at = COALESCE(submitted_at, ?),
               updated_at = ?,
               reserved_until_ms = ?
           WHERE prepared_digest = ?
             AND status = 'queued_for_retry'
           RETURNING prepared_digest`,
          nowInt,
          nowInt,
          leaseUntilMs,
          preparedDigest,
        )
        .toArray();
      if (rows.length === 1) {
        return { claimed: true, leaseUntilMs };
      }
      return { claimed: false, leaseUntilMs: null };
    });
  }

  /**
   * Read the current idempotency record for `preparedDigest` (used by `SEND_RETRY_QUEUE` consumer).
   */
  public getSendStatus(preparedDigest: string): IdempotentSendRecord | null {
    if (preparedDigest.length === 0) {
      return null;
    }
    return this.selectSendIdempotency(preparedDigest);
  }

  /**
   * Record send submission / outcome for idempotency tracking (`send_idempotency`).
   * Sets `reserved_until_ms` lease for `'reserved'` / `'submitted'` and clears it
   * for terminal/queued states (`'accepted'`, `'failed'`, `'queued_for_retry'`).
   */
  public recordSubmitted(
    preparedDigest: string,
    mailbox: string,
    messageId: string,
    status: SendIdempotencyStatus,
    nowUnixSecs: number,
    providerMessageId?: string,
    leaseUntilMs?: number,
  ): RecordSubmittedResult {
    if (
      preparedDigest.length === 0 ||
      mailbox.length === 0 ||
      messageId.length === 0 ||
      !Number.isFinite(nowUnixSecs)
    ) {
      throw new Error("Invalid parameters for recordSubmitted");
    }
    const nowInt = Math.floor(nowUnixSecs);
    const providerId = providerMessageId ?? null;
    const effectiveLeaseMs =
      status === "reserved" || status === "submitted"
        ? leaseUntilMs !== undefined && Number.isFinite(leaseUntilMs)
          ? Math.floor(leaseUntilMs)
          : nowInt * 1000 + DEFAULT_SEND_LEASE_MS
        : null;

    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        `INSERT INTO send_idempotency(
           prepared_digest, mailbox, message_id, status,
           provider_message_id, created_at, submitted_at, updated_at, reserved_until_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(prepared_digest) DO UPDATE SET
           message_id = excluded.message_id,
           status = excluded.status,
           provider_message_id = COALESCE(excluded.provider_message_id, send_idempotency.provider_message_id),
           submitted_at = COALESCE(send_idempotency.submitted_at, excluded.submitted_at),
           updated_at = excluded.updated_at,
           reserved_until_ms = excluded.reserved_until_ms`,
        preparedDigest,
        mailbox,
        messageId,
        status,
        providerId,
        nowInt,
        nowInt,
        nowInt,
        effectiveLeaseMs,
      );
    });

    return {
      preparedDigest,
      messageId,
      status,
      providerMessageId: providerId,
      updatedAt: nowInt,
    };
  }

  /**
   * Owner-only taint clear. MUST NEVER be wired to an agent-reachable HTTP route.
   * Called strictly from an explicit owner-authorized internal/approval path.
   *
   * Clearing `__did_coarse__` clears both `__did_coarse__` and `__did_unscoped__`
   * (leaving any independently tainted scoped sessions intact until individually cleared or expired).
   */
  public ownerClearTaint(
    sessionId: string,
    ownerActor: string,
    nowUnixSecs: number,
  ): OwnerClearTaintResult {
    if (sessionId.length === 0) {
      throw new Error("sessionId must be non-empty");
    }
    if (ownerActor.trim().length === 0) {
      throw new Error("ownerActor must be non-empty");
    }
    if (!Number.isFinite(nowUnixSecs)) {
      throw new Error("nowUnixSecs must be finite");
    }
    const nowInt = Math.floor(nowUnixSecs);

    const cleared = this.ctx.storage.transactionSync(() => {
      if (sessionId === COARSE_DID_SESSION_KEY) {
        const rows = this.ctx.storage.sql
          .exec(
            `UPDATE sessions
             SET tainted = 0, cleared_by = ?, cleared_at = ?
             WHERE session_id IN (?, ?) AND tainted = 1
             RETURNING session_id`,
            ownerActor,
            nowInt,
            COARSE_DID_SESSION_KEY,
            UNSCOPED_DID_SESSION_KEY,
          )
          .toArray();
        return rows.length > 0;
      }

      const rows = this.ctx.storage.sql
        .exec(
          `UPDATE sessions
           SET tainted = 0, cleared_by = ?, cleared_at = ?
           WHERE session_id = ? AND tainted = 1
           RETURNING session_id`,
          ownerActor,
          nowInt,
          sessionId,
        )
        .toArray();
      return rows.length === 1;
    });

    return {
      sessionId,
      cleared,
      clearedBy: ownerActor,
      clearedAt: nowInt,
    };
  }

  /**
   * Inspect a rate-limit bucket (PR3b send pipeline state).
   */
  public getRateBucket(bucketKey: string): RateBucketSnapshot | null {
    if (bucketKey.length === 0) {
      return null;
    }
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT bucket_key, tokens, capacity, refill_per_sec, updated_at FROM rate_buckets WHERE bucket_key = ?",
        bucketKey,
      )
      .toArray();
    const first = rows[0];
    if (first === undefined) {
      return null;
    }
    const key = asString(first["bucket_key"]);
    const tokens = asNumber(first["tokens"]);
    const capacity = asNumber(first["capacity"]);
    const refillPerSec = asNumber(first["refill_per_sec"]);
    const updatedAt = asNumber(first["updated_at"]);
    if (
      key === null ||
      tokens === null ||
      capacity === null ||
      refillPerSec === null ||
      updatedAt === null
    ) {
      return null;
    }
    return { bucketKey: key, tokens, capacity, refillPerSec, updatedAt };
  }
}
