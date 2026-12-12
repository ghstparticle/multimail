/**
 * Read API routes for `mmv2-core`:
 * - `GET /v2/mailboxes/:addr/messages`
 * - `GET /v2/mailboxes/:addr/messages/:id`
 *
 * Security contracts:
 * - Pre-fetch D1 binding gate (P2-1): verify `(claimed_did, mailbox)` in D1
 *   `agent_bindings` BEFORE performing any outbound `did:webvh` network fetch.
 * - Generic error text on 401/403/503 responses (never leak internal D1 or
 *   resolver failure details to unauthenticated callers).
 * - Fail closed (`503`) if D1 policy lookup fails (never silently shorten TTL).
 * - Cap `cursor` query param length (`<= 256` chars, `400` if exceeded).
 * - CRITICAL FAIL-CLOSED TAINT CONTRACT (R-T1 / R-T2):
 *   On EVERY envelope read, `AgentDO.markTainted(sessionKey, now)` MUST complete
 *   and persist BEFORE fetching or serializing any envelope body. If `markTainted`
 *   throws or fails, return HTTP `503 Service Unavailable` with ZERO envelope data.
 */

import { DEFAULT_TAINT_TTL_SECS, formatAgentSessionKey } from "../../do/agent.ts";
import { parseMailboxAddr, parseUlid, type MailboxAddr, type Ulid } from "../../shared/brand.ts";
import { err, ok, type Result } from "../../shared/result.ts";
import type { CoreRuntimeDeps } from "../env.ts";
import {
  verifyHttpRequestSignature,
  type AuthKeyResolver,
  type HttpSigError,
  type NonceReplayChecker,
  type VerifiedHttpSignature,
} from "../httpsig.ts";
import { resolveDidAuthenticationKey, verifyMailboxBinding } from "../identity.ts";

export const READ_CAPABILITY = "/email/read";
const MAX_LIST_LIMIT = 100;
const DEFAULT_LIST_LIMIT = 50;
export const MAX_CURSOR_LEN = 256;

export function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

async function authenticateAndAuthorizeRead(
  request: Request,
  mailbox: MailboxAddr,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<Result<VerifiedHttpSignature, Response>> {
  const keyResolver: AuthKeyResolver = {
    async resolve(kid, claimedDid, now) {
      // P2-1: Check D1 `(claimedDid, mailbox)` binding BEFORE any outbound DID fetch
      // so unauthenticated/unbound callers can never trigger SSRF or DID fetch DoS.
      const bindingRes = await verifyMailboxBinding(
        deps.configDb,
        claimedDid,
        mailbox,
        READ_CAPABILITY,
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
      return err(
        jsonResponse(
          {
            error: code,
            message: "internal error",
          },
          503,
        ),
      );
    }
    if (code === "MAILBOX_NOT_BOUND" || code === "INSUFFICIENT_CMD_SCOPE") {
      return err(
        jsonResponse(
          {
            error: code,
            message: "access denied",
          },
          403,
        ),
      );
    }
    return err(
      jsonResponse(
        {
          error: code,
          message: "authentication failed",
        },
        401,
      ),
    );
  }

  return ok(authRes.value);
}

/**
 * Look up per-mailbox `taint_ttl_secs` from D1 `policies`.
 * Fails closed (`503`) on any D1 query failure instead of silently falling back
 * to a shorter TTL than configured by policy.
 */
async function resolveTaintTtlSecs(
  db: D1Database,
  mailbox: MailboxAddr,
): Promise<Result<number, Response>> {
  try {
    const row: unknown = await db
      .prepare("SELECT taint_ttl_secs FROM policies WHERE mailbox = ?1 LIMIT 1")
      .bind(mailbox)
      .first();
    if (row === null) {
      return ok(DEFAULT_TAINT_TTL_SECS);
    }
    if (typeof row === "object" && "taint_ttl_secs" in row) {
      const ttl: unknown = row.taint_ttl_secs;
      if (typeof ttl === "number" && Number.isFinite(ttl) && ttl > 0) {
        return ok(Math.floor(ttl));
      }
    }
    return err(
      jsonResponse(
        {
          error: "POLICY_LOOKUP_FAILED",
          message: "internal error",
        },
        503,
      ),
    );
  } catch {
    return err(
      jsonResponse(
        {
          error: "POLICY_LOOKUP_FAILED",
          message: "internal error",
        },
        503,
      ),
    );
  }
}

/**
 * Persist sticky server-side taint BEFORE reading or returning any envelope data.
 * Any failure returns HTTP `503 Service Unavailable` with ZERO envelope data.
 */
async function persistTaintOrFailClosed(
  auth: VerifiedHttpSignature,
  mailbox: MailboxAddr,
  deps: CoreRuntimeDeps,
  nowUnixSecs: number,
): Promise<
  Result<
    { readonly sessionKey: string; readonly taintedAt: number; readonly expiresAt: number },
    Response
  >
> {
  const sessionKey = formatAgentSessionKey(auth.sessionId);
  const ttlRes = await resolveTaintTtlSecs(deps.configDb, mailbox);
  if (!ttlRes.ok) {
    return ttlRes;
  }

  try {
    const marked = await deps.agentDo.markTainted(
      auth.agentDid,
      sessionKey,
      nowUnixSecs,
      ttlRes.value,
    );
    if (marked.sessionId !== sessionKey) {
      return err(
        jsonResponse(
          {
            error: "TAINT_PERSISTENCE_FAILED",
            message: "internal error",
          },
          503,
        ),
      );
    }
    return ok({
      sessionKey,
      taintedAt: marked.taintedAt,
      expiresAt: marked.expiresAt,
    });
  } catch {
    return err(
      jsonResponse(
        {
          error: "TAINT_PERSISTENCE_FAILED",
          message: "internal error",
        },
        503,
      ),
    );
  }
}

function parseDecodedMailboxParam(rawParam: string): Result<MailboxAddr, Response> {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawParam);
  } catch {
    return err(jsonResponse({ error: "INVALID_MAILBOX_ADDR", message: "invalid mailbox address" }, 400));
  }
  const parsed = parseMailboxAddr(decoded);
  if (!parsed.ok) {
    return err(jsonResponse({ error: parsed.error.code, message: "invalid mailbox address" }, 400));
  }
  return ok(parsed.value);
}

function parseLimitQueryParam(url: URL): Result<number, Response> {
  const raw = url.searchParams.get("limit");
  if (raw === null) {
    return ok(DEFAULT_LIST_LIMIT);
  }
  if (!/^[1-9]\d*$/.test(raw)) {
    return err(jsonResponse({ error: "INVALID_QUERY", message: "invalid limit parameter" }, 400));
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_LIST_LIMIT) {
    return err(
      jsonResponse(
        { error: "INVALID_QUERY", message: `limit must be between 1 and ${MAX_LIST_LIMIT}` },
        400,
      ),
    );
  }
  return ok(n);
}

function parseCursorQueryParam(url: URL): Result<string | undefined, Response> {
  const raw = url.searchParams.get("cursor");
  if (raw === null || raw.length === 0) {
    return ok(undefined);
  }
  if (raw.length > MAX_CURSOR_LEN || /[\r\n\0]/.test(raw)) {
    return err(
      jsonResponse(
        { error: "INVALID_QUERY", message: `cursor must be at most ${MAX_CURSOR_LEN} characters` },
        400,
      ),
    );
  }
  return ok(raw);
}

/**
 * `GET /v2/mailboxes/:addr/messages`
 */
export async function handleListMessages(
  request: Request,
  rawAddrParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const mailboxRes = parseDecodedMailboxParam(rawAddrParam);
  if (!mailboxRes.ok) {
    return mailboxRes.error;
  }
  const mailbox = mailboxRes.value;

  const url = new URL(request.url);
  const limitRes = parseLimitQueryParam(url);
  if (!limitRes.ok) {
    return limitRes.error;
  }
  const cursorRes = parseCursorQueryParam(url);
  if (!cursorRes.ok) {
    return cursorRes.error;
  }

  const nowUnixSecs = deps.nowUnixSecs();
  const authRes = await authenticateAndAuthorizeRead(request, mailbox, deps, nowUnixSecs);
  if (!authRes.ok) {
    return authRes.error;
  }

  // FAIL-CLOSED: Taint MUST be persisted BEFORE reading from MailboxDO.
  const taintRes = await persistTaintOrFailClosed(authRes.value, mailbox, deps, nowUnixSecs);
  if (!taintRes.ok) {
    return taintRes.error;
  }

  const listOpts =
    cursorRes.value !== undefined
      ? { limit: limitRes.value, cursor: cursorRes.value }
      : { limit: limitRes.value };

  const listRes = await deps.mailboxReader.listEnvelopes(mailbox, listOpts);
  if (!listRes.ok) {
    return jsonResponse(
      {
        error: listRes.error.code,
        message: "internal error",
      },
      503,
    );
  }

  return jsonResponse(
    {
      mailbox,
      session_tainted: true,
      envelopes: listRes.value.envelopes,
      next_cursor: listRes.value.nextCursor,
    },
    200,
  );
}

/**
 * `GET /v2/mailboxes/:addr/messages/:id`
 */
export async function handleGetMessage(
  request: Request,
  rawAddrParam: string,
  rawIdParam: string,
  deps: CoreRuntimeDeps,
): Promise<Response> {
  const mailboxRes = parseDecodedMailboxParam(rawAddrParam);
  if (!mailboxRes.ok) {
    return mailboxRes.error;
  }
  const mailbox = mailboxRes.value;

  let decodedId: string;
  try {
    decodedId = decodeURIComponent(rawIdParam);
  } catch {
    return jsonResponse({ error: "INVALID_ULID", message: "invalid message id" }, 400);
  }
  const idRes = parseUlid(decodedId);
  if (!idRes.ok) {
    return jsonResponse({ error: idRes.error.code, message: "invalid message id" }, 400);
  }
  const messageId: Ulid = idRes.value;

  const nowUnixSecs = deps.nowUnixSecs();
  const authRes = await authenticateAndAuthorizeRead(request, mailbox, deps, nowUnixSecs);
  if (!authRes.ok) {
    return authRes.error;
  }

  // FAIL-CLOSED: Taint MUST be persisted BEFORE reading from MailboxDO.
  const taintRes = await persistTaintOrFailClosed(authRes.value, mailbox, deps, nowUnixSecs);
  if (!taintRes.ok) {
    return taintRes.error;
  }

  const envRes = await deps.mailboxReader.getEnvelope(mailbox, messageId);
  if (!envRes.ok) {
    return jsonResponse(
      {
        error: envRes.error.code,
        message: "internal error",
      },
      503,
    );
  }

  if (envRes.value === null) {
    return jsonResponse(
      {
        error: "MESSAGE_NOT_FOUND",
        message: "message not found",
      },
      404,
    );
  }

  return jsonResponse(
    {
      mailbox,
      session_tainted: true,
      envelope: envRes.value,
    },
    200,
  );
}
