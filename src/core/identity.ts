/**
 * Caller identity resolution (`did:webvh` `authentication` ML-DSA-65 keys) and
 * D1 mailbox-binding authorization (`agent_bindings`).
 *
 * Security invariants:
 * - RFC 9421 request auth accepts ONLY ML-DSA-65 (`0x1211`) keys listed in the
 *   DID Document's `authentication` verification relationship (keys listed ONLY
 *   in `assertionMethod` are rejected fail-closed).
 * - Deactivated DIDs expose zero authentication keys.
 * - `H(pk) == kid` is verified in constant time via `kidMatchesMlDsa65PublicKey`.
 * - Mailbox access requires an active `(did, mailbox)` row in D1 `agent_bindings`
 *   whose `cmd_scope` covers the requested capability. `agent_bindings` is
 *   owner-managed only and has no agent-writable route.
 */

import { base58Decode, concatBytes } from "../proof/bytes.ts";
import { isCapabilitySubsetOf } from "../proof/delegation.ts";
import {
  decodeEd25519Multikey,
  decodeMlDsa65Multikey,
  kidMatchesMlDsa65PublicKey,
} from "../proof/kid.ts";
import {
  parseWebvhDid,
  webvhDidToHttpsLogUrl,
  webvhUnavailableErr,
  type DidLogFetcher,
  type DidResolver,
  type JsonObject,
  type JsonValue,
  type VerifiedDidLog,
  type WebvhError,
} from "../proof/webvh.ts";
import { parseMailboxAddr, type Kid, type MailboxAddr } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";

export type IdentityErrorCode =
  | "INVALID_DID"
  | "DID_DEACTIVATED"
  | "INVALID_DID_DOCUMENT"
  | "DID_RESOLVE_FAILED"
  | "KEY_NOT_IN_AUTHENTICATION"
  | "AMBIGUOUS_KEY_OWNER"
  | "MAILBOX_NOT_BOUND"
  | "INSUFFICIENT_CMD_SCOPE"
  | "DB_ERROR";

export type IdentityError = {
  readonly code: IdentityErrorCode;
  readonly message: string;
};

export interface ResolvedAuthIdentity {
  readonly did: string;
  readonly kid: Kid;
  readonly rawPublicKey: Uint8Array;
  readonly latestVersionId: string;
}

export interface AgentBindingRecord {
  readonly did: string;
  readonly mailbox: MailboxAddr;
  readonly cmdScope: string;
  readonly createdAt: number;
  readonly boundBy: string;
}

export const MAX_DID_LOG_BYTES = 512 * 1024;

function isJsonArray(val: JsonValue | undefined): val is readonly JsonValue[] {
  return Array.isArray(val);
}

function isJsonObject(val: JsonValue | undefined): val is JsonObject {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

/**
 * Extract active ML-DSA-65 (`0x1211`) raw public keys strictly from the latest
 * verified `did:webvh` document's `authentication` relationship.
 *
 * Keys present ONLY in `assertionMethod` (and not in `authentication`) are NOT
 * returned. Deactivated DIDs fail closed.
 */
export function extractAuthenticationMlDsa65Keys(
  log: VerifiedDidLog,
): Result<readonly Uint8Array[], IdentityError> {
  if (log.deactivated) {
    return err({
      code: "DID_DEACTIVATED",
      message: `DID '${log.did}' is deactivated`,
    });
  }

  const latest = log.versions[log.versions.length - 1];
  if (latest === undefined) {
    return err({
      code: "INVALID_DID_DOCUMENT",
      message: `DID '${log.did}' has no verified versions`,
    });
  }

  const state = latest.state;
  const stateId = state["id"];
  if (typeof stateId !== "string") {
    return err({
      code: "INVALID_DID_DOCUMENT",
      message: "DID document state missing string 'id'",
    });
  }

  const authentication = state["authentication"];
  if (authentication === undefined) {
    return ok([]);
  }
  if (!isJsonArray(authentication)) {
    return err({
      code: "INVALID_DID_DOCUMENT",
      message: "DID document 'authentication' must be an array",
    });
  }

  const vmMap = new Map<string, JsonObject>();
  const verificationMethod = state["verificationMethod"];
  if (verificationMethod !== undefined) {
    if (!isJsonArray(verificationMethod)) {
      return err({
        code: "INVALID_DID_DOCUMENT",
        message: "DID document 'verificationMethod' must be an array",
      });
    }
    for (const item of verificationMethod) {
      if (!isJsonObject(item) || typeof item["id"] !== "string") {
        return err({
          code: "INVALID_DID_DOCUMENT",
          message: "verificationMethod entry must be an object with string 'id'",
        });
      }
      const vmId = item["id"];
      vmMap.set(vmId, item);
      if (vmId.startsWith("#")) {
        vmMap.set(`${stateId}${vmId}`, item);
      } else if (vmId.startsWith(`${stateId}#`)) {
        vmMap.set(vmId.slice(stateId.length), item);
      }
    }
  }

  const mldsaKeys: Uint8Array[] = [];
  for (const entry of authentication) {
    let vmObj: JsonObject | undefined;
    if (typeof entry === "string") {
      vmObj = vmMap.get(entry);
      if (vmObj === undefined) {
        return err({
          code: "INVALID_DID_DOCUMENT",
          message: `unresolvable authentication verificationMethod reference '${entry}'`,
        });
      }
    } else if (isJsonObject(entry)) {
      vmObj = entry;
    } else {
      return err({
        code: "INVALID_DID_DOCUMENT",
        message: "authentication entry must be a reference string or object",
      });
    }

    const mb = vmObj["publicKeyMultibase"];
    if (typeof mb !== "string") {
      return err({
        code: "INVALID_DID_DOCUMENT",
        message: "authentication verificationMethod missing publicKeyMultibase",
      });
    }

    const pqRes = decodeMlDsa65Multikey(mb);
    if (pqRes.ok) {
      mldsaKeys.push(pqRes.value);
      continue;
    }
    // Ignore classical Ed25519 entries in the DID document (never usable for sig2),
    // but reject unknown/malformed/P-384 multicodecs fail-closed.
    const edRes = decodeEd25519Multikey(mb);
    if (edRes.ok) {
      continue;
    }
    return err({
      code: "INVALID_DID_DOCUMENT",
      message: `invalid or unsupported authentication publicKeyMultibase: ${pqRes.error.message}`,
    });
  }

  return ok(mldsaKeys);
}

async function matchKidAgainstAuthKeys(
  kid: Kid,
  authKeys: readonly Uint8Array[],
): Promise<Uint8Array | null> {
  const kidBytesRes = base58Decode(kid);
  if (!kidBytesRes.ok) {
    return null;
  }
  const kidBytes = kidBytesRes.value;
  let matched: Uint8Array | null = null;
  for (const pk of authKeys) {
    if (await kidMatchesMlDsa65PublicKey(kidBytes, pk)) {
      matched = pk;
    }
  }
  return matched;
}

/**
 * Resolve a `kid` against a specific `did:webvh` document's `authentication` keys,
 * checking `H(pk) == kid` in constant time.
 */
export async function resolveDidAuthenticationKey(
  did: string,
  kid: Kid,
  resolver: DidResolver,
  nowUnixSecs: number,
): Promise<Result<ResolvedAuthIdentity, IdentityError>> {
  const parsedDid = parseWebvhDid(did);
  if (!parsedDid.ok) {
    return err({
      code: "INVALID_DID",
      message: parsedDid.error.message,
    });
  }

  const resolved = await resolver.resolve(did, nowUnixSecs);
  if (!resolved.ok) {
    return err({
      code: "DID_RESOLVE_FAILED",
      message: `failed to resolve DID '${did}': ${resolved.error.message}`,
    });
  }

  const keysRes = extractAuthenticationMlDsa65Keys(resolved.value);
  if (!keysRes.ok) {
    return keysRes;
  }

  const matchedPk = await matchKidAgainstAuthKeys(kid, keysRes.value);
  if (matchedPk === null) {
    return err({
      code: "KEY_NOT_IN_AUTHENTICATION",
      message: `kid '${kid}' is not an active ML-DSA-65 authentication key in '${did}'`,
    });
  }

  return ok({
    did: resolved.value.did,
    kid,
    rawPublicKey: matchedPk,
    latestVersionId: resolved.value.latestVersionId,
  });
}

/**
 * Check whether a binding's `cmd_scope` authorizes `requiredCmd`.
 */
function cmdScopeAuthorizes(cmdScope: string, requiredCmd: string): boolean {
  const grants = cmdScope
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  for (const grant of grants) {
    if (isCapabilitySubsetOf(requiredCmd, grant)) {
      return true;
    }
  }
  return false;
}

/**
 * Verify that `agentDid` is bound to active `mailbox` in D1 `agent_bindings`
 * with a `cmd_scope` authorizing `requiredCmd` (e.g. `"/email/read"`).
 */
export async function verifyMailboxBinding(
  db: D1Database,
  agentDid: string,
  mailbox: MailboxAddr,
  requiredCmd: string,
): Promise<Result<AgentBindingRecord, IdentityError>> {
  try {
    const row: unknown = await db
      .prepare(
        `SELECT ab.did, ab.mailbox, ab.cmd_scope, ab.created_at, ab.bound_by
         FROM agent_bindings ab
         INNER JOIN mailboxes m ON m.mailbox = ab.mailbox
         WHERE ab.did = ?1 AND ab.mailbox = ?2 AND m.active = 1
         LIMIT 1`,
      )
      .bind(agentDid, mailbox)
      .first();

    if (row === null || typeof row !== "object") {
      return err({
        code: "MAILBOX_NOT_BOUND",
        message: `agent '${agentDid}' is not bound to mailbox '${mailbox}'`,
      });
    }

    const record: Record<string, unknown> = Object.fromEntries(Object.entries(row));
    const did = record["did"];
    const rawMailbox = record["mailbox"];
    const cmdScope = record["cmd_scope"];
    const createdAt = record["created_at"];
    const boundBy = record["bound_by"];

    if (
      typeof did !== "string" ||
      typeof rawMailbox !== "string" ||
      typeof cmdScope !== "string" ||
      typeof createdAt !== "number" ||
      typeof boundBy !== "string"
    ) {
      return err({
        code: "DB_ERROR",
        message: "malformed agent_bindings row in D1",
      });
    }

    const parsedMailbox = parseMailboxAddr(rawMailbox);
    if (!parsedMailbox.ok || parsedMailbox.value !== mailbox) {
      return err({
        code: "DB_ERROR",
        message: "invalid mailbox address stored in agent_bindings",
      });
    }

    if (!cmdScopeAuthorizes(cmdScope, requiredCmd)) {
      return err({
        code: "INSUFFICIENT_CMD_SCOPE",
        message: `agent binding cmd_scope '${cmdScope}' does not authorize '${requiredCmd}'`,
      });
    }

    return ok({
      did,
      mailbox: parsedMailbox.value,
      cmdScope,
      createdAt,
      boundBy,
    });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({
      code: "DB_ERROR",
      message: `failed to verify mailbox binding: ${detail}`,
    });
  }
}

/**
 * Read a `Response` body stream through a strict byte-counting cap, aborting
 * and cancelling the stream immediately once `maxBytes` is exceeded.
 */
export async function readResponseBytesCapped(
  resp: Response,
  maxBytes: number,
): Promise<Result<Uint8Array, WebvhError>> {
  const declaredLen = resp.headers.get("content-length");
  if (declaredLen !== null && /^\d+$/.test(declaredLen.trim())) {
    const parsedLen = Number(declaredLen.trim());
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await resp.body?.cancel();
      return err(webvhUnavailableErr(`did.jsonl content-length exceeds ${maxBytes} byte limit`));
    }
  }

  if (resp.body === null) {
    return ok(new Uint8Array(0));
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const step = await reader.read();
      if (step.done) {
        break;
      }
      const chunk: unknown = step.value;
      if (!(chunk instanceof Uint8Array)) {
        await reader.cancel("did.jsonl stream yielded non-Uint8Array chunk");
        return err(webvhUnavailableErr("did.jsonl stream returned unexpected chunk type"));
      }
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel("did.jsonl byte limit exceeded");
        return err(webvhUnavailableErr(`did.jsonl exceeds ${maxBytes} byte limit`));
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  return ok(concatBytes(chunks));
}

/**
 * Production HTTPS `DidLogFetcher` for `did:webvh` logs with streaming byte cap.
 */
export class HttpDidLogFetcher implements DidLogFetcher {
  private readonly fetchImpl: typeof fetch;
  private readonly maxBytes: number;

  public constructor(fetchImpl: typeof fetch = fetch, maxBytes = MAX_DID_LOG_BYTES) {
    this.fetchImpl = fetchImpl;
    this.maxBytes = maxBytes;
  }

  public async fetchDidJsonl(did: string): Promise<Result<string, WebvhError>> {
    const parsed = parseWebvhDid(did);
    if (!parsed.ok) {
      return parsed;
    }
    const url = webvhDidToHttpsLogUrl(parsed.value);
    try {
      // Invoke detached (no `this` receiver) so native workerd `globalThis.fetch`
      // does not throw `TypeError: Illegal invocation`.
      // workerd forbids `redirect: "error"` (supports only "follow" | "manual");
      // use `redirect: "manual"` and explicitly refuse 3xx responses below.
      const doFetch = this.fetchImpl;
      const resp = await doFetch(url, {
        method: "GET",
        headers: { accept: "application/jsonl+json, text/plain" },
        redirect: "manual",
      });
      if (resp.status >= 300 && resp.status < 400) {
        await resp.body?.cancel();
        return err(webvhUnavailableErr(`HTTP ${resp.status} redirect refused fetching did.jsonl for ${did}`));
      }
      if (!resp.ok) {
        await resp.body?.cancel();
        return err(webvhUnavailableErr(`HTTP ${resp.status} fetching did.jsonl for ${did}`));
      }
      const bytesRes = await readResponseBytesCapped(resp, this.maxBytes);
      if (!bytesRes.ok) {
        return bytesRes;
      }
      return ok(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytesRes.value));
    } catch (caught: unknown) {
      const detail = caught instanceof Error ? caught.message : String(caught);
      return err(webvhUnavailableErr(`network error fetching did.jsonl for ${did}: ${detail}`));
    }
  }
}
