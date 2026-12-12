/**
 * Test helpers for PR3a (`mmv2-core` RFC 9421 ML-DSA-65 signing, `did:webvh`
 * identities with configurable `authentication` vs `assertionMethod` keys,
 * D1 schema seeding, and in-memory `MailboxReader` stubs).
 */

import { base64StandardEncode } from "../../src/core/httpsig.ts";
import type {
  ListEnvelopesOptions,
  ListEnvelopesResult,
  MailboxReadError,
  MailboxReader,
  UntrustedEmailEnvelope,
} from "../../src/core/mailbox-client.ts";
import { sha256, utf8Encode } from "../../src/proof/bytes.ts";
import { computeMlDsa65Kid, encodeMlDsa65Multikey } from "../../src/proof/kid.ts";
import { generateMlDsa65KeyPair, importMlDsa65KeyPairFromSeed, signMlDsa65 } from "../../src/proof/mldsa.ts";
import {
  computeJcsEntryHash,
  computeNextKeyHash,
  generateWebvhUpdateKey,
  SCID_PLACEHOLDER,
  signEddsaJcs2022Proof,
  WEBVH_METHOD_V1,
  type JsonObject,
} from "../../src/proof/webvh.ts";
import {
  makeRawKey,
  parseAddrSpec,
  parseHex32,
  parseMailboxAddr,
  parseUlid,
  type Kid,
  type MailboxAddr,
  type Ulid,
} from "../../src/shared/brand.ts";
import { ok, type Result } from "../../src/shared/result.ts";
import type { BuiltWebvhIdentity } from "../proof/helpers.ts";

export interface SignedRequestOptions {
  readonly method?: string;
  readonly url: string;
  readonly body?: Uint8Array;
  readonly keyPair: BuiltWebvhIdentity["mldsaKeyPair"];
  readonly kid?: Kid;
  readonly created: number;
  readonly expires: number;
  readonly nonce: string;
  readonly sessionId?: string;
  readonly includeSessionInCovered?: boolean;
  readonly agentDidHeader?: string;
  readonly includeDidInCovered?: boolean;
  readonly extraHeaders?: Readonly<Record<string, string>>;
  readonly extraCovered?: readonly string[];
  readonly paramOrder?: readonly ("alg" | "keyid" | "created" | "expires" | "nonce")[];
  readonly omitContentDigest?: boolean;
  readonly overrideContentDigest?: string;
  readonly sigLabel?: string;
  readonly alg?: string;
}

export interface SignedRequestBundle {
  readonly request: Request;
  readonly signatureInput: string;
  readonly signature: string;
  readonly contentDigest: string;
  readonly verbatimParams: string;
  readonly kid: Kid;
}

export async function computeContentDigestHeader(body: Uint8Array): Promise<string> {
  const digest = await sha256(body);
  return `sha-256=:${base64StandardEncode(digest)}:`;
}

export async function signHttpRequestMlDsa65(
  opts: SignedRequestOptions,
): Promise<SignedRequestBundle> {
  const method = (opts.method ?? "GET").toUpperCase();
  const body = opts.body ?? new Uint8Array(0);
  const kidRes = opts.kid !== undefined ? ok(opts.kid) : await computeMlDsa65Kid(opts.keyPair.rawPublicKey);
  if (!kidRes.ok) {
    throw new Error(kidRes.error.message);
  }
  const kid = kidRes.value;

  const contentDigest = opts.overrideContentDigest ?? (await computeContentDigestHeader(body));

  const headers = new Headers();
  if (opts.omitContentDigest !== true) {
    headers.set("content-digest", contentDigest);
  }
  if (opts.sessionId !== undefined) {
    headers.set("layr0-session", opts.sessionId);
  }
  if (opts.agentDidHeader !== undefined) {
    headers.set("layr0-did", opts.agentDidHeader);
  }
  if (opts.extraHeaders !== undefined) {
    for (const [k, v] of Object.entries(opts.extraHeaders)) {
      headers.set(k, v);
    }
  }

  const covered: string[] = ["@method", "@target-uri"];
  if (opts.omitContentDigest !== true) {
    covered.push("content-digest");
  }
  if (opts.sessionId !== undefined && opts.includeSessionInCovered !== false) {
    covered.push("layr0-session");
  }
  if (opts.agentDidHeader !== undefined && opts.includeDidInCovered !== false) {
    covered.push("layr0-did");
  }
  if (opts.extraCovered !== undefined) {
    for (const c of opts.extraCovered) {
      covered.push(c);
    }
  }

  const label = opts.sigLabel ?? "sig2";
  const alg = opts.alg ?? "ml-dsa-65";
  const order = opts.paramOrder ?? ["alg", "keyid", "created", "expires", "nonce"];

  const paramTokens: string[] = [];
  for (const p of order) {
    if (p === "alg") {
      paramTokens.push(`alg="${alg}"`);
    } else if (p === "keyid") {
      paramTokens.push(`keyid="${kid}"`);
    } else if (p === "created") {
      paramTokens.push(`created=${opts.created}`);
    } else if (p === "expires") {
      paramTokens.push(`expires=${opts.expires}`);
    } else {
      paramTokens.push(`nonce="${opts.nonce}"`);
    }
  }

  const innerList = `(${covered.map((c) => `"${c}"`).join(" ")})`;
  const verbatimParams = `${innerList};${paramTokens.join(";")}`;
  const signatureInput = `${label}=${verbatimParams}`;

  const lines: string[] = [];
  for (const comp of covered) {
    if (comp === "@method") {
      lines.push(`"@method": ${method}`);
    } else if (comp === "@target-uri") {
      lines.push(`"@target-uri": ${opts.url}`);
    } else {
      const val = headers.get(comp);
      if (val === null) {
        throw new Error(`Missing header '${comp}' while constructing test signature`);
      }
      lines.push(`"${comp}": ${val}`);
    }
  }
  lines.push(`"@signature-params": ${verbatimParams}`);
  const sigBase = utf8Encode(lines.join("\n"));

  const sigRes = await signMlDsa65(opts.keyPair.privateKey, sigBase);
  if (!sigRes.ok) {
    throw new Error(sigRes.error.message);
  }
  const signature = `${label}=:${base64StandardEncode(sigRes.value)}:`;

  headers.set("signature-input", signatureInput);
  headers.set("signature", signature);

  const reqInit: RequestInit =
    method === "GET" || method === "HEAD" ? { method, headers } : { method, headers, body };
  const request = new Request(opts.url, reqInit);

  return {
    request,
    signatureInput,
    signature,
    contentDigest,
    verbatimParams,
    kid,
  };
}

/**
 * Build a valid `did:webvh` identity where the ML-DSA-65 key is placed ONLY in
 * `assertionMethod` and NOT in `authentication` (for negative auth testing).
 */
export async function buildAssertionOnlyWebvhIdentity(
  hostAndPath: string,
  versionTime = "2026-12-08T12:00:00Z",
): Promise<BuiltWebvhIdentity> {
  const mldsaRes = await generateMlDsa65KeyPair();
  if (!mldsaRes.ok) throw new Error(mldsaRes.error.message);
  const uk1Res = await generateWebvhUpdateKey();
  if (!uk1Res.ok) throw new Error(uk1Res.error.message);
  const uk2Res = await generateWebvhUpdateKey();
  if (!uk2Res.ok) throw new Error(uk2Res.error.message);
  const mkRes = encodeMlDsa65Multikey(mldsaRes.value.rawPublicKey);
  if (!mkRes.ok) throw new Error(mkRes.error.message);

  const nextHash = await computeNextKeyHash(uk2Res.value.multikey);
  const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:${hostAndPath}`;

  const stateTemplate = (did: string): JsonObject => ({
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [
      {
        id: `${did}#pq-assert`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: mkRes.value,
      },
    ],
    // Intentionally NO `authentication` entry — only `assertionMethod`!
    assertionMethod: ["#pq-assert"],
  });

  const prelimEntry: JsonObject = {
    versionId: SCID_PLACEHOLDER,
    versionTime,
    parameters: {
      method: WEBVH_METHOD_V1,
      scid: SCID_PLACEHOLDER,
      updateKeys: [uk1Res.value.multikey],
      nextKeyHashes: [nextHash],
      portable: false,
    },
    state: stateTemplate(placeholderDid),
  };
  const scid = await computeJcsEntryHash(prelimEntry);
  const did = `did:webvh:${scid}:${hostAndPath}`;

  const resolvedParams: JsonObject = {
    method: WEBVH_METHOD_V1,
    scid,
    updateKeys: [uk1Res.value.multikey],
    nextKeyHashes: [nextHash],
    portable: false,
  };
  const resolvedState = stateTemplate(did);
  const entryHash = await computeJcsEntryHash({
    versionId: scid,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  });
  const versionId = `1-${entryHash}`;
  const docForSign: JsonObject = {
    versionId,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  };
  const proof = await signEddsaJcs2022Proof(uk1Res.value, docForSign, versionTime);
  const fullEntry: JsonObject = { ...docForSign, proof: [proof] };

  return {
    did,
    scid,
    didJsonl: `${JSON.stringify(fullEntry)}\n`,
    mldsaKeyPair: mldsaRes.value,
    updateKey1: uk1Res.value,
    nextUpdateKey2: uk2Res.value,
    latestVersionId: versionId,
  };
}

export function makeSampleEnvelope(
  rawMailbox: string,
  rawId: string,
  subject = "Quarterly Briefing",
  textBody = "Sensitive inbound content — do not leak on 503.",
): UntrustedEmailEnvelope {
  const mailboxRes = parseMailboxAddr(rawMailbox);
  if (!mailboxRes.ok) throw new Error(mailboxRes.error.message);
  const idRes = parseUlid(rawId);
  if (!idRes.ok) throw new Error(idRes.error.message);
  const fromRes = parseAddrSpec("sender@example.com");
  if (!fromRes.ok) throw new Error(fromRes.error.message);
  const toRes = parseAddrSpec(rawMailbox);
  if (!toRes.ok) throw new Error(toRes.error.message);
  const shaRes = parseHex32("a".repeat(64));
  if (!shaRes.ok) throw new Error(shaRes.error.message);

  return {
    schema: "multimail.v2.untrusted-email/1",
    id: idRes.value,
    mailbox: mailboxRes.value,
    received_at: "2026-12-08T16:00:00Z",
    provenance: "untrusted_external",
    trust_tier: "unverified_external",
    taint_flags: [],
    auth: { cf: "unavailable", proof: "absent" },
    headers: {
      from: fromRes.value,
      to: [toRes.value],
      cc: [],
      subject,
      date_raw: "Tue, 08 Dec 2026 16:00:00 +0000",
      message_id: `<${rawId}@example.com>`,
      references: [],
    },
    text_body: textBody,
    html_sanitized: null,
    attachments: [],
    raw: {
      r2_key: makeRawKey(mailboxRes.value, idRes.value),
      sha256: shaRes.value,
      size: 512,
    },
  };
}

export class InMemoryMailboxReader implements MailboxReader {
  public listCalls = 0;
  public getCalls = 0;
  private readonly store = new Map<string, UntrustedEmailEnvelope[]>();

  public seed(envelope: UntrustedEmailEnvelope): void {
    const existing = this.store.get(envelope.mailbox);
    if (existing === undefined) {
      this.store.set(envelope.mailbox, [envelope]);
    } else {
      existing.push(envelope);
    }
  }

  public listEnvelopes(
    mailbox: MailboxAddr,
    options?: ListEnvelopesOptions,
  ): Promise<Result<ListEnvelopesResult, MailboxReadError>> {
    this.listCalls += 1;
    const all = this.store.get(mailbox) ?? [];
    const limit = options?.limit ?? all.length;
    return Promise.resolve(
      ok({
        envelopes: all.slice(0, limit),
        nextCursor: null,
      }),
    );
  }

  public getEnvelope(
    mailbox: MailboxAddr,
    messageId: Ulid,
  ): Promise<Result<UntrustedEmailEnvelope | null, MailboxReadError>> {
    this.getCalls += 1;
    const all = this.store.get(mailbox) ?? [];
    const found = all.find((e) => e.id === messageId) ?? null;
    return Promise.resolve(ok(found));
  }
}

export async function seedMailboxAndBinding(
  db: D1Database,
  opts: {
    readonly mailbox: string;
    readonly ownerDid: string;
    readonly agentDid?: string;
    readonly cmdScope?: string;
    readonly active?: number;
    readonly taintTtlSecs?: number;
    readonly nowUnixSecs: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT OR REPLACE INTO mailboxes(mailbox, owner_did, display_name, active, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5)`,
    )
    .bind(opts.mailbox, opts.ownerDid, opts.mailbox, opts.active ?? 1, opts.nowUnixSecs)
    .run();

  if (opts.agentDid !== undefined) {
    await db
      .prepare(
        `INSERT OR REPLACE INTO agent_bindings(did, mailbox, cmd_scope, created_at, bound_by)
         VALUES (?1, ?2, ?3, ?4, ?5)`,
      )
      .bind(
        opts.agentDid,
        opts.mailbox,
        opts.cmdScope ?? "/email/read,/email/send",
        opts.nowUnixSecs,
        opts.ownerDid,
      )
      .run();
  }

  if (opts.taintTtlSecs !== undefined) {
    await db
      .prepare(
        `INSERT OR REPLACE INTO policies(mailbox, max_sends_per_hour, max_sends_per_day, taint_ttl_secs, approval_ttl_secs, updated_at, updated_by)
         VALUES (?1, 30, 100, ?2, 259200, ?3, ?4)`,
      )
      .bind(opts.mailbox, opts.taintTtlSecs, opts.nowUnixSecs, opts.ownerDid)
      .run();
  }
}

/**
 * Build a deterministic `did:webvh` identity backed by a specific 32-byte ML-DSA-65 seed
 * (mirrors production `SERVICE_MLDSA_SEED` derivation).
 */
export async function buildWebvhIdentityFromSeed(
  hostAndPath: string,
  seed: Uint8Array,
  versionTime = "2026-12-08T12:00:00Z",
): Promise<BuiltWebvhIdentity> {
  const mldsaRes = await importMlDsa65KeyPairFromSeed(seed);
  if (!mldsaRes.ok) throw new Error(mldsaRes.error.message);
  const uk1Res = await generateWebvhUpdateKey();
  if (!uk1Res.ok) throw new Error(uk1Res.error.message);
  const uk2Res = await generateWebvhUpdateKey();
  if (!uk2Res.ok) throw new Error(uk2Res.error.message);
  const mkRes = encodeMlDsa65Multikey(mldsaRes.value.rawPublicKey);
  if (!mkRes.ok) throw new Error(mkRes.error.message);

  const nextHash = await computeNextKeyHash(uk2Res.value.multikey);
  const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:${hostAndPath}`;

  const stateTemplate = (did: string): JsonObject => ({
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [
      {
        id: `${did}#pq-1`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: mkRes.value,
      },
    ],
    authentication: [`${did}#pq-1`],
    assertionMethod: ["#pq-1"],
  });

  const prelimEntry: JsonObject = {
    versionId: SCID_PLACEHOLDER,
    versionTime,
    parameters: {
      method: WEBVH_METHOD_V1,
      scid: SCID_PLACEHOLDER,
      updateKeys: [uk1Res.value.multikey],
      nextKeyHashes: [nextHash],
      portable: false,
    },
    state: stateTemplate(placeholderDid),
  };
  const scid = await computeJcsEntryHash(prelimEntry);
  const did = `did:webvh:${scid}:${hostAndPath}`;

  const resolvedParams: JsonObject = {
    method: WEBVH_METHOD_V1,
    scid,
    updateKeys: [uk1Res.value.multikey],
    nextKeyHashes: [nextHash],
    portable: false,
  };
  const resolvedState = stateTemplate(did);
  const entryHash = await computeJcsEntryHash({
    versionId: scid,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  });
  const versionId = `1-${entryHash}`;
  const docForSign: JsonObject = {
    versionId,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  };
  const proof = await signEddsaJcs2022Proof(uk1Res.value, docForSign, versionTime);
  const fullEntry: JsonObject = { ...docForSign, proof: [proof] };

  return {
    did,
    scid,
    didJsonl: `${JSON.stringify(fullEntry)}\n`,
    mldsaKeyPair: mldsaRes.value,
    updateKey1: uk1Res.value,
    nextUpdateKey2: uk2Res.value,
    latestVersionId: versionId,
  };
}

export async function seedSendConfig(
  db: D1Database,
  opts: {
    readonly mailbox: string;
    readonly ownerDid: string;
    readonly ownerEmail?: string;
    readonly agentDid: string;
    readonly cmdScope?: string;
    readonly allowlist?: readonly { readonly pattern: string; readonly kind: "address" | "domain" }[];
    readonly maxSendsPerHour?: number;
    readonly maxSendsPerDay?: number;
    readonly taintTtlSecs?: number;
    readonly approvalTtlSecs?: number;
    readonly nowUnixSecs: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT OR REPLACE INTO mailboxes(mailbox, owner_did, owner_email, display_name, active, created_at)
       VALUES (?1, ?2, ?3, ?4, 1, ?5)`,
    )
    .bind(opts.mailbox, opts.ownerDid, opts.ownerEmail ?? null, opts.mailbox, opts.nowUnixSecs)
    .run();

  await db
    .prepare(
      `INSERT OR REPLACE INTO agent_bindings(did, mailbox, cmd_scope, created_at, bound_by)
       VALUES (?1, ?2, ?3, ?4, ?5)`,
    )
    .bind(
      opts.agentDid,
      opts.mailbox,
      opts.cmdScope ?? "/email/read,/email/send",
      opts.nowUnixSecs,
      opts.ownerDid,
    )
    .run();

  await db
    .prepare(
      `INSERT OR REPLACE INTO policies(mailbox, max_sends_per_hour, max_sends_per_day, taint_ttl_secs, approval_ttl_secs, updated_at, updated_by)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
    )
    .bind(
      opts.mailbox,
      opts.maxSendsPerHour ?? 30,
      opts.maxSendsPerDay ?? 100,
      opts.taintTtlSecs ?? 86400,
      opts.approvalTtlSecs ?? 259200,
      opts.nowUnixSecs,
      opts.ownerDid,
    )
    .run();

  if (opts.allowlist !== undefined) {
    for (const entry of opts.allowlist) {
      await db
        .prepare(
          `INSERT OR REPLACE INTO recipient_allowlist(mailbox, pattern, kind, created_at, added_by)
           VALUES (?1, ?2, ?3, ?4, ?5)`,
        )
        .bind(opts.mailbox, entry.pattern, entry.kind, opts.nowUnixSecs, opts.ownerDid)
        .run();
    }
  }
}
