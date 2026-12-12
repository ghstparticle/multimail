/**
 * `mmv2-ingress` Cloudflare Worker — email-only ingress isolate.
 *
 * Security boundary (enforced statically by `.dependency-cruiser.cjs` + ESLint
 * and physically by Cloudflare isolate bindings):
 * - ZERO secrets
 * - ZERO signing keys
 * - ZERO `send_email` binding
 * - ZERO imports from `src/core/**`, `src/transport/**`, or test-only PQ oracles
 *
 * Executes the strict linear typestate pipeline:
 *   `RawBytes → HeadersParsed → MimeParsed → AuthRead → ProofChecked → Tiered → Envelope → Stored`
 * Malformed messages become forensic `RejectedMalformed` records stored in R2 +
 * `MailboxDO` (`state = "rejected_malformed"`) and are NEVER delivered to agents.
 */

import { MailboxDO } from "../do/mailbox.ts";
import { parseHeadersStage } from "../mime/headers.ts";
import { parseMimeStage } from "../mime/tree.ts";
import { asciiLowerCase } from "../proof/bytes.ts";
import type { TrustedServiceSet } from "../proof/mm-proof.ts";
import {
  CachingDidWebvhResolver,
  parseWebvhDid,
  webvhUnavailableErr,
  type DidLogFetcher,
  type DidResolver,
} from "../proof/webvh.ts";
import {
  generateUlid,
  makeForensicKey,
  parseMailboxAddr,
  type MailboxAddr,
} from "../shared/brand.ts";
import { err, ok } from "../shared/result.ts";
import { readAuthStage } from "./auth-results.ts";
import { buildEnvelopeStage } from "./envelope.ts";
import { checkProofStage } from "./proof-stage.ts";
import type { RejectedMalformed } from "./rejected.ts";
import { storeEnvelopeStage, type IngressQueueMessage, type Stored } from "./store.ts";
import { MAX_RAW_BYTES, readRawBytesStage } from "./stream.ts";
import { computeTierStage } from "./tier.ts";

export { MailboxDO };

export interface IngressEnv {
  readonly MAILBOX_DO: DurableObjectNamespace<MailboxDO>;
  readonly RAW_BUCKET: R2Bucket;
  readonly QUARANTINE_BUCKET: R2Bucket;
  readonly INGRESS_QUEUE: Queue<IngressQueueMessage>;
  readonly DIRECTORY_URL: string;
  readonly TRUSTED_SERVICE_DIDS?: string | undefined;
  readonly TRUSTED_DELEGATION_ROOTS?: string | undefined;
  readonly TRUSTED_OWNER_ROOTS?: string | undefined;
  readonly ALLOWED_MAILBOXES?: string | undefined;
}

export interface ProcessInboundOptions {
  readonly didResolver?: DidResolver | undefined;
  readonly trustedServices?: TrustedServiceSet | undefined;
  readonly trustedOwnerRoots?: ReadonlySet<string> | undefined;
  readonly nowMs?: number | undefined;
  readonly maxRawBytes?: number | undefined;
}

export type InboundProcessOutcome =
  | { readonly kind: "stored"; readonly stored: Stored }
  | { readonly kind: "rejected_malformed"; readonly rejected: RejectedMalformed; readonly storedForensicId?: string | undefined }
  | { readonly kind: "smtp_rejected"; readonly reason: string };

function parseCsvSet(raw: string | undefined): Set<string> {
  const out = new Set<string>();
  if (raw === undefined || raw.trim().length === 0) {
    return out;
  }
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length > 0) {
      out.add(trimmed);
    }
  }
  return out;
}

function buildDidLogUrl(did: string, directoryUrl: string): string | undefined {
  const parsed = parseWebvhDid(did);
  if (!parsed.ok) {
    return undefined;
  }
  const host = decodeURIComponent(parsed.value.hostEncoded);
  if (host.includes("/") || host.includes("\\") || host.includes("@") || host.includes(" ")) {
    return undefined;
  }
  // If directoryUrl is configured and matches the DID's host (or as a lookup proxy),
  // resolve `https://<host>/<path>/did.jsonl` (standard did:webvh v1.0 resolution).
  const pathSuffix =
    parsed.value.pathSegments.length > 0
      ? `/${parsed.value.pathSegments.join("/")}/did.jsonl`
      : "/.well-known/did.jsonl";
  try {
    const dirBase = new URL(directoryUrl);
    if (asciiLowerCase(host) === asciiLowerCase(dirBase.host)) {
      return `${dirBase.origin}${pathSuffix}`;
    }
    return `https://${host}${pathSuffix}`;
  } catch {
    return `https://${host}${pathSuffix}`;
  }
}

export function createHttpDidResolver(directoryUrl: string): DidResolver {
  const fetcher: DidLogFetcher = {
    async fetchDidJsonl(did: string) {
      const url = buildDidLogUrl(did, directoryUrl);
      if (url === undefined) {
        return err(webvhUnavailableErr(`cannot construct did.jsonl URL for '${did}'`));
      }
      try {
        // workerd forbids `redirect: "error"` (supports only "follow" | "manual");
        // use `redirect: "manual"` and explicitly reject any 3xx redirect response.
        const res = await fetch(url, {
          headers: { accept: "application/jsonl, text/plain" },
          redirect: "manual",
        });
        if (res.status >= 300 && res.status < 400) {
          await res.body?.cancel();
          return err(webvhUnavailableErr(`HTTP ${res.status} redirect refused fetching DID log for '${did}'`));
        }
        if (!res.ok) {
          await res.body?.cancel();
          return err(webvhUnavailableErr(`HTTP ${res.status} fetching DID log for '${did}'`));
        }
        const text = await res.text();
        return ok(text);
      } catch (caught: unknown) {
        const detail = caught instanceof Error ? caught.message : String(caught);
        return err(webvhUnavailableErr(`network error fetching DID log: ${detail}`));
      }
    },
  };
  return new CachingDidWebvhResolver(fetcher, 3600);
}

function buildTrustedServicesFromEnv(env: IngressEnv): TrustedServiceSet {
  return {
    trustedServiceDids: parseCsvSet(env.TRUSTED_SERVICE_DIDS),
    trustedDelegationRoots: parseCsvSet(env.TRUSTED_DELEGATION_ROOTS),
    trustedOwnerRoots: parseCsvSet(env.TRUSTED_OWNER_ROOTS),
  };
}

/**
 * Fail-closed mailbox allowlist check (P2-8 / R-I1).
 * Empty or unset `ALLOWED_MAILBOXES` rejects ALL recipients (`550 5.1.1 unknown mailbox`).
 * Explicit `"*"` opt-in is supported only for test fixtures / explicit catch-all configuration.
 */
function isMailboxAllowed(rcptTo: MailboxAddr, env: IngressEnv): boolean {
  const allowed = parseCsvSet(env.ALLOWED_MAILBOXES);
  if (allowed.size === 0) {
    return false;
  }
  if (allowed.has("*")) {
    return true;
  }
  for (const item of allowed) {
    if (asciiLowerCase(item) === asciiLowerCase(rcptTo)) {
      return true;
    }
  }
  return false;
}

async function storeForensicRejected(
  rejected: RejectedMalformed,
  mailbox: MailboxAddr,
  nowMs: number,
  env: IngressEnv,
): Promise<string | undefined> {
  if (rejected.rawBytes === undefined || rejected.rawSha256 === undefined) {
    return undefined;
  }
  const id = generateUlid(nowMs);
  // Content-addressed forensic key deduplicates redelivered malformed messages in R2 (P2-7).
  const forensicKey = makeForensicKey(mailbox, rejected.rawSha256);
  await env.RAW_BUCKET.put(forensicKey, rejected.rawBytes, {
    httpMetadata: { contentType: "message/rfc822" },
    customMetadata: {
      mailbox,
      raw_sha256: rejected.rawSha256,
      rejected_code: rejected.code,
    },
  });
  const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailbox));
  const res = await stub.storeRejectedMalformed({
    id,
    receivedAtUnixSecs: Math.floor(nowMs / 1000),
    rawSha256: rejected.rawSha256,
    rawKey: forensicKey,
    code: rejected.code,
    message: rejected.message,
  });
  return res.messageId;
}

export interface InboundEmailInput {
  readonly from: string;
  readonly to: string;
  readonly raw: ReadableStream<Uint8Array>;
  readonly rawSize: number;
  setReject(reason: string): void;
}

/**
 * Full inbound processing pipeline invoked by the Cloudflare `email()` handler
 * and directly exercisable in `workerd` integration tests.
 */
export async function processInboundEmail(
  message: InboundEmailInput,
  env: IngressEnv,
  options?: ProcessInboundOptions,
): Promise<InboundProcessOutcome> {
  const nowMs = options?.nowMs ?? Date.now();
  const maxRawBytes = options?.maxRawBytes ?? MAX_RAW_BYTES;

  // R-I1: Validate envelope RCPT TO mailbox address.
  const rcptRes = parseMailboxAddr(message.to);
  if (!rcptRes.ok || !isMailboxAllowed(rcptRes.value, env)) {
    const reason = "550 5.1.1 unknown mailbox";
    message.setReject(reason);
    return { kind: "smtp_rejected", reason };
  }
  const rcptTo = rcptRes.value;

  // R-I1: Reject declared oversize immediately, AND still read stream through capped reader below!
  if (message.rawSize > maxRawBytes) {
    const reason = "552 5.3.4 message too large";
    message.setReject(reason);
    return { kind: "smtp_rejected", reason };
  }

  // Stage 1: ReadableStream → RawBytes (capped regardless of lying rawSize!)
  const rawRes = await readRawBytesStage({
    stream: message.raw,
    rcptTo,
    envelopeFrom: message.from,
    receivedAtMs: nowMs,
    maxBytes: maxRawBytes,
  });
  if (!rawRes.ok) {
    if (rawRes.error.code === "RAW_SIZE_EXCEEDED") {
      const reason = "552 5.3.4 message too large";
      message.setReject(reason);
      return { kind: "smtp_rejected", reason };
    }
    // Fail closed on stream read failures so Cloudflare retries instead of treating as delivered (P2-5).
    const reason = "451 4.3.0 temporary stream read failure";
    message.setReject(reason);
    return { kind: "smtp_rejected", reason };
  }
  const rawBytes = rawRes.value;

  // Stage 2: RawBytes → HeadersParsed
  const headersRes = parseHeadersStage(rawBytes);
  if (!headersRes.ok) {
    const forensicId = await storeForensicRejected(headersRes.error, rcptTo, nowMs, env);
    return {
      kind: "rejected_malformed",
      rejected: headersRes.error,
      ...(forensicId !== undefined ? { storedForensicId: forensicId } : {}),
    };
  }
  const headersParsed = headersRes.value;

  // Stage 3: HeadersParsed → MimeParsed
  const mimeRes = await parseMimeStage(headersParsed);
  if (!mimeRes.ok) {
    const forensicId = await storeForensicRejected(mimeRes.error, rcptTo, nowMs, env);
    return {
      kind: "rejected_malformed",
      rejected: mimeRes.error,
      ...(forensicId !== undefined ? { storedForensicId: forensicId } : {}),
    };
  }
  const mimeParsed = mimeRes.value;

  // Stage 4: MimeParsed → AuthRead (index 0 Authentication-Results ONLY!)
  const authRead = readAuthStage(mimeParsed);

  // Stage 5: AuthRead → ProofChecked
  const didResolver = options?.didResolver ?? createHttpDidResolver(env.DIRECTORY_URL);
  const trustedServices = options?.trustedServices ?? buildTrustedServicesFromEnv(env);
  const trustedOwnerRoots =
    options?.trustedOwnerRoots ??
    trustedServices.trustedOwnerRoots ??
    parseCsvSet(env.TRUSTED_OWNER_ROOTS);
  const proofChecked = await checkProofStage(authRead, {
    trustedServices,
    trustedOwnerRoots,
    didResolver,
    nowUnixSecs: Math.floor(nowMs / 1000),
  });

  // Stage 6 & 7: ProofChecked → Tiered → Envelope
  const envelopeId = generateUlid(nowMs);
  const freshTiered = computeTierStage(proofChecked, { isReplay: false });
  const freshEnvelope = buildEnvelopeStage(freshTiered, envelopeId);

  // When a valid proof is present, pre-build the sealed replay-downgraded Envelope
  // so MailboxDO can atomically switch to it on `proof_seen` conflict without leaving transactionSync!
  const replayEnvelope =
    proofChecked.proofStatus.kind === "verified"
      ? buildEnvelopeStage(computeTierStage(proofChecked, { isReplay: true }), envelopeId)
      : undefined;

  // Stage 8: Envelope → Stored (R2 write BEFORE DO insert, enqueue {mailbox, envelope_id} only!)
  const mailboxStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(rcptTo));
  const stored = await storeEnvelopeStage(freshEnvelope, replayEnvelope, {
    mailboxStub,
    rawBucket: env.RAW_BUCKET,
    quarantineBucket: env.QUARANTINE_BUCKET,
    ingressQueue: env.INGRESS_QUEUE,
  });

  return { kind: "stored", stored };
}

const worker: ExportedHandler<IngressEnv> = {
  async email(message: ForwardableEmailMessage, env: IngressEnv): Promise<void> {
    await processInboundEmail(message, env);
  },
};

export default worker;
