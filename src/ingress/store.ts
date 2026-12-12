/**
 * Stage 8 of the inbound typestate pipeline (`Stored`).
 *
 * Enforces R-I9 & R-I10 ordering:
 * 1. Writes raw `.eml` to `RAW_BUCKET` (`raw/<mailbox>/<ulid>.eml`) and EVERY
 *    attachment to `QUARANTINE_BUCKET` (`quarantine/<mailbox>/<sha256>`) BEFORE
 *    calling `MailboxDO.storeInbound(...)`.
 * 2. Calls `MailboxDO.storeInbound(...)` atomically (`proof_seen` + `messages` + `audit`).
 * 3. Enqueues ONLY `{ mailbox, envelope_id }` to `INGRESS_QUEUE` when the message
 *    is newly stored (not an idempotent SMTP redelivery).
 */

import type { MailboxDO, StoreInboundResult } from "../do/mailbox.ts";
import { makeQuarantineKey, type MailboxAddr, type RawKey } from "../shared/brand.ts";
import type { Envelope, UntrustedEmailEnvelope } from "./envelope.ts";

export interface IngressQueueMessage {
  readonly mailbox: MailboxAddr;
  readonly envelope_id: string;
}

export interface StorageBindings {
  readonly mailboxStub: DurableObjectStub<MailboxDO>;
  readonly rawBucket: R2Bucket;
  readonly quarantineBucket: R2Bucket;
  readonly ingressQueue: Queue<IngressQueueMessage>;
}

const STORED_SEAL = Symbol("Stored");

export class Stored {
  private readonly _stageTag: typeof STORED_SEAL;
  readonly stage = "Stored";
  readonly outcome: StoreInboundResult["outcome"];
  readonly mailbox: MailboxAddr;
  readonly messageId: string;
  readonly tier: string;
  readonly rawKey: RawKey;
  readonly envelope?: UntrustedEmailEnvelope | undefined;
  readonly enqueued: boolean;

  constructor(
    seal: typeof STORED_SEAL,
    outcome: StoreInboundResult["outcome"],
    mailbox: MailboxAddr,
    messageId: string,
    tier: string,
    rawKey: RawKey,
    envelope: UntrustedEmailEnvelope | undefined,
    enqueued: boolean,
  ) {
    if (seal !== STORED_SEAL) {
      throw new Error("Stored can only be constructed by storeEnvelopeStage");
    }
    this._stageTag = seal;
    this.outcome = outcome;
    this.mailbox = mailbox;
    this.messageId = messageId;
    this.tier = tier;
    this.rawKey = rawKey;
    this.envelope = envelope;
    this.enqueued = enqueued;
  }

  get isSealedStored(): boolean {
    return this._stageTag === STORED_SEAL;
  }
}

/**
 * Typestate transition `Envelope → Stored`.
 * Accepts ONLY sealed `Envelope` instances produced by `buildEnvelopeStage`.
 */
export async function storeEnvelopeStage(
  freshEnvelopeStage: Envelope,
  replayEnvelopeStage: Envelope | undefined,
  bindings: StorageBindings,
): Promise<Stored> {
  if (!freshEnvelopeStage.isSealedEnvelope) {
    throw new Error("invalid Envelope typestate");
  }
  if (replayEnvelopeStage !== undefined && !replayEnvelopeStage.isSealedEnvelope) {
    throw new Error("invalid replay Envelope typestate");
  }

  const envValue = freshEnvelopeStage.value;
  const mimeStage = freshEnvelopeStage.tieredStage.proofStage.authStage.mimeStage;
  const raw = mimeStage.headersStage.raw;

  // Step 1: Write content-addressed R2 objects BEFORE the DO insert (PR2 concurrency rule).
  await bindings.rawBucket.put(envValue.raw.r2_key, raw.bytes, {
    httpMetadata: { contentType: "message/rfc822" },
    customMetadata: {
      mailbox: raw.rcptTo,
      raw_sha256: raw.rawSha256,
      envelope_id: envValue.id,
    },
  });

  for (const att of mimeStage.mime.attachments) {
    const quarantineKey = makeQuarantineKey(raw.rcptTo, att.sha256);
    await bindings.quarantineBucket.put(quarantineKey, att.content, {
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: {
        mailbox: raw.rcptTo,
        sha256: att.sha256,
        declared_type: att.declaredType,
        sniffed_type: att.sniffedType,
        safe_filename: att.filename,
      },
    });
  }

  // Step 2: Atomic DO transaction (`proof_seen` + `messages` + `audit`).
  const receivedAtUnixSecs = Math.floor(raw.receivedAtMs / 1000);
  const storeRes = await bindings.mailboxStub.storeInbound({
    id: envValue.id,
    receivedAtUnixSecs,
    rawSha256: raw.rawSha256,
    rawKey: envValue.raw.r2_key,
    ...(freshEnvelopeStage.proofIdHex !== undefined
      ? { proofIdHex: freshEnvelopeStage.proofIdHex }
      : {}),
    freshEnvelope: envValue,
    ...(replayEnvelopeStage !== undefined ? { replayEnvelope: replayEnvelopeStage.value } : {}),
  });

  // Step 3: Enqueue `{ mailbox, envelope_id }` ONLY (never message content!) and mark `notified_at`.
  // If a prior attempt persisted to DO but failed before `INGRESS_QUEUE.send` succeeded,
  // `storeRes.needsNotification` is true on retry so notification is recovered without loss.
  let enqueued = false;
  const shouldNotify = storeRes.outcome !== "redelivery" || storeRes.needsNotification;
  if (storeRes.outcome === "redelivery" && storeRes.messageId !== envValue.id) {
    // Best-effort cleanup of the newly written duplicate raw key on SMTP redelivery.
    await bindings.rawBucket.delete(envValue.raw.r2_key);
  }
  if (shouldNotify) {
    const notification: IngressQueueMessage = {
      mailbox: raw.rcptTo,
      envelope_id: storeRes.messageId,
    };
    await bindings.ingressQueue.send(notification);
    await bindings.mailboxStub.markNotified(storeRes.messageId, receivedAtUnixSecs);
    enqueued = true;
  }

  const finalEnvelope = storeRes.outcome === "redelivery" ? undefined : storeRes.envelope;
  return new Stored(
    STORED_SEAL,
    storeRes.outcome,
    raw.rcptTo,
    storeRes.messageId,
    storeRes.tier,
    envValue.raw.r2_key,
    finalEnvelope,
    enqueued,
  );
}
