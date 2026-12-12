/**
 * Pluggable outbound email transport interface (`R-O5`, `R-O6`) and final
 * typestate transitions (`Signed → Submitted → (Accepted | TransportFailed)`).
 *
 * `OutboundTransport.submit` accepts ONLY a sealed `SignedMessage` token
 * minted by `signServiceClaim` (`src/core/signer.ts`).
 */

import type { SignedMessage } from "../core/signer.ts";
import type { Hex32, MailboxAddr } from "../shared/brand.ts";
import type { Result } from "../shared/result.ts";

const SubmittedSym: unique symbol = Symbol("SubmittedSend");
const AcceptedSym: unique symbol = Symbol("AcceptedSend");
const TransportFailedSym: unique symbol = Symbol("TransportFailedSend");

export type TransportErrorCode =
  | "E_DAILY_LIMIT_EXCEEDED"
  | "E_RATE_LIMIT_EXCEEDED"
  | "E_HEADER_VALUE_TOO_LONG"
  | "E_RECIPIENT_SUPPRESSED"
  | "TRANSPORT_FAILED";

export interface TransportError {
  readonly code: TransportErrorCode;
  readonly message: string;
  readonly retryable: boolean;
  readonly queuedForRetry: boolean;
  readonly alertRequired: boolean;
  readonly retryAfterSecs?: number | undefined;
  readonly retryMessage?: SendRetryQueueMessage | undefined;
}

export interface SubmitAccepted {
  readonly providerMessageId: string;
  readonly acceptedAt: number;
}

export interface OutboundTransport {
  submit(signed: SignedMessage): Promise<Result<SubmitAccepted, TransportError>>;
  /**
   * Enqueue a retry payload onto `SEND_RETRY_QUEUE` AFTER `AgentDO` has durably
   * transitioned the digest to `'queued_for_retry'` (P2-1 ordering guarantee).
   */
  enqueueRetry?(retry: SendRetryQueueMessage, delaySeconds: number): Promise<boolean>;
  /**
   * Re-submit an already-signed message dequeued from `SEND_RETRY_QUEUE` without
   * re-enqueuing a duplicate retry message (caller invokes `msg.retry()` instead).
   */
  submitRetry?(retry: SendRetryQueueMessage): Promise<Result<SubmitAccepted, TransportError>>;
}

export interface SendRetryQueueMessage {
  readonly schema: "multimail.v2.send-retry/1";
  readonly agentDid: string;
  readonly mmMsgId: string;
  readonly preparedDigest: Hex32;
  readonly from: MailboxAddr;
  readonly to: readonly string[];
  readonly cc: readonly string[];
  readonly subject: string;
  readonly text: string;
  readonly html?: string | undefined;
  readonly headers: Readonly<Record<string, string>>;
  readonly attempt: number;
  readonly reason: "E_DAILY_LIMIT_EXCEEDED" | "E_RATE_LIMIT_EXCEEDED";
  readonly enqueuedAt: number;
}

export interface SubmittedSend {
  readonly [SubmittedSym]: "Submitted";
  readonly signed: SignedMessage;
  readonly submittedAt: number;
}

export interface AcceptedSend {
  readonly [AcceptedSym]: "Accepted";
  readonly status: "accepted";
  readonly submitted: SubmittedSend;
  readonly providerMessageId: string;
  readonly acceptedAt: number;
}

export interface TransportFailedSend {
  readonly [TransportFailedSym]: "TransportFailed";
  readonly status: "transport_failed";
  readonly submitted: SubmittedSend;
  readonly error: TransportError;
}

/**
 * Execute the final typestate transition:
 * `Signed → Submitted → (Accepted | TransportFailed)`.
 */
export async function submitSignedMessage(
  signed: SignedMessage,
  transport: OutboundTransport,
  nowUnixSecs: number,
): Promise<AcceptedSend | TransportFailedSend> {
  const submitted: SubmittedSend = Object.freeze({
    [SubmittedSym]: "Submitted" as const,
    signed,
    submittedAt: Math.floor(nowUnixSecs),
  });

  const res = await transport.submit(signed);
  if (res.ok) {
    return Object.freeze({
      [AcceptedSym]: "Accepted" as const,
      status: "accepted" as const,
      submitted,
      providerMessageId: res.value.providerMessageId,
      acceptedAt: res.value.acceptedAt,
    });
  }

  return Object.freeze({
    [TransportFailedSym]: "TransportFailed" as const,
    status: "transport_failed" as const,
    submitted,
    error: res.error,
  });
}
