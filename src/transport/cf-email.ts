/**
 * Cloudflare Email Service structured `send()` transport adapter (`Q2=B`, `R-O5`, `R-O6`).
 *
 * Security & operational invariants:
 * - Uses Cloudflare's structured `SEND_EMAIL.send(EmailMessageBuilder)` API with
 *   `X-MM-Msg-Id`, `X-MM-Proof`, and `X-MM-Proof-1..n` in custom `headers`.
 * - NEVER sets platform-controlled headers (`Message-ID`, `Date`, `DKIM-Signature`,
 *   `From`, `To`, `Cc`, `Bcc`, `Subject`) in `headers` (guarded fail-closed).
 * - Error handling contract:
 *   - `E_DAILY_LIMIT_EXCEEDED` / `E_RATE_LIMIT_EXCEEDED`: enqueue backoff retry onto
 *     `SEND_RETRY_QUEUE` and return typed retryable error.
 *   - `E_HEADER_VALUE_TOO_LONG`: fail closed with alert callback and ZERO retry.
 *   - `E_RECIPIENT_SUPPRESSED`: surface directly to caller with ZERO retry.
 */

import type { SignedMessage } from "../core/signer.ts";
import { utf8ByteLength } from "../proof/bytes.ts";
import {
  CF_MAX_HEADER_VALUE_BYTES,
  CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
  measureCustomHeadersBytes,
  type OrderedHeader,
} from "../proof/mm-proof.ts";
import { err, ok, type Result } from "../shared/result.ts";
import type {
  OutboundTransport,
  SendRetryQueueMessage,
  SubmitAccepted,
  TransportError,
  TransportErrorCode,
} from "./types.ts";

const X_MM_PROOF_CHUNK_RE = /^x-mm-proof-[1-9]\d*$/;
const X_MM_DELEGATION_CHUNK_RE = /^x-mm-delegation-[1-9]\d*$/;
const X_MM_APPROVAL_CHUNK_RE = /^x-mm-approval-[1-9]\d*$/;

/**
 * Strict outbound custom header allowlist (P2-7):
 * ONLY `In-Reply-To`, `References`, `X-MM-Msg-Id`, `X-MM-Proof*`,
 * `X-MM-Delegation*`, and `X-MM-Approval*` may ever cross the Cloudflare
 * structured `send()` boundary.
 */
export function isAllowedOutboundCustomHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === "in-reply-to" ||
    lower === "references" ||
    lower === "x-mm-msg-id" ||
    lower === "x-mm-proof" ||
    X_MM_PROOF_CHUNK_RE.test(lower) ||
    lower === "x-mm-delegation" ||
    X_MM_DELEGATION_CHUNK_RE.test(lower) ||
    lower === "x-mm-approval" ||
    X_MM_APPROVAL_CHUNK_RE.test(lower)
  );
}

export const DEFAULT_RATE_LIMIT_RETRY_DELAY_SECS = 60;
export const DEFAULT_DAILY_LIMIT_RETRY_DELAY_SECS = 3600;

export interface TransportAlertEvent {
  readonly code: "E_HEADER_VALUE_TOO_LONG";
  readonly mmMsgId: string;
  readonly from: string;
  readonly totalCustomHeadersBytes: number;
  readonly detail: string;
}

export interface RetryQueueProducer {
  send(
    message: SendRetryQueueMessage,
    options?: { readonly delaySeconds?: number | undefined },
  ): Promise<unknown>;
}

export interface CloudflareEmailTransportOptions {
  readonly sendEmail: SendEmail;
  readonly retryQueue?: RetryQueueProducer | undefined;
  readonly onAlert?: ((event: TransportAlertEvent) => void | Promise<void>) | undefined;
  readonly nowUnixSecs?: (() => number) | undefined;
}

function extractErrorCodeAndMessage(caught: unknown): {
  readonly code: TransportErrorCode;
  readonly message: string;
} {
  let rawCode = "";
  let rawMessage = "";

  if (caught instanceof Error) {
    rawMessage = caught.message;
    if ("code" in caught && typeof caught.code === "string") {
      rawCode = caught.code;
    }
  } else if (caught !== null && typeof caught === "object") {
    const rec: Record<string, unknown> = Object.fromEntries(Object.entries(caught));
    if (typeof rec["code"] === "string") {
      rawCode = rec["code"];
    }
    if (typeof rec["message"] === "string") {
      rawMessage = rec["message"];
    }
  } else {
    rawMessage = String(caught);
  }

  const combined = `${rawCode} ${rawMessage}`;
  if (combined.includes("E_DAILY_LIMIT_EXCEEDED")) {
    return {
      code: "E_DAILY_LIMIT_EXCEEDED",
      message: rawMessage || "Cloudflare Email Service daily sending limit exceeded",
    };
  }
  if (combined.includes("E_RATE_LIMIT_EXCEEDED")) {
    return {
      code: "E_RATE_LIMIT_EXCEEDED",
      message: rawMessage || "Cloudflare Email Service rate limit exceeded",
    };
  }
  if (combined.includes("E_HEADER_VALUE_TOO_LONG")) {
    return {
      code: "E_HEADER_VALUE_TOO_LONG",
      message: rawMessage || "Cloudflare Email Service rejected oversized custom header value",
    };
  }
  if (combined.includes("E_RECIPIENT_SUPPRESSED")) {
    return {
      code: "E_RECIPIENT_SUPPRESSED",
      message: rawMessage || "Recipient address is suppressed",
    };
  }

  return {
    code: "TRANSPORT_FAILED",
    message: rawMessage || "Cloudflare Email Service send failed",
  };
}

export class CloudflareEmailTransport implements OutboundTransport {
  private readonly sendEmail: SendEmail;
  private readonly retryQueue: RetryQueueProducer | undefined;
  private readonly onAlert: ((event: TransportAlertEvent) => void | Promise<void>) | undefined;
  private readonly nowUnixSecs: () => number;

  public constructor(opts: CloudflareEmailTransportOptions) {
    this.sendEmail = opts.sendEmail;
    this.retryQueue = opts.retryQueue;
    this.onAlert = opts.onAlert;
    this.nowUnixSecs = opts.nowUnixSecs ?? (() => Math.floor(Date.now() / 1000));
  }

  private async validateHeadersForSend(
    headers: readonly OrderedHeader[],
    meta: { readonly mmMsgId: string; readonly from: string },
  ): Promise<Result<Record<string, string>, TransportError>> {
    const headersRecord: Record<string, string> = {};
    for (const h of headers) {
      if (!isAllowedOutboundCustomHeader(h.name)) {
        return err({
          code: "TRANSPORT_FAILED",
          message: `refusing to send non-allowlisted header '${h.name}' via structured send()`,
          retryable: false,
          queuedForRetry: false,
          alertRequired: true,
        });
      }
      if (/[\r\n\0]/.test(h.value)) {
        return err({
          code: "TRANSPORT_FAILED",
          message: `refusing to send header '${h.name}' containing CR/LF/NUL`,
          retryable: false,
          queuedForRetry: false,
          alertRequired: true,
        });
      }
      if (utf8ByteLength(h.value) > CF_MAX_HEADER_VALUE_BYTES) {
        await this.emitHeaderAlert(
          meta,
          measureCustomHeadersBytes(headers),
          `header '${h.name}' exceeded ${CF_MAX_HEADER_VALUE_BYTES} B`,
        );
        return err({
          code: "E_HEADER_VALUE_TOO_LONG",
          message: `header '${h.name}' exceeds ${CF_MAX_HEADER_VALUE_BYTES}-byte Cloudflare cap`,
          retryable: false,
          queuedForRetry: false,
          alertRequired: true,
        });
      }
      headersRecord[h.name] = h.value;
    }

    const totalBytes = measureCustomHeadersBytes(headers);
    if (totalBytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES) {
      await this.emitHeaderAlert(
        meta,
        totalBytes,
        `total custom headers (${totalBytes} B) exceeded ${CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES} B`,
      );
      return err({
        code: "E_HEADER_VALUE_TOO_LONG",
        message: `total custom headers (${totalBytes} B) exceeds ${CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES} B cap`,
        retryable: false,
        queuedForRetry: false,
        alertRequired: true,
      });
    }

    return ok(headersRecord);
  }

  private buildEmailMessage(input: {
    readonly from: string;
    readonly to: readonly string[];
    readonly cc: readonly string[];
    readonly subject: string;
    readonly text: string;
    readonly html?: string | undefined;
    readonly headers: Record<string, string>;
  }): Result<EmailMessageBuilder, TransportError> {
    if (/[\r\n\0]/.test(input.subject)) {
      return err({
        code: "TRANSPORT_FAILED",
        message: "refusing to send subject containing CR/LF/NUL",
        retryable: false,
        queuedForRetry: false,
        alertRequired: false,
      });
    }
    const toList = [...input.to];
    const ccList = [...input.cc];
    const firstTo = toList[0];
    const firstCc = ccList[0];
    if (firstTo === undefined && firstCc === undefined) {
      return err({
        code: "TRANSPORT_FAILED",
        message: "cannot send message with zero recipients",
        retryable: false,
        queuedForRetry: false,
        alertRequired: false,
      });
    }

    const builder: EmailMessageBuilder =
      firstTo !== undefined
        ? {
            from: input.from,
            to: toList,
            ...(ccList.length > 0 ? { cc: ccList } : {}),
            subject: input.subject,
            text: input.text,
            ...(input.html !== undefined ? { html: input.html } : {}),
            headers: input.headers,
          }
        : {
            from: input.from,
            cc: ccList,
            subject: input.subject,
            text: input.text,
            ...(input.html !== undefined ? { html: input.html } : {}),
            headers: input.headers,
          };
    return ok(builder);
  }

  public async submit(signed: SignedMessage): Promise<Result<SubmitAccepted, TransportError>> {
    const headersRes = await this.validateHeadersForSend(signed.customHeaders, {
      mmMsgId: signed.mmMsgId,
      from: signed.from,
    });
    if (!headersRes.ok) {
      return headersRes;
    }
    const headersRecord = headersRes.value;

    const builderRes = this.buildEmailMessage({
      from: signed.from,
      to: signed.to,
      cc: signed.cc,
      subject: signed.subject,
      text: signed.text,
      html: signed.html,
      headers: headersRecord,
    });
    if (!builderRes.ok) {
      return builderRes;
    }

    try {
      const sendRes = await this.sendEmail.send(builderRes.value);
      return ok({
        providerMessageId: sendRes.messageId,
        acceptedAt: this.nowUnixSecs(),
      });
    } catch (caught: unknown) {
      const classified = extractErrorCodeAndMessage(caught);

      if (
        classified.code === "E_DAILY_LIMIT_EXCEEDED" ||
        classified.code === "E_RATE_LIMIT_EXCEEDED"
      ) {
        const delaySeconds =
          classified.code === "E_DAILY_LIMIT_EXCEEDED"
            ? DEFAULT_DAILY_LIMIT_RETRY_DELAY_SECS
            : DEFAULT_RATE_LIMIT_RETRY_DELAY_SECS;
        const retryMsg: SendRetryQueueMessage | undefined =
          this.retryQueue !== undefined
            ? {
                schema: "multimail.v2.send-retry/1",
                agentDid: signed.agentDid,
                mmMsgId: signed.mmMsgId,
                preparedDigest: signed.preparedDigest,
                from: signed.from,
                to: [...signed.to],
                cc: [...signed.cc],
                subject: signed.subject,
                text: signed.text,
                ...(signed.html !== undefined ? { html: signed.html } : {}),
                headers: headersRecord,
                attempt: 1,
                reason: classified.code,
                enqueuedAt: this.nowUnixSecs(),
              }
            : undefined;
        return err({
          code: classified.code,
          message: classified.message,
          retryable: true,
          queuedForRetry: false,
          alertRequired: false,
          retryAfterSecs: delaySeconds,
          ...(retryMsg !== undefined ? { retryMessage: retryMsg } : {}),
        });
      }

      if (classified.code === "E_HEADER_VALUE_TOO_LONG") {
        await this.emitHeaderAlert(
          { mmMsgId: signed.mmMsgId, from: signed.from },
          signed.totalCustomHeadersBytes,
          classified.message,
        );
        return err({
          code: "E_HEADER_VALUE_TOO_LONG",
          message: classified.message,
          retryable: false,
          queuedForRetry: false,
          alertRequired: true,
        });
      }

      if (classified.code === "E_RECIPIENT_SUPPRESSED") {
        return err({
          code: "E_RECIPIENT_SUPPRESSED",
          message: classified.message,
          retryable: false,
          queuedForRetry: false,
          alertRequired: false,
        });
      }

      return err({
        code: "TRANSPORT_FAILED",
        message: classified.message,
        retryable: false,
        queuedForRetry: false,
        alertRequired: false,
      });
    }
  }

  /**
   * Enqueue a retry message onto `SEND_RETRY_QUEUE` AFTER `AgentDO` has recorded
   * `'queued_for_retry'` (P2-1 ordering guarantee).
   */
  public async enqueueRetry(
    retry: SendRetryQueueMessage,
    delaySeconds: number,
  ): Promise<boolean> {
    if (this.retryQueue === undefined) {
      return false;
    }
    try {
      await this.retryQueue.send(retry, { delaySeconds });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Re-submit an already-signed message from `SEND_RETRY_QUEUE` without
   * re-enqueuing onto `SEND_RETRY_QUEUE` (the queue consumer calls `msg.retry()`
   * on transient errors and `msg.ack()` on success or permanent failure).
   */
  public async submitRetry(
    retry: SendRetryQueueMessage,
  ): Promise<Result<SubmitAccepted, TransportError>> {
    const orderedHeaders: OrderedHeader[] = Object.entries(retry.headers).map(([name, value]) => ({
      name,
      value,
    }));
    const headersRes = await this.validateHeadersForSend(orderedHeaders, {
      mmMsgId: retry.mmMsgId,
      from: retry.from,
    });
    if (!headersRes.ok) {
      return headersRes;
    }

    const builderRes = this.buildEmailMessage({
      from: retry.from,
      to: retry.to,
      cc: retry.cc,
      subject: retry.subject,
      text: retry.text,
      html: retry.html,
      headers: headersRes.value,
    });
    if (!builderRes.ok) {
      return builderRes;
    }

    try {
      const sendRes = await this.sendEmail.send(builderRes.value);
      return ok({
        providerMessageId: sendRes.messageId,
        acceptedAt: this.nowUnixSecs(),
      });
    } catch (caught: unknown) {
      const classified = extractErrorCodeAndMessage(caught);
      if (
        classified.code === "E_DAILY_LIMIT_EXCEEDED" ||
        classified.code === "E_RATE_LIMIT_EXCEEDED"
      ) {
        const delaySeconds =
          classified.code === "E_DAILY_LIMIT_EXCEEDED"
            ? DEFAULT_DAILY_LIMIT_RETRY_DELAY_SECS
            : DEFAULT_RATE_LIMIT_RETRY_DELAY_SECS;
        return err({
          code: classified.code,
          message: classified.message,
          retryable: true,
          queuedForRetry: false,
          alertRequired: false,
          retryAfterSecs: delaySeconds,
        });
      }
      if (classified.code === "E_HEADER_VALUE_TOO_LONG") {
        await this.emitHeaderAlert(
          { mmMsgId: retry.mmMsgId, from: retry.from },
          measureCustomHeadersBytes(orderedHeaders),
          classified.message,
        );
        return err({
          code: "E_HEADER_VALUE_TOO_LONG",
          message: classified.message,
          retryable: false,
          queuedForRetry: false,
          alertRequired: true,
        });
      }
      if (classified.code === "E_RECIPIENT_SUPPRESSED") {
        return err({
          code: "E_RECIPIENT_SUPPRESSED",
          message: classified.message,
          retryable: false,
          queuedForRetry: false,
          alertRequired: false,
        });
      }
      return err({
        code: "TRANSPORT_FAILED",
        message: classified.message,
        retryable: false,
        queuedForRetry: false,
        alertRequired: false,
      });
    }
  }

  private async emitHeaderAlert(
    meta: { readonly mmMsgId: string; readonly from: string },
    totalCustomHeadersBytes: number,
    detail: string,
  ): Promise<void> {
    const event: TransportAlertEvent = {
      code: "E_HEADER_VALUE_TOO_LONG",
      mmMsgId: meta.mmMsgId,
      from: meta.from,
      totalCustomHeadersBytes,
      detail,
    };
    if (this.onAlert !== undefined) {
      await this.onAlert(event);
    } else {
      console.error("[mmv2-transport-alert]", JSON.stringify(event));
    }
  }
}
