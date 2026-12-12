/**
 * Forensic record for malformed inbound messages rejected by the strict
 * RFC 5322 / MIME ingress pipeline.
 *
 * Rejected messages are stored for forensic inspection (`state = "rejected_malformed"`)
 * and are NEVER delivered to agents as an `UntrustedEmailEnvelope`.
 */

import type { Hex32, MailboxAddr } from "../shared/brand.ts";

export type MalformedReasonCode =
  | "RAW_SIZE_EXCEEDED"
  | "RAW_STREAM_ERROR"
  | "INVALID_RCPT"
  | "EMPTY_HEADER_BLOCK"
  | "HEADER_BLOCK_TOO_LARGE"
  | "TOO_MANY_HEADERS"
  | "HEADER_LINE_TOO_LONG"
  | "HEADER_CONTROL_BYTE"
  | "HEADER_BARE_CR_OR_LF"
  | "INVALID_FIELD_NAME"
  | "INVALID_UTF8_HEADER"
  | "MALFORMED_HEADER_SYNTAX"
  | "DUPLICATE_SINGLETON_HEADER"
  | "DUPLICATE_MM_PROOF_MANIFEST"
  | "MISSING_REQUIRED_HEADER"
  | "INVALID_FROM_ADDRESS"
  | "INVALID_ADDRESS_LIST"
  | "INVALID_SUBJECT"
  | "MIME_DEPTH_EXCEEDED"
  | "MIME_PART_COUNT_EXCEEDED"
  | "MIME_BOUNDARY_INVALID"
  | "MIME_BOUNDARY_COLLISION"
  | "MIME_UNKNOWN_CTE"
  | "MIME_DECODE_BOMB"
  | "MIME_MALFORMED_ENCODING"
  | "MIME_INVALID_CONTENT_TYPE"
  | "MIME_NO_LEAF_PARTS";

export interface RejectedMalformed {
  readonly kind: "RejectedMalformed";
  readonly code: MalformedReasonCode;
  readonly message: string;
  readonly mailbox?: MailboxAddr | undefined;
  readonly envelopeFrom?: string | undefined;
  readonly rawBytes?: Uint8Array | undefined;
  readonly rawSha256?: Hex32 | undefined;
  readonly rawSize?: number | undefined;
}

export function makeRejectedMalformed(
  code: MalformedReasonCode,
  message: string,
  context?: {
    readonly mailbox?: MailboxAddr | undefined;
    readonly envelopeFrom?: string | undefined;
    readonly rawBytes?: Uint8Array | undefined;
    readonly rawSha256?: Hex32 | undefined;
    readonly rawSize?: number | undefined;
  },
): RejectedMalformed {
  return {
    kind: "RejectedMalformed",
    code,
    message,
    ...(context?.mailbox !== undefined ? { mailbox: context.mailbox } : {}),
    ...(context?.envelopeFrom !== undefined ? { envelopeFrom: context.envelopeFrom } : {}),
    ...(context?.rawBytes !== undefined ? { rawBytes: context.rawBytes } : {}),
    ...(context?.rawSha256 !== undefined ? { rawSha256: context.rawSha256 } : {}),
    ...(context?.rawSize !== undefined ? { rawSize: context.rawSize } : {}),
  };
}
