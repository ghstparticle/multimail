/**
 * `MailboxReader` contract for `mmv2-core` to read typed `UntrustedEmailEnvelope`
 * records from PR2's `MailboxDO` via Cloudflare Workers DO RPC (`listMessagesPage`
 * / `getMessage`) without importing `src/ingress/**`, `src/mime/**`, or
 * `src/do/mailbox.ts` (preserving the Worker isolate boundary).
 */

import type {
  AddrSpec,
  Hex32,
  MailboxAddr,
  QuarantineKey,
  RawKey,
  SafeFilename,
  Ulid,
} from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";

export type EnvelopeTrustTier =
  | "verified_agent_mldsa65"
  | "verified_domain_dkim"
  | "unverified_external";

export type EnvelopeProvenance = "untrusted_external" | "verified_agent_mldsa65";

export interface EnvelopeAttachmentView {
  readonly sha256: Hex32;
  readonly size: number;
  readonly declared_type: string;
  readonly sniffed_type: string;
  readonly filename: SafeFilename;
  readonly r2_key: QuarantineKey;
  readonly state: "quarantined";
}

export interface UntrustedEmailEnvelope {
  readonly schema: "multimail.v2.untrusted-email/1";
  readonly id: Ulid;
  readonly mailbox: MailboxAddr;
  readonly received_at: string;
  readonly provenance: EnvelopeProvenance;
  readonly trust_tier: EnvelopeTrustTier;
  readonly taint_flags: readonly string[];
  readonly auth: {
    readonly cf: unknown;
    readonly proof: unknown;
    readonly owner_delegation?: unknown;
  };
  readonly headers: {
    readonly from: AddrSpec;
    readonly from_display?: string;
    readonly to: readonly AddrSpec[];
    readonly cc: readonly AddrSpec[];
    readonly subject: string;
    readonly date_raw: string;
    readonly message_id: string;
    readonly in_reply_to?: string;
    readonly references: readonly string[];
  };
  readonly text_body: string | null;
  readonly html_sanitized: string | null;
  readonly attachments: readonly EnvelopeAttachmentView[];
  readonly raw: {
    readonly r2_key: RawKey;
    readonly sha256: Hex32;
    readonly size: number;
  };
}

export interface ListEnvelopesOptions {
  readonly limit?: number;
  readonly cursor?: string;
}

export interface ListEnvelopesResult {
  readonly envelopes: readonly UntrustedEmailEnvelope[];
  readonly nextCursor: string | null;
}

export type MailboxReadError = {
  readonly code: "MAILBOX_DO_UNAVAILABLE" | "INVALID_MAILBOX_RESPONSE";
  readonly message: string;
};

/**
 * Structural RPC contract matching PR2's `MailboxDO` (`src/do/mailbox.ts`)
 * `listMessagesPage` and `getMessage` methods without importing `src/do/mailbox.ts`.
 */
export interface MailboxStoredRowView {
  readonly id: string;
  readonly received_at: number;
  readonly tier: string;
  readonly raw_sha256_hex: string;
  readonly raw_key: string;
  readonly envelope_json: string;
  readonly state: string;
  readonly notified_at: number | null;
}

export interface MailboxListPageView {
  readonly items: readonly MailboxStoredRowView[];
  readonly nextCursor: string | null;
}

export interface MailboxDoStubView {
  listMessagesPage(options?: {
    readonly includeRejected?: boolean | undefined;
    readonly limit?: number | undefined;
    readonly cursor?: string | undefined;
  }): MailboxListPageView | Promise<MailboxListPageView>;

  getMessage(
    id: string,
    options?: { readonly includeRejected?: boolean | undefined },
  ): MailboxStoredRowView | null | Promise<MailboxStoredRowView | null>;
}

export interface MailboxDoNamespaceView {
  idFromName(name: string): DurableObjectId;
  get(id: DurableObjectId): MailboxDoStubView;
}

/**
 * Clean read interface matching PR2's `MailboxDO` read methods.
 */
export interface MailboxReader {
  listEnvelopes(
    mailbox: MailboxAddr,
    options?: ListEnvelopesOptions,
  ): Promise<Result<ListEnvelopesResult, MailboxReadError>>;

  getEnvelope(
    mailbox: MailboxAddr,
    messageId: Ulid,
  ): Promise<Result<UntrustedEmailEnvelope | null, MailboxReadError>>;
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function isStringArray(val: unknown): val is readonly string[] {
  return Array.isArray(val) && val.every((item) => typeof item === "string");
}

function isUntrustedEmailEnvelope(val: unknown): val is UntrustedEmailEnvelope {
  if (!isRecord(val)) {
    return false;
  }
  if (val["schema"] !== "multimail.v2.untrusted-email/1") {
    return false;
  }
  if (
    typeof val["id"] !== "string" ||
    typeof val["mailbox"] !== "string" ||
    typeof val["received_at"] !== "string"
  ) {
    return false;
  }
  const prov = val["provenance"];
  const tier = val["trust_tier"];
  if (prov !== "untrusted_external" && prov !== "verified_agent_mldsa65") {
    return false;
  }
  if (
    tier !== "verified_agent_mldsa65" &&
    tier !== "verified_domain_dkim" &&
    tier !== "unverified_external"
  ) {
    return false;
  }
  // Enforce R-I8 invariant: provenance === verified_agent_mldsa65 iff trust_tier === verified_agent_mldsa65.
  if ((prov === "verified_agent_mldsa65") !== (tier === "verified_agent_mldsa65")) {
    return false;
  }
  if (!isStringArray(val["taint_flags"])) {
    return false;
  }
  if (!isRecord(val["auth"]) || !isRecord(val["headers"]) || !isRecord(val["raw"])) {
    return false;
  }
  if (val["text_body"] !== null && typeof val["text_body"] !== "string") {
    return false;
  }
  if (val["html_sanitized"] !== null && typeof val["html_sanitized"] !== "string") {
    return false;
  }
  if (!Array.isArray(val["attachments"])) {
    return false;
  }
  return true;
}

function parseValidatedEnvelopeRow(
  row: unknown,
  expectedMailbox: MailboxAddr,
): Result<UntrustedEmailEnvelope, MailboxReadError> {
  if (!isRecord(row)) {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO returned non-object message row",
    });
  }
  const state = row["state"];
  const envelopeJson = row["envelope_json"];
  if (typeof state !== "string" || typeof envelopeJson !== "string") {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO message row missing state or envelope_json",
    });
  }
  if (state === "rejected_malformed") {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO returned a rejected_malformed record on an agent read",
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(envelopeJson);
  } catch {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO returned non-JSON envelope_json",
    });
  }
  if (!isUntrustedEmailEnvelope(parsed)) {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO returned malformed UntrustedEmailEnvelope",
    });
  }
  if (parsed.mailbox !== expectedMailbox) {
    return err({
      code: "INVALID_MAILBOX_RESPONSE",
      message: "MailboxDO returned envelope belonging to a different mailbox",
    });
  }
  return ok(parsed);
}

/**
 * Production `MailboxReader` invoking PR2's `MailboxDO` RPC methods:
 * - `stub.listMessagesPage({ includeRejected: false, limit, cursor })`
 * - `stub.getMessage(messageId, { includeRejected: false })`
 */
export class DurableObjectMailboxReader implements MailboxReader {
  private readonly namespace: MailboxDoNamespaceView;

  public constructor(namespace: MailboxDoNamespaceView) {
    this.namespace = namespace;
  }

  public async listEnvelopes(
    mailbox: MailboxAddr,
    options?: ListEnvelopesOptions,
  ): Promise<Result<ListEnvelopesResult, MailboxReadError>> {
    try {
      const stub = this.namespace.get(this.namespace.idFromName(mailbox));
      const page = await stub.listMessagesPage({
        includeRejected: false,
        limit: options?.limit,
        cursor: options?.cursor,
      });

      const rawItems: unknown = page.items;
      if (!Array.isArray(rawItems)) {
        return err({
          code: "INVALID_MAILBOX_RESPONSE",
          message: "MailboxDO listMessagesPage missing items array",
        });
      }

      const envelopes: UntrustedEmailEnvelope[] = [];
      for (const row of rawItems) {
        const parsed = parseValidatedEnvelopeRow(row, mailbox);
        if (!parsed.ok) {
          return parsed;
        }
        envelopes.push(parsed.value);
      }

      const nextCursor = typeof page.nextCursor === "string" ? page.nextCursor : null;
      return ok({ envelopes, nextCursor });
    } catch (caught: unknown) {
      const detail = caught instanceof Error ? caught.message : String(caught);
      return err({
        code: "MAILBOX_DO_UNAVAILABLE",
        message: `MailboxDO listMessagesPage error: ${detail}`,
      });
    }
  }

  public async getEnvelope(
    mailbox: MailboxAddr,
    messageId: Ulid,
  ): Promise<Result<UntrustedEmailEnvelope | null, MailboxReadError>> {
    try {
      const stub = this.namespace.get(this.namespace.idFromName(mailbox));
      const row = await stub.getMessage(messageId, { includeRejected: false });
      if (row === null) {
        return ok(null);
      }
      const parsed = parseValidatedEnvelopeRow(row, mailbox);
      if (!parsed.ok) {
        return parsed;
      }
      return ok(parsed.value);
    } catch (caught: unknown) {
      const detail = caught instanceof Error ? caught.message : String(caught);
      return err({
        code: "MAILBOX_DO_UNAVAILABLE",
        message: `MailboxDO getMessage error: ${detail}`,
      });
    }
  }
}
