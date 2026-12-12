/**
 * Uniformly signed MultiMail v2 system mail (`src/core/system-mail.ts`).
 *
 * Security invariant (Uniform Signing Rule):
 * Approval-request emails sent to the mailbox owner are themselves signed with
 * `X-MM-Proof` v4 by the MultiMail service via `prepareSystemClearedSend` ->
 * `signServiceClaim` -> `submitSignedMessage` — NEVER unsigned plaintext!
 */

import type { ApprovalRecord } from "../policy/approval.ts";
import type { AddrSpec, MailboxAddr } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  submitSignedMessage,
  type OutboundTransport,
  type TransportError,
} from "../transport/types.ts";
import { prepareSystemClearedSend, type PreparedMessageContent } from "./pipeline.ts";
import { signServiceClaim, type ServiceSignerConfig, type SignedMessage } from "./signer.ts";

export interface SendApprovalNotificationInput {
  readonly approval: ApprovalRecord;
  readonly preparedMessage: PreparedMessageContent;
  readonly ownerEmail: AddrSpec;
  readonly approvalLinkUrl: string;
  readonly systemFrom: MailboxAddr;
  readonly mailDomain: string;
  readonly signerConfig: ServiceSignerConfig;
  readonly transport: OutboundTransport;
  readonly nowUnixSecs: number;
}

export interface ApprovalNotificationResult {
  readonly signedMessage: SignedMessage;
  readonly providerMessageId: string;
  readonly acceptedAt: number;
}

export type SystemMailError =
  | { readonly code: "SYSTEM_MAIL_PREPARE_FAILED"; readonly message: string }
  | { readonly code: "SYSTEM_MAIL_SIGN_FAILED"; readonly httpStatus: 500 | 503; readonly message: string }
  | { readonly code: "SYSTEM_MAIL_TRANSPORT_FAILED"; readonly transportError: TransportError };

function formatApprovalRequestText(
  approval: ApprovalRecord,
  msg: PreparedMessageContent,
  approvalLinkUrl: string,
): string {
  const toLine = msg.to.join(", ");
  const ccLine = msg.cc.length > 0 ? `\nCc: ${msg.cc.join(", ")}` : "";
  const extraHeadersSection =
    msg.extraHeaders.length > 0
      ? `\nExtra headers:\n${msg.extraHeaders.map((h) => `  ${h.name}: ${h.value}`).join("\n")}\n`
      : `\nExtra headers: (none)\n`;
  const htmlSection =
    msg.html !== undefined
      ? `\nFull HTML body:\n----------------\n${msg.html}\n----------------\n`
      : `\nHTML body: (none)\n`;

  return (
    `MultiMail v2 Approval Required\n` +
    `==============================\n\n` +
    `An agent requested to send an email that requires your explicit confirmation.\n\n` +
    `Approval ID: ${approval.id}\n` +
    `Agent DID:   ${approval.agentDid}\n` +
    `From:        ${msg.from}\n` +
    `To:          ${toLine}${ccLine}\n` +
    `Subject:     ${msg.decodedSubject}\n` +
    `Digest:      ${approval.preparedDigest}\n` +
    `Expires At:  ${new Date(approval.expiresAt * 1000).toISOString()}` +
    extraHeadersSection +
    `\nFull text body:\n` +
    `----------------\n` +
    `${msg.text}\n` +
    `----------------` +
    htmlSection +
    `\nReview & confirm (POST-only confirmation; opening this link previews without side effects):\n` +
    `${approvalLinkUrl}\n`
  );
}

/**
 * Build, `X-MM-Proof` v4-sign, and send an approval-request email to the mailbox owner.
 */
export async function sendApprovalRequestEmail(
  input: SendApprovalNotificationInput,
): Promise<Result<ApprovalNotificationResult, SystemMailError>> {
  const safeSubjFragment = input.preparedMessage.decodedSubject.replace(/[\r\n\0]/g, " ");
  const subject = `[MultiMail Approval Required] ${safeSubjFragment}`.slice(0, 200);
  const text = formatApprovalRequestText(
    input.approval,
    input.preparedMessage,
    input.approvalLinkUrl,
  );

  const clearedRes = await prepareSystemClearedSend({
    serviceDid: input.signerConfig.serviceDid,
    systemFrom: input.systemFrom,
    ownerEmail: input.ownerEmail,
    mailDomain: input.mailDomain,
    subject,
    text,
    nowUnixSecs: input.nowUnixSecs,
  });
  if (!clearedRes.ok) {
    return err({
      code: "SYSTEM_MAIL_PREPARE_FAILED",
      message: clearedRes.error.message,
    });
  }

  const signedRes = await signServiceClaim(clearedRes.value, input.signerConfig);
  if (!signedRes.ok) {
    return err({
      code: "SYSTEM_MAIL_SIGN_FAILED",
      httpStatus: signedRes.error.httpStatus,
      message: signedRes.error.message,
    });
  }

  const outcome = await submitSignedMessage(signedRes.value, input.transport, input.nowUnixSecs);
  if (outcome.status === "transport_failed") {
    return err({
      code: "SYSTEM_MAIL_TRANSPORT_FAILED",
      transportError: outcome.error,
    });
  }

  return ok({
    signedMessage: signedRes.value,
    providerMessageId: outcome.providerMessageId,
    acceptedAt: outcome.acceptedAt,
  });
}
