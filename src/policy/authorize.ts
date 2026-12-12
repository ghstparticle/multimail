/**
 * Pure policy authorization decision engine (`R-T4`).
 *
 * Mirrors `lean/MultiMailV2/SendGate.lean` (`MultiMailV2.authorize`) bit-for-bit.
 * All 96 (`2^5 * 3`) input combinations are exhaustively checked against the
 * Lean-generated JSON decision table (`lean/generated/send-gate-table.json`).
 */

export type ActionClass = "send" | "admin" | "release_attachment";

export interface AuthorizeContext {
  readonly delegationValid: boolean;
  readonly actionClass: ActionClass;
  readonly sessionTainted: boolean;
  readonly allRecipientsAllowlisted: boolean;
  readonly withinRateLimit: boolean;
  readonly approvalForDigestValid: boolean;
}

export type PolicyDecision = "allow" | "pending_approval" | "deny" | "deferred";

/**
 * Evaluate the MultiMail v2 server-enforced send/capability gate.
 *
 * Exact precedence (verified 96/96 against `MultiMailV2.SendGate.authorize`):
 * 1. `!delegationValid` -> `"deny"` (regardless of every other input).
 * 2. `!withinRateLimit` -> `"deferred"` (rate limit applies to every row).
 * 3. `actionClass === "admin"` -> `approvalForDigestValid ? "allow" : "pending_approval"`.
 * 4. `actionClass === "release_attachment"` -> `approvalForDigestValid ? "allow" : "pending_approval"`.
 * 5. `actionClass === "send"`:
 *    - `!sessionTainted` -> `"allow"`
 *    - `sessionTainted && allRecipientsAllowlisted` -> `"allow"`
 *    - `sessionTainted && !allRecipientsAllowlisted && approvalForDigestValid` -> `"allow"`
 *    - `sessionTainted && !allRecipientsAllowlisted && !approvalForDigestValid` -> `"pending_approval"`
 */
export function authorize(ctx: AuthorizeContext): PolicyDecision {
  if (!ctx.delegationValid) {
    return "deny";
  }
  if (!ctx.withinRateLimit) {
    return "deferred";
  }
  if (ctx.actionClass === "admin" || ctx.actionClass === "release_attachment") {
    return ctx.approvalForDigestValid ? "allow" : "pending_approval";
  }
  if (!ctx.sessionTainted) {
    return "allow";
  }
  if (ctx.allRecipientsAllowlisted) {
    return "allow";
  }
  return ctx.approvalForDigestValid ? "allow" : "pending_approval";
}
