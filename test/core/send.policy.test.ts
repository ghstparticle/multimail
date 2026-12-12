/**
 * Exhaustive 96/96 Lean ↔ TypeScript decision-table parity tests for `authorize(ctx)`
 * (`src/policy/authorize.ts` vs `lean/MultiMailV2/SendGate.lean`).
 */

import { describe, expect, it } from "vitest";
import sendGateTableJson from "../../lean/generated/send-gate-table.json";
import {
  authorize,
  type ActionClass,
  type AuthorizeContext,
  type PolicyDecision,
} from "../../src/policy/authorize.ts";

interface LeanDecisionRow extends AuthorizeContext {
  readonly decision: PolicyDecision;
}

function parseLeanTable(raw: unknown): readonly LeanDecisionRow[] {
  if (!Array.isArray(raw)) {
    throw new Error("Expected Lean decision table JSON to be an array");
  }
  const rows: LeanDecisionRow[] = [];
  for (const rawEntry of raw) {
    const entry: unknown = rawEntry;
    if (entry === null || typeof entry !== "object") {
      throw new Error("Invalid row in Lean decision table");
    }
    const rec: Record<string, unknown> = Object.fromEntries(Object.entries(entry));
    const delegationValid = rec["delegationValid"];
    const actionClass = rec["actionClass"];
    const sessionTainted = rec["sessionTainted"];
    const allRecipientsAllowlisted = rec["allRecipientsAllowlisted"];
    const withinRateLimit = rec["withinRateLimit"];
    const approvalForDigestValid = rec["approvalForDigestValid"];
    const decision = rec["decision"];
    if (
      typeof delegationValid !== "boolean" ||
      (actionClass !== "send" && actionClass !== "admin" && actionClass !== "release_attachment") ||
      typeof sessionTainted !== "boolean" ||
      typeof allRecipientsAllowlisted !== "boolean" ||
      typeof withinRateLimit !== "boolean" ||
      typeof approvalForDigestValid !== "boolean" ||
      (decision !== "allow" &&
        decision !== "pending_approval" &&
        decision !== "deny" &&
        decision !== "deferred")
    ) {
      throw new Error("Malformed Lean decision table row");
    }
    rows.push({
      delegationValid,
      actionClass,
      sessionTainted,
      allRecipientsAllowlisted,
      withinRateLimit,
      approvalForDigestValid,
      decision,
    });
  }
  return rows;
}

describe("Policy Decision Engine (`src/policy/authorize.ts`) ↔ Lean `SendGate.lean` Parity", () => {
  const leanRows = parseLeanTable(sendGateTableJson);

  it("matches all 96/96 (2^5 * 3) combinations from Lean SendGate.lean exactly", () => {
    expect(leanRows).toHaveLength(96);

    const seenKeys = new Set<string>();
    for (const row of leanRows) {
      const key = JSON.stringify([
        row.delegationValid,
        row.actionClass,
        row.sessionTainted,
        row.allRecipientsAllowlisted,
        row.withinRateLimit,
        row.approvalForDigestValid,
      ]);
      expect(seenKeys.has(key)).toBe(false);
      seenKeys.add(key);

      const actual = authorize({
        delegationValid: row.delegationValid,
        actionClass: row.actionClass,
        sessionTainted: row.sessionTainted,
        allRecipientsAllowlisted: row.allRecipientsAllowlisted,
        withinRateLimit: row.withinRateLimit,
        approvalForDigestValid: row.approvalForDigestValid,
      });
      expect(actual).toBe(row.decision);
    }

    expect(seenKeys.size).toBe(96);
  });

  it("tainted_nonallowlisted_needs_approval: tainted non-allowlisted unapproved send is never allowed", () => {
    const actions: readonly ActionClass[] = ["send", "admin", "release_attachment"];
    for (const delegationValid of [false, true]) {
      for (const withinRateLimit of [false, true]) {
        for (const actionClass of actions) {
          const decision = authorize({
            delegationValid,
            actionClass,
            sessionTainted: true,
            allRecipientsAllowlisted: false,
            withinRateLimit,
            approvalForDigestValid: false,
          });
          expect(decision).not.toBe("allow");
          if (delegationValid && withinRateLimit && actionClass === "send") {
            expect(decision).toBe("pending_approval");
          }
        }
      }
    }
  });

  it("admin_always_needs_approval: admin actions require exact-digest approval regardless of taint or allowlist", () => {
    for (const sessionTainted of [false, true]) {
      for (const allRecipientsAllowlisted of [false, true]) {
        expect(
          authorize({
            delegationValid: true,
            actionClass: "admin",
            sessionTainted,
            allRecipientsAllowlisted,
            withinRateLimit: true,
            approvalForDigestValid: false,
          }),
        ).toBe("pending_approval");

        expect(
          authorize({
            delegationValid: true,
            actionClass: "admin",
            sessionTainted,
            allRecipientsAllowlisted,
            withinRateLimit: true,
            approvalForDigestValid: true,
          }),
        ).toBe("allow");
      }
    }
  });

  it("enforces delegation deny precedence over rate limit and rate limit deferred over allow", () => {
    // !delegationValid always returns deny, even when !withinRateLimit and approvalForDigestValid
    expect(
      authorize({
        delegationValid: false,
        actionClass: "send",
        sessionTainted: false,
        allRecipientsAllowlisted: true,
        withinRateLimit: false,
        approvalForDigestValid: true,
      }),
    ).toBe("deny");

    // !withinRateLimit always returns deferred when delegation is valid (even when untainted & allowlisted)
    expect(
      authorize({
        delegationValid: true,
        actionClass: "send",
        sessionTainted: false,
        allRecipientsAllowlisted: true,
        withinRateLimit: false,
        approvalForDigestValid: true,
      }),
    ).toBe("deferred");
  });
});
