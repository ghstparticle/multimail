/**
 * Security & formal-model parity tests for:
 * - `src/ingress/auth-results.ts` (RFC 8601 index-0-only parser)
 * - `src/ingress/tier.ts` (1-to-1 mirror of `lean/MultiMailV2/Tier.lean`)
 * - `src/ingress/stream.ts` (capped raw stream reader aborting lying `rawSize`)
 */

import { describe, expect, it } from "vitest";
import {
  parseFirstAuthenticationResults,
  type CfAuthResults,
} from "../../src/ingress/auth-results.ts";
import { readCappedRawStream } from "../../src/ingress/stream.ts";
import { computeTier } from "../../src/ingress/tier.ts";
import type { OrderedHeader } from "../../src/proof/mm-proof.ts";
import { parseAddrSpec, parseMailboxAddr } from "../../src/shared/brand.ts";

function mustAddr(raw: string) {
  const r = parseAddrSpec(raw);
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

function mustMailbox(raw: string) {
  const r = parseMailboxAddr(raw);
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

const PASSING_CF_AR: CfAuthResults = {
  authserv_id: "mx.cloudflare.net",
  signal_class: "classical",
  spf: { result: "pass", domain: "example.com", signal_class: "classical" },
  dkim: [
    {
      result: "pass",
      domain: "example.com",
      selector: "s1",
      algorithm: "rsa-sha256",
      signal_class: "classical",
    },
  ],
  dmarc: {
    result: "pass",
    from_domain: "example.com",
    aligned_with_from: true,
    signal_class: "classical",
  },
};

const FAILING_CF_AR: CfAuthResults = {
  authserv_id: "mx.cloudflare.net",
  signal_class: "classical",
  spf: { result: "fail", domain: "evil.test", signal_class: "classical" },
  dkim: [],
  dmarc: {
    result: "fail",
    from_domain: "example.com",
    aligned_with_from: false,
    signal_class: "classical",
  },
};

describe("RFC 8601 Authentication-Results index-0-only parser (R-I4)", () => {
  it("parses CF index-0 SPF, DKIM (with d= and algorithm), and aligned DMARC labelled classical", () => {
    const from = mustAddr("alice@example.com");
    const headers: OrderedHeader[] = [
      {
        name: "Authentication-Results",
        value:
          "mx.cloudflare.net; spf=pass (domain ok) smtp.mailfrom=alice@example.com; " +
          "dkim=pass header.d=example.com header.s=sel2026 header.a=rsa-sha256; " +
          "dmarc=pass (p=REJECT) header.from=example.com",
      },
    ];
    const parsed = parseFirstAuthenticationResults(headers, from);
    expect(parsed).not.toBe("unavailable");
    if (parsed === "unavailable") return;
    expect(parsed.authserv_id).toBe("mx.cloudflare.net");
    expect(parsed.signal_class).toBe("classical");
    expect(parsed.spf?.result).toBe("pass");
    expect(parsed.spf?.signal_class).toBe("classical");
    expect(parsed.dkim).toHaveLength(1);
    expect(parsed.dkim[0]?.domain).toBe("example.com");
    expect(parsed.dkim[0]?.algorithm).toBe("rsa-sha256");
    expect(parsed.dkim[0]?.signal_class).toBe("classical");
    expect(parsed.dmarc?.result).toBe("pass");
    expect(parsed.dmarc?.aligned_with_from).toBe(true);
    expect(parsed.dmarc?.signal_class).toBe("classical");
  });

  it("later_ar_irrelevant: sender-injected second Authentication-Results header is completely ignored", () => {
    const from = mustAddr("alice@example.com");
    const rcpt = mustMailbox("bob@agents.multimail.dev");

    // Case A: CF index-0 says dmarc=fail; attacker injects second CF dmarc=pass below it.
    const headersFailThenSpoof: OrderedHeader[] = [
      {
        name: "Authentication-Results",
        value: "mx.cloudflare.net; spf=fail; dmarc=fail header.from=example.com",
      },
      {
        name: "Authentication-Results",
        value: "mx.cloudflare.net; spf=pass; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
      },
    ];
    const cfA = parseFirstAuthenticationResults(headersFailThenSpoof, from);
    expect(cfA).not.toBe("unavailable");
    if (cfA !== "unavailable") {
      expect(cfA.dmarc?.result).toBe("fail");
      expect(cfA.dmarc?.aligned_with_from).toBe(false);
    }
    const tierA = computeTier({
      proofPresent: false,
      proofValid: false,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: [],
      cfFirstAr: cfA,
    });
    expect(tierA.tier).toBe("unverified_external");
    expect(tierA.taintFlags).toContain("dmarc_fail");

    // Case B: index-0 is non-CF authserv-id; attacker injects second mx.cloudflare.net dmarc=pass below it.
    const headersOtherThenSpoof: OrderedHeader[] = [
      {
        name: "Authentication-Results",
        value: "relay.attacker.test; dmarc=pass header.from=example.com",
      },
      {
        name: "Authentication-Results",
        value: "mx.cloudflare.net; dmarc=pass header.from=example.com",
      },
    ];
    const cfB = parseFirstAuthenticationResults(headersOtherThenSpoof, from);
    expect(cfB).toBe("unavailable");
    const tierB = computeTier({
      proofPresent: false,
      proofValid: false,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: [],
      cfFirstAr: cfB,
    });
    expect(tierB.tier).toBe("unverified_external");
    expect(tierB.taintFlags).toContain("cf_auth_unavailable");
  });

  it("rejects misaligned DMARC header.from domain", () => {
    const from = mustAddr("alice@victim.example");
    const headers: OrderedHeader[] = [
      {
        name: "Authentication-Results",
        value: "mx.cloudflare.net; dmarc=pass header.from=attacker.example",
      },
    ];
    const parsed = parseFirstAuthenticationResults(headers, from);
    expect(parsed).not.toBe("unavailable");
    if (parsed !== "unavailable") {
      expect(parsed.dmarc?.aligned_with_from).toBe(false);
    }
  });
});

describe("Trust-tier classifier (mirrors lean/MultiMailV2/Tier.lean 1-to-1)", () => {
  const rcpt = mustMailbox("bob@agents.multimail.dev");
  const boundTo = [mustAddr("bob@agents.multimail.dev")];
  const otherBound = [mustAddr("carol@agents.multimail.dev")];

  it("verified_agent_requires_all: grants verified_agent_mldsa65 iff valid, non-replay, addressed, and within +300s skew", () => {
    const okTier = computeTier({
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1300,
      proofExpUnixSecs: 1000, // exactly exp + 300
      rcptTo: rcpt,
      boundRecipients: boundTo,
      cfFirstAr: PASSING_CF_AR,
    });
    expect(okTier.tier).toBe("verified_agent_mldsa65");
    expect(okTier.taintFlags).toEqual([]);

    // 1 second past +300s skew -> unverified_external + proof_expired
    const expired = computeTier({
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1301,
      proofExpUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: boundTo,
      cfFirstAr: PASSING_CF_AR,
    });
    expect(expired.tier).toBe("unverified_external");
    expect(expired.taintFlags).toContain("proof_expired");

    // RCPT outside bound To/Cc -> unverified_external + proof_valid_not_addressed
    const notAddressed = computeTier({
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      proofExpUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: otherBound,
      cfFirstAr: PASSING_CF_AR,
    });
    expect(notAddressed.tier).toBe("unverified_external");
    expect(notAddressed.taintFlags).toContain("proof_valid_not_addressed");

    // Replay -> unverified_external + proof_replay
    const replay = computeTier({
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: true,
      nowUnixSecs: 1000,
      proofExpUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: boundTo,
      cfFirstAr: PASSING_CF_AR,
    });
    expect(replay.tier).toBe("unverified_external");
    expect(replay.taintFlags).toContain("proof_replay");
  });

  it("invalid_proof_never_upgrades: present-but-invalid proof with CF DMARC pass stays unverified_external", () => {
    const res = computeTier({
      proofPresent: true,
      proofValid: false,
      proofExpired: false,
      proofInvalidReason: "BUNDLE_HASH_MISMATCH",
      isReplay: false,
      nowUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: [],
      cfFirstAr: PASSING_CF_AR,
    });
    expect(res.tier).toBe("unverified_external");
    expect(res.taintFlags).toContain("proof_invalid:BUNDLE_HASH_MISMATCH");
  });

  it("dkim_tier_requires_first_ar: grants verified_domain_dkim iff no proof present and CF first-AR DMARC passes aligned", () => {
    const pass = computeTier({
      proofPresent: false,
      proofValid: false,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: [],
      cfFirstAr: PASSING_CF_AR,
    });
    expect(pass.tier).toBe("verified_domain_dkim");
    expect(pass.taintFlags).toEqual([]);

    const unavail = computeTier({
      proofPresent: false,
      proofValid: false,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      rcptTo: rcpt,
      boundRecipients: [],
      cfFirstAr: "unavailable",
    });
    expect(unavail.tier).toBe("unverified_external");
  });

  it("dmarc_fail_never_downgrades_valid_proof: valid proof + DMARC fail stays verified_agent_mldsa65 with dmarc_fail flag", () => {
    const res = computeTier({
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: 1000,
      proofExpUnixSecs: 2000,
      rcptTo: rcpt,
      boundRecipients: boundTo,
      cfFirstAr: FAILING_CF_AR,
    });
    expect(res.tier).toBe("verified_agent_mldsa65");
    expect(res.taintFlags).toContain("dmarc_fail");
  });

  it("tier_total_unique: classifies every boolean combination into exactly one valid TrustTier", () => {
    const validTiers = new Set([
      "verified_agent_mldsa65",
      "verified_domain_dkim",
      "unverified_external",
    ]);
    for (const proofPresent of [false, true]) {
      for (const proofValid of [false, true]) {
        for (const isReplay of [false, true]) {
          for (const addressed of [false, true]) {
            for (const withinTime of [false, true]) {
              for (const cfPass of [false, true]) {
                const res = computeTier({
                  proofPresent,
                  proofValid,
                  proofExpired: false,
                  isReplay,
                  nowUnixSecs: withinTime ? 1000 : 5000,
                  proofExpUnixSecs: 1500,
                  rcptTo: rcpt,
                  boundRecipients: addressed ? boundTo : otherBound,
                  cfFirstAr: cfPass ? PASSING_CF_AR : FAILING_CF_AR,
                });
                expect(validTiers.has(res.tier)).toBe(true);
              }
            }
          }
        }
      }
    }
  });
});

describe("Capped raw stream reader (R-I1)", () => {
  it("aborts immediately when stream exceeds cap even if caller lies about rawSize", async () => {
    let chunksProduced = 0;
    let canceled = false;
    const chunk = new Uint8Array(4096).fill(0x41);
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksProduced += 1;
        controller.enqueue(chunk);
        if (chunksProduced >= 1000) {
          controller.close();
        }
      },
      cancel() {
        canceled = true;
      },
    });

    const cap = 16_384; // 16 KiB cap vs 4 MiB lying stream
    const res = await readCappedRawStream(stream, cap);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("RAW_SIZE_EXCEEDED");
    }
    expect(canceled).toBe(true);
    // Must abort immediately on the 5th chunk (20 KiB > 16 KiB), not drain all 1000 chunks!
    expect(chunksProduced).toBeLessThanOrEqual(6);
  });
});
