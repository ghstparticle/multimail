/**
 * `fast-check` property & fuzz tests for PR2 RFC 5322/2047/MIME parsers and
 * `UntrustedEmailEnvelope` invariants.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  checkProvenanceTierBiconditional,
  type UntrustedEmailEnvelope,
} from "../../src/ingress/envelope.ts";
import { computeTier } from "../../src/ingress/tier.ts";
import {
  parseHeaderBlock,
  serializeHeaderBlock,
  unfoldHeaderValue,
} from "../../src/mime/headers.ts";
import {
  MAX_MIME_DEPTH,
  MAX_MIME_LEAF_PARTS,
  parseMimeTree,
} from "../../src/mime/tree.ts";
import { decodeSubject } from "../../src/proof/canon.ts";
import type { OrderedHeader } from "../../src/proof/mm-proof.ts";
import {
  parseAddrSpec,
  parseMailboxAddr,
  parseSafeFilename,
  sanitizeFilename,
} from "../../src/shared/brand.ts";

const headerNameArb = fc
  .stringMatching(/^[A-Za-z][A-Za-z0-9-]{1,18}$/)
  .map((s) => `X-Prop-${s}`);

const headerValueArb = fc
  .stringMatching(/^[A-Za-z0-9 .,_/+:@;=-]{1,80}$/)
  .map((s) => s.trim())
  .filter((s) => s.length > 0);

describe("PR2 fast-check property & fuzz tests", () => {
  it("header parse/serialize round-trip preserves exact header names, values, and order", () => {
    fc.assert(
      fc.property(
        fc.array(fc.record({ name: headerNameArb, value: headerValueArb }), {
          minLength: 1,
          maxLength: 20,
        }),
        (headers: readonly OrderedHeader[]) => {
          const serialized = serializeHeaderBlock(headers);
          const parsed = parseHeaderBlock(serialized);
          expect(parsed.ok).toBe(true);
          if (parsed.ok) {
            expect(parsed.value.headers).toEqual(headers);
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("unfoldHeaderValue is strictly idempotent on arbitrary strings", () => {
    const foldPieceArb = fc.oneof(
      fc.constant("\r\n "),
      fc.constant("\r\n\t"),
      fc.constant("\r\n"),
      fc.constant("\r"),
      fc.constant("\n"),
      fc.string({ maxLength: 16 }),
    );
    fc.assert(
      fc.property(fc.array(foldPieceArb, { maxLength: 12 }), (pieces) => {
        const raw = pieces.join("");
        const once = unfoldHeaderValue(raw);
        const twice = unfoldHeaderValue(once);
        expect(twice).toBe(once);
      }),
      { numRuns: 300 },
    );
  });

  it("RFC 2047 decodeSubject never returns CR, LF, or NUL for any accepted input", () => {
    const encodedWordArb = fc.oneof(
      fc.string({ maxLength: 60 }),
      fc
        .uint8Array({ minLength: 0, maxLength: 24 })
        .map((bytes) => `=?UTF-8?B?${btoa(String.fromCharCode(...bytes))}?=`),
      fc
        .stringMatching(/^[A-Za-z0-9_=]{0,24}$/)
        .map((s) => `=?UTF-8?Q?${s}?=`),
    );

    fc.assert(
      fc.property(fc.array(encodedWordArb, { minLength: 1, maxLength: 5 }), (parts) => {
        const raw = parts.join(" ");
        const res = decodeSubject(raw);
        if (res.ok) {
          expect(res.value).not.toMatch(/[\r\n\0]/);
        }
      }),
      { numRuns: 400 },
    );
  });

  it("bounded MIME parser terminates cleanly within depth/part/decode bounds on arbitrary bytes", async () => {
    const ctArb = fc.oneof(
      fc.constant("text/plain; charset=utf-8"),
      fc.constant("text/html; charset=utf-8"),
      fc.constant('multipart/mixed; boundary="fuzzb1"'),
      fc.constant("application/octet-stream"),
      fc.constant("message/rfc822"),
    );

    await fc.assert(
      fc.asyncProperty(
        ctArb,
        fc.uint8Array({ minLength: 0, maxLength: 2048 }),
        async (ct, body) => {
          const res = await parseMimeTree(
            [{ name: "Content-Type", value: ct }],
            body,
            Math.max(body.byteLength, 128),
          );
          if (res.ok) {
            expect(res.value.maxObservedDepth).toBeLessThanOrEqual(MAX_MIME_DEPTH);
            expect(res.value.leaves.length).toBeLessThanOrEqual(MAX_MIME_LEAF_PARTS);
            expect(res.value.totalDecodedBytes).toBeLessThanOrEqual(
              Math.max(body.byteLength, 128) * 4,
            );
          }
        },
      ),
      { numRuns: 500 },
    );
  });

  it("sanitizeFilename always produces a valid SafeFilename on arbitrary untrusted strings", () => {
    fc.assert(
      fc.property(fc.option(fc.string({ maxLength: 400 }), { nil: undefined }), (raw) => {
        const safe = sanitizeFilename(raw);
        expect(parseSafeFilename(safe).ok).toBe(true);
        expect(safe.length).toBeGreaterThanOrEqual(1);
        expect(safe.length).toBeLessThanOrEqual(255);
        expect(safe).not.toContain("/");
        expect(safe).not.toContain("\\");
        expect(safe).not.toContain("..");
      }),
      { numRuns: 400 },
    );
  });

  it("provenance and trust_tier biconditional holds across all computeTier outcomes", () => {
    const rcptRes = parseMailboxAddr("bob@agents.multimail.dev");
    const addrRes = parseAddrSpec("bob@agents.multimail.dev");
    if (!rcptRes.ok || !addrRes.ok) throw new Error("setup failed");
    const rcptTo = rcptRes.value;
    const rcptAddr = addrRes.value;

    fc.assert(
      fc.property(
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        (proofPresent, proofValid, isReplay, rcptInBound, withinExp, cfDmarcPass) => {
          const res = computeTier({
            proofPresent,
            proofValid,
            proofExpired: false,
            isReplay,
            nowUnixSecs: withinExp ? 1_000 : 2_000,
            proofExpUnixSecs: 1_100,
            rcptTo,
            boundRecipients: rcptInBound ? [rcptAddr] : [],
            cfFirstAr: cfDmarcPass
              ? {
                  authserv_id: "mx.cloudflare.net",
                  signal_class: "classical",
                  spf: null,
                  dkim: [],
                  dmarc: {
                    result: "pass",
                    from_domain: "example.com",
                    aligned_with_from: true,
                    signal_class: "classical",
                  },
                }
              : "unavailable",
          });

          const provenance: UntrustedEmailEnvelope["provenance"] =
            res.tier === "verified_agent_mldsa65"
              ? "verified_agent_mldsa65"
              : "untrusted_external";
          expect(checkProvenanceTierBiconditional(provenance, res.tier)).toBe(true);
        },
      ),
      { numRuns: 200 },
    );
  });
});
