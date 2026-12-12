/**
 * `fast-check` property-based tests mirroring the Lean 4 theorems in
 * `lean/MultiMailV2/{Canon,Chunks}.lean`:
 * - Injectivity of `buildCanonicalMessagePreimageV4` (`canon_fields_injective`)
 * - `To` and `Cc` multiset order invariance (`canon_to_order_invariant`, `canon_cc_order_invariant`)
 * - Chunk reassembly round-trip & single-mutation rejection (`reassemble_accept_iff_exact`)
 * - RFC 2047 subject CRLF/NUL injection rejection
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  base64UrlEncodeNoPad,
  constantTimeEqual,
  sha256,
  utf8Encode,
} from "../../src/proof/bytes.ts";
import {
  buildCanonicalMessagePreimageV4,
  compareUtf8Lex,
  computeMessageHashV4,
  decodeSubject,
  trimSpHtab,
  type EmailMessageHeadersV4,
} from "../../src/proof/canon.ts";
import {
  MM_PROOF_CHUNK_MAX_CHARS,
  reassembleMmProofChunks,
  serializeManifestV4,
  type OrderedHeader,
} from "../../src/proof/mm-proof.ts";

const safeFieldChar = fc.constantFrom(
  ..."abcdefghijklmnopqrstuvwxyz0123456789.-_@+/:! ".split(""),
);
const nonEmptyToken = fc
  .array(
    fc.constantFrom(..."abcdefghijklmnopqrstuvwxyz0123456789.-_".split("")),
    { minLength: 1, maxLength: 16 },
  )
  .map((arr) => arr.join(""));

const addrArb = fc
  .tuple(nonEmptyToken, nonEmptyToken, fc.constantFrom("com", "dev", "org", "net"))
  .map(([local, dom, tld]) => `${local}@${dom}.${tld}`);

const subjectArb = fc
  .array(safeFieldChar, { minLength: 0, maxLength: 40 })
  .map((arr) => arr.join(""))
  // Avoid accidental RFC 2047 token syntax in random plain subjects
  .filter((s) => !s.includes("=?") && !s.includes("?="));

const emailHeadersArb: fc.Arbitrary<EmailMessageHeadersV4> = fc
  .record({
    mmMsgId: fc.tuple(nonEmptyToken, nonEmptyToken).map(([u, d]) => `${u}@${d}.dev`),
    from: addrArb,
    to: fc.array(addrArb, { minLength: 1, maxLength: 5 }),
    cc: fc.array(addrArb, { minLength: 0, maxLength: 5 }),
    subject: subjectArb,
    iat: fc.integer({ min: 0, max: 2_000_000_000 }),
    bodySha256: fc.uint8Array({ minLength: 32, maxLength: 32 }),
  });

function normalizedTuple(e: EmailMessageHeadersV4) {
  return {
    mmMsgId: trimSpHtab(e.mmMsgId),
    from: trimSpHtab(e.from).toLowerCase(),
    to: [...e.to].map((x) => trimSpHtab(x).toLowerCase()).sort(compareUtf8Lex),
    cc: [...e.cc].map((x) => trimSpHtab(x).toLowerCase()).sort(compareUtf8Lex),
    subject: trimSpHtab(e.subject),
    iat: e.iat,
    bodySha256: Array.from(e.bodySha256),
  };
}

describe("property tests: canonicalization, chunks, and RFC 2047 subject safety", () => {
  it("canon_fields_injective: equal canonical preimage implies equal normalized fields", () => {
    fc.assert(
      fc.property(emailHeadersArb, emailHeadersArb, (a, b) => {
        const pa = buildCanonicalMessagePreimageV4(a);
        const pb = buildCanonicalMessagePreimageV4(b);
        expect(pa.ok).toBe(true);
        expect(pb.ok).toBe(true);
        if (!pa.ok || !pb.ok) return;
        if (pa.value === pb.value) {
          expect(normalizedTuple(a)).toEqual(normalizedTuple(b));
        } else {
          expect(normalizedTuple(a)).not.toEqual(normalizedTuple(b));
        }
      }),
      { numRuns: 200 },
    );
  });

  it("canon_to_order_invariant & canon_cc_order_invariant: shuffling To and Cc preserves msg hash", async () => {
    await fc.assert(
      fc.asyncProperty(emailHeadersArb, async (email) => {
        const reversed: EmailMessageHeadersV4 = {
          ...email,
          to: [...email.to].reverse(),
          cc: [...email.cc].reverse(),
        };
        const h1 = await computeMessageHashV4(email);
        const h2 = await computeMessageHashV4(reversed);
        expect(h1.ok && h2.ok).toBe(true);
        if (!h1.ok || !h2.ok) return;
        expect(constantTimeEqual(h1.value, h2.value)).toBe(true);
      }),
      { numRuns: 100 },
    );
  });

  it("reassemble_accept_iff_exact: chunk round-trip succeeds and any single mutation rejects", async () => {
    const svcDid = "did:webvh:QmSvc:agents.multimail.dev";
    const agentDid = "did:webvh:QmAgent:directory.layr0.dev";

    await fc.assert(
      fc.asyncProperty(
        fc.uint8Array({ minLength: 1, maxLength: 6000 }),
        fc.integer({ min: 0, max: 3 }),
        async (bundle, mutationKind) => {
          const hash = await sha256(bundle);
          const b64 = base64UrlEncodeNoPad(bundle);
          const chunks: string[] = [];
          for (let i = 0; i < b64.length; i += MM_PROOF_CHUNK_MAX_CHARS) {
            chunks.push(b64.slice(i, i + MM_PROOF_CHUNK_MAX_CHARS));
          }
          const manifestVal = serializeManifestV4({
            version: 4,
            chunkCount: chunks.length,
            includesPk: false,
            bundleSha256: hash,
            svcDid,
            agentDid,
          });
          const headers: OrderedHeader[] = [
            { name: "X-MM-Proof", value: manifestVal },
            ...chunks.map((c, idx) => ({ name: `X-MM-Proof-${idx + 1}`, value: c })),
          ];

          // Exact set round-trips byte-for-byte
          const okRes = await reassembleMmProofChunks(headers);
          expect(okRes.ok).toBe(true);
          if (!okRes.ok) return;
          expect(constantTimeEqual(okRes.value.rawBundle, bundle)).toBe(true);

          // Single mutation MUST reject:
          let mutated: OrderedHeader[];
          if (mutationKind === 0) {
            // Drop last chunk
            mutated = headers.slice(0, -1);
          } else if (mutationKind === 1) {
            // Duplicate chunk 1
            const c1 = headers[1];
            mutated = c1 !== undefined ? [...headers, c1] : headers;
          } else if (mutationKind === 2) {
            // Add extra chunk n+1
            mutated = [...headers, { name: `X-MM-Proof-${chunks.length + 1}`, value: "AA" }];
          } else {
            // Flip first character in chunk 1
            mutated = headers.map((h) => {
              if (h.name === "X-MM-Proof-1") {
                const flipped = h.value[0] === "A" ? "B" : "A";
                return { name: h.name, value: `${flipped}${h.value.slice(1)}` };
              }
              return h;
            });
          }

          const badRes = await reassembleMmProofChunks(mutated);
          expect(badRes.ok).toBe(false);
        },
      ),
      { numRuns: 80 },
    );
  });

  it("RFC 2047 subject decoder rejects any B-encoded or Q-encoded word decoding to CR, LF, or NUL", () => {
    const badCharArb = fc.constantFrom("\r", "\n", "\0");
    fc.assert(
      fc.property(
        fc.string({ maxLength: 10 }).filter((s) => !/[\r\n\0]/.test(s)),
        badCharArb,
        fc.string({ maxLength: 10 }).filter((s) => !/[\r\n\0]/.test(s)),
        (prefix, badChar, suffix) => {
          const payload = `${prefix}${badChar}${suffix}`;
          const bytes = utf8Encode(payload);
          let bin = "";
          for (const b of bytes) bin += String.fromCharCode(b);
          const bEncoded = `=?utf-8?B?${btoa(bin)}?=`;
          expect(decodeSubject(bEncoded).ok).toBe(false);

          const hexByte = badChar.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0");
          const qEncoded = `=?utf-8?Q?pre=${hexByte}post?=`;
          expect(decodeSubject(qEncoded).ok).toBe(false);
        },
      ),
      { numRuns: 100 },
    );
  });
});
