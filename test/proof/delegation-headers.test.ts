/**
 * Real-`workerd` tests for `src/proof/delegation-headers.ts`:
 * - Compact CBOR round-trip for 1-hop & multi-hop `X-MM-Delegation*` and `X-MM-Approval*`
 * - Strict `<= 980`-char physical line cap (RFC 5322 §2.1.1 without folding)
 * - Exact Cloudflare 16 KiB budget fit alongside `X-MM-Proof` v4 (`pk=0`)
 * - Fail-closed manifest/chunk/hash/CBOR/parent-bound adversarial checks
 * - Canonical `email:send` action digest (`email-send-action-v1`) invariance & sensitivity
 */

import { describe, expect, it } from "vitest";
import { base64UrlEncodeNoPad } from "../../src/proof/bytes.ts";
import {
  computeEmailSendActionDigestV1,
  decodeOwnerApprovalHeadersV1,
  decodeOwnerDelegationHeadersV1,
  EMAIL_SEND_ACTION_KIND_V1,
  encodeOwnerApprovalHeadersV1,
  encodeOwnerDelegationHeadersV1,
  hasAnyOwnerApprovalHeader,
  hasAnyOwnerDelegationHeader,
  MAX_OWNER_HEADER_LINE_CHARS,
} from "../../src/proof/delegation-headers.ts";
import {
  APPROVAL_V1_VERSION,
  computeDelegationDigestV1,
  DELEGATION_V1_VERSION,
  signApprovalV1,
  signDelegationV1,
  type DelegationRecordV1,
} from "../../src/proof/delegation-v1.ts";
import {
  CF_MAX_HEADER_VALUE_BYTES,
  CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
  encodeMmProofHeadersV4,
  measureCustomHeadersBytes,
  type OrderedHeader,
} from "../../src/proof/mm-proof.ts";
import { buildValidV4Fixture, buildWebvhIdentity } from "./helpers.ts";

describe("layr0-delegation-v1 & layr0-approval-v1 Email Wire Header Codec (workerd)", () => {
  const now = 1_796_740_800;

  it("round-trips 1-hop delegation and fits inside Cloudflare 16 KiB budget with X-MM-Proof pk=0 and <= 980-char physical lines", async () => {
    const owner = await buildWebvhIdentity("owner.example.com");
    const agent = await buildWebvhIdentity("agents.example.com:bot1");
    const v4 = await buildValidV4Fixture();

    const dlgRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9VW",
        issuer: owner.did,
        subject: agent.did,
        scopes: [
          {
            capability: "email:send:bot1@agents.multimail.dev",
            requires_approval: false,
            max_per_hour: 30,
            max_per_day: 200,
          },
        ],
        not_before: now - 60,
        expires_at: now + 3600,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    const encoded = await encodeOwnerDelegationHeadersV1(dlgRes.value);
    expect(encoded.ok).toBe(true);
    if (!encoded.ok) return;

    expect(hasAnyOwnerDelegationHeader(encoded.value.headers)).toBe(true);
    expect(hasAnyOwnerApprovalHeader(encoded.value.headers)).toBe(false);

    // Every emitted line strictly <= 980 chars (well within 998-octet RFC 5322 cap) and <= 2048 B value.
    for (const h of encoded.value.headers) {
      expect(h.name.length + 2 + h.value.length).toBeLessThanOrEqual(MAX_OWNER_HEADER_LINE_CHARS);
      expect(h.value.length).toBeLessThanOrEqual(CF_MAX_HEADER_VALUE_BYTES);
    }

    // Verify exact Cloudflare 16,384 B custom header budget alongside X-MM-Msg-Id + X-MM-Proof (auto pk=0).
    const otherHeaders: OrderedHeader[] = [
      { name: "X-MM-Msg-Id", value: v4.email.mmMsgId },
      ...encoded.value.headers,
    ];
    const otherBytes = measureCustomHeadersBytes(otherHeaders);
    const proofEncoded = await encodeMmProofHeadersV4(
      v4.service.did,
      v4.agent.did,
      v4.serviceCose,
      v4.delegationCose,
      v4.agent.mldsaKeyPair.rawPublicKey,
      otherBytes,
    );
    expect(proofEncoded.ok).toBe(true);
    if (!proofEncoded.ok) return;
    expect(proofEncoded.value.includesPk).toBe(false);
    expect(proofEncoded.value.totalCustomHeadersBytes).toBeLessThanOrEqual(
      CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
    );

    // Lossless decode round-trip.
    const decoded = await decodeOwnerDelegationHeadersV1([
      ...proofEncoded.value.headers,
      ...encoded.value.headers,
    ]);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.value.leaf).toEqual(dlgRes.value);
    expect(decoded.value.parents).toEqual([]);
  });

  it("round-trips multi-hop delegation (depth 3) and owner approval with RFC 5322 folded WSP", async () => {
    const owner = await buildWebvhIdentity("owner.example.com");
    const mid = await buildWebvhIdentity("mid.example.com");
    const leafAgent = await buildWebvhIdentity("leaf.example.com");

    const rootRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9V1",
        issuer: owner.did,
        subject: mid.did,
        scopes: [{ capability: "email:send:*", requires_approval: false }],
        not_before: now - 60,
        expires_at: now + 7200,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(rootRes.ok).toBe(true);
    if (!rootRes.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootRes.value);

    const leafRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9V2",
        issuer: mid.did,
        subject: leafAgent.did,
        scopes: [{ capability: "email:send:bot@agents.multimail.dev", requires_approval: true }],
        not_before: now - 30,
        expires_at: now + 3600,
        prf: rootDigest,
      },
      mid.mldsaKeyPair.privateKey,
    );
    expect(leafRes.ok).toBe(true);
    if (!leafRes.ok) return;
    const leafDigest = await computeDelegationDigestV1(leafRes.value);

    const actionDigestRes = await computeEmailSendActionDigestV1({
      from: "bot@agents.multimail.dev",
      to: ["b@example.com", "a@example.com"],
      cc: ["c@example.com"],
      subject: "Quarterly Report",
      bodySha256Hex: "a".repeat(64),
    });
    expect(actionDigestRes.ok).toBe(true);
    if (!actionDigestRes.ok) return;

    const appRes = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX7Y8A1B2C3D4E5F6G7H8JK",
        owner_did: owner.did,
        agent_did: leafAgent.did,
        delegation_digest: leafDigest,
        action_kind: EMAIL_SEND_ACTION_KIND_V1,
        action_digest: actionDigestRes.value,
        issued_at: now - 10,
        expires_at: now + 600,
        nonce: "nonce_0123456789abcdef",
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(appRes.ok).toBe(true);
    if (!appRes.ok) return;

    const encDlg = await encodeOwnerDelegationHeadersV1(leafRes.value, [rootRes.value]);
    expect(encDlg.ok).toBe(true);
    if (!encDlg.ok) return;
    const encApp = await encodeOwnerApprovalHeadersV1(appRes.value);
    expect(encApp.ok).toBe(true);
    if (!encApp.ok) return;

    for (const h of [...encDlg.value.headers, ...encApp.value.headers]) {
      expect(h.name.length + 2 + h.value.length).toBeLessThanOrEqual(MAX_OWNER_HEADER_LINE_CHARS);
    }

    // Fold a chunk header with RFC 5322 CRLF+SP and verify lossless unfolding.
    const foldedAppHeaders = encApp.value.headers.map((h) =>
      h.name === "X-MM-Approval-1"
        ? { name: h.name, value: `${h.value.slice(0, 60)}\r\n ${h.value.slice(60)}` }
        : h,
    );

    const decDlg = await decodeOwnerDelegationHeadersV1(encDlg.value.headers);
    expect(decDlg.ok).toBe(true);
    if (!decDlg.ok) return;
    expect(decDlg.value.leaf).toEqual(leafRes.value);
    expect(decDlg.value.parents).toEqual([rootRes.value]);

    const decApp = await decodeOwnerApprovalHeadersV1(foldedAppHeaders);
    expect(decApp.ok).toBe(true);
    if (!decApp.ok) return;
    expect(decApp.value.approval).toEqual(appRes.value);
  });

  it("rejects tampered hashes, missing/duplicate/extra chunks, bad versions, bare LF, and >16 parents fail-closed", async () => {
    const owner = await buildWebvhIdentity("owner-neg.example.com");
    const agent = await buildWebvhIdentity("agent-neg.example.com");
    const dlgRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9V3",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "email:send:bot@agents.multimail.dev", requires_approval: false }],
        not_before: now - 60,
        expires_at: now + 3600,
      },
      owner.mldsaKeyPair.privateKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    const enc = await encodeOwnerDelegationHeadersV1(dlgRes.value);
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    // 1. Missing chunk
    const stripped = enc.value.headers.filter((h) => h.name !== "X-MM-Delegation-2");
    const missingRes = await decodeOwnerDelegationHeadersV1(stripped);
    expect(missingRes.ok).toBe(false);
    if (!missingRes.ok) expect(missingRes.error.code).toBe("MISSING_CHUNK");

    // 2. Duplicate chunk
    const dupChunk = enc.value.headers[1];
    expect(dupChunk).toBeDefined();
    if (dupChunk !== undefined) {
      const dupRes = await decodeOwnerDelegationHeadersV1([...enc.value.headers, dupChunk]);
      expect(dupRes.ok).toBe(false);
      if (!dupRes.ok) expect(dupRes.error.code).toBe("DUPLICATE_CHUNK");
    }

    // 3. Extra out-of-range chunk
    const extraRes = await decodeOwnerDelegationHeadersV1([
      ...enc.value.headers,
      { name: "X-MM-Delegation-99", value: "AAAA" },
    ]);
    expect(extraRes.ok).toBe(false);
    if (!extraRes.ok) expect(extraRes.error.code).toBe("EXTRA_CHUNK");

    // 4. Leading-zero chunk index
    const leadingZeroRes = await decodeOwnerDelegationHeadersV1([
      ...enc.value.headers,
      { name: "X-MM-Delegation-01", value: "AAAA" },
    ]);
    expect(leadingZeroRes.ok).toBe(false);
    if (!leadingZeroRes.ok) expect(leadingZeroRes.error.code).toBe("EXTRA_CHUNK");

    // 5. Duplicate manifest
    const manifestHeader = enc.value.headers[0];
    expect(manifestHeader).toBeDefined();
    if (manifestHeader !== undefined) {
      const dupManRes = await decodeOwnerDelegationHeadersV1([
        ...enc.value.headers,
        manifestHeader,
      ]);
      expect(dupManRes.ok).toBe(false);
      if (!dupManRes.ok) expect(dupManRes.error.code).toBe("DUPLICATE_MANIFEST");
    }

    // 6. Unsupported version v=2
    const badVerHeaders = enc.value.headers.map((h) =>
      h.name === "X-MM-Delegation" ? { name: h.name, value: h.value.replace("v=1;", "v=2;") } : h,
    );
    const badVerRes = await decodeOwnerDelegationHeadersV1(badVerHeaders);
    expect(badVerRes.ok).toBe(false);
    if (!badVerRes.ok) expect(badVerRes.error.code).toBe("UNSUPPORTED_VERSION");

    // 7. Unknown manifest key
    const unknownKeyHeaders = enc.value.headers.map((h) =>
      h.name === "X-MM-Delegation" ? { name: h.name, value: `${h.value}; evil=1` } : h,
    );
    const unknownKeyRes = await decodeOwnerDelegationHeadersV1(unknownKeyHeaders);
    expect(unknownKeyRes.ok).toBe(false);
    if (!unknownKeyRes.ok) expect(unknownKeyRes.error.code).toBe("MALFORMED_MANIFEST");

    // 8. Tampered chunk byte -> BUNDLE_HASH_MISMATCH before CBOR decode
    const tamperedHeaders = enc.value.headers.map((h) => {
      if (h.name !== "X-MM-Delegation-1") return h;
      const flipped = h.value.startsWith("A") ? `B${h.value.slice(1)}` : `A${h.value.slice(1)}`;
      return { name: h.name, value: flipped };
    });
    const tamperedRes = await decodeOwnerDelegationHeadersV1(tamperedHeaders);
    expect(tamperedRes.ok).toBe(false);
    if (!tamperedRes.ok) expect(tamperedRes.error.code).toBe("BUNDLE_HASH_MISMATCH");

    // 9. Bare LF inside chunk value rejected
    const bareLfHeaders = enc.value.headers.map((h) =>
      h.name === "X-MM-Delegation-1"
        ? { name: h.name, value: `${h.value.slice(0, 20)}\n${h.value.slice(20)}` }
        : h,
    );
    const bareLfRes = await decodeOwnerDelegationHeadersV1(bareLfHeaders);
    expect(bareLfRes.ok).toBe(false);
    if (!bareLfRes.ok) expect(bareLfRes.error.code).toBe("INVALID_BASE64");

    // 10. > 16 parents rejected on encode
    const tooManyParents: DelegationRecordV1[] = Array.from({ length: 17 }, () => dlgRes.value);
    const tooManyRes = await encodeOwnerDelegationHeadersV1(dlgRes.value, tooManyParents);
    expect(tooManyRes.ok).toBe(false);
    if (!tooManyRes.ok) expect(tooManyRes.error.code).toBe("TOO_MANY_PARENT_PROOFS");

    // 11. Oversized chunk header (> 2048 B) rejected
    const oversizedHeaders: OrderedHeader[] = [
      {
        name: "X-MM-Approval",
        value: `v=1; n=1; h=${base64UrlEncodeNoPad(new Uint8Array(32))}`,
      },
      { name: "X-MM-Approval-1", value: "A".repeat(CF_MAX_HEADER_VALUE_BYTES + 1) },
    ];
    const oversizedRes = await decodeOwnerApprovalHeadersV1(oversizedHeaders);
    expect(oversizedRes.ok).toBe(false);
    if (!oversizedRes.ok) expect(oversizedRes.error.code).toBe("CHUNK_TOO_LARGE");
  });

  it("computeEmailSendActionDigestV1 is To/Cc order-invariant, case-normalized, and tamper-sensitive", async () => {
    const bodyHex = "b".repeat(64);
    const d1 = await computeEmailSendActionDigestV1({
      from: "Bot@Agents.MultiMail.Dev",
      to: ["z@example.com", "a@example.com"],
      cc: ["cc2@example.com", "cc1@example.com"],
      subject: "Invoice #42",
      bodySha256Hex: bodyHex,
    });
    const d2 = await computeEmailSendActionDigestV1({
      from: "bot@agents.multimail.dev",
      to: ["A@EXAMPLE.COM", "z@example.com"],
      cc: ["cc1@example.com", "CC2@Example.Com"],
      subject: "Invoice #42",
      bodySha256Hex: bodyHex,
    });
    const dTamperedRcpt = await computeEmailSendActionDigestV1({
      from: "bot@agents.multimail.dev",
      to: ["evil@attacker.example", "a@example.com"],
      cc: ["cc1@example.com", "cc2@example.com"],
      subject: "Invoice #42",
      bodySha256Hex: bodyHex,
    });
    const dTamperedBody = await computeEmailSendActionDigestV1({
      from: "bot@agents.multimail.dev",
      to: ["a@example.com", "z@example.com"],
      cc: ["cc1@example.com", "cc2@example.com"],
      subject: "Invoice #42",
      bodySha256Hex: "c".repeat(64),
    });

    expect(d1.ok && d2.ok && dTamperedRcpt.ok && dTamperedBody.ok).toBe(true);
    if (!d1.ok || !d2.ok || !dTamperedRcpt.ok || !dTamperedBody.ok) return;

    expect(d1.value).toBe(d2.value);
    expect(d1.value).not.toBe(dTamperedRcpt.value);
    expect(d1.value).not.toBe(dTamperedBody.value);
  });
});
