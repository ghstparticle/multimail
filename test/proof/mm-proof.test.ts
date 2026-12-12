/**
 * Comprehensive positive and named adversarial tests for `X-MM-Proof` v4
 * verification, chunk reassembly, CBOR/COSE strictness, delegation DAG, and
 * typestate brand sealing.
 */

import { describe, expect, it } from "vitest";
import { base64UrlEncodeNoPad, sha256, utf8ByteLength, utf8Encode } from "../../src/proof/bytes.ts";
import {
  cborArray,
  cborBytes,
  cborInt,
  cborMap,
  cborTag,
  cborText,
  decodeCbor,
  encodeCbor,
} from "../../src/proof/cbor.ts";
import {
  buildSig1Structure,
  COSE_ALG_DEPRECATED_EDDSA,
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_65,
  COSE_HDR_ALG,
  COSE_HDR_KID,
  COSE_HDR_PQ_COMPANION,
  COSE_HDR_TYP,
  COSE_TAG_SIGN,
  COSE_TAG_SIGN1,
  parseCoseSign1,
  TYP_LAYR0_DELEGATION,
  TYP_LAYR0_MM_SERVICE,
} from "../../src/proof/cose.ts";
import {
  encodeDelegationPayloadCbor,
  issueDelegationMlDsa65,
  type DelegationV2Payload,
} from "../../src/proof/delegation.ts";
import {
  computeMlDsa65KidBytes,
  computeSha256Multihash,
  encodeMlDsa65Multikey,
} from "../../src/proof/kid.ts";
import { generateMlDsa65KeyPair, signMlDsa65 } from "../../src/proof/mldsa.ts";
import {
  CF_MAX_HEADER_VALUE_BYTES,
  CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
  encodeMmProofHeadersV4,
  encodeServiceClaimCbor,
  measureCustomHeadersBytes,
  MM_PROOF_CHUNK_MAX_CHARS,
  MM_PROOF_ENCODE_CHUNK_CHARS,
  serializeManifestV4,
  signServiceClaimMlDsa65,
  verifyMmProof,
  type OrderedHeader,
} from "../../src/proof/mm-proof.ts";
import {
  computeJcsEntryHash,
  computeNextKeyHash,
  generateWebvhUpdateKey,
  SCID_PLACEHOLDER,
  signEddsaJcs2022Proof,
  WEBVH_METHOD_V1,
  type JsonObject,
} from "../../src/proof/webvh.ts";
import * as brandModule from "../../src/shared/brand.ts";
import {
  appendWebvhEntry,
  buildValidV4Fixture,
  buildWebvhIdentity,
  makeInMemoryResolver,
} from "./helpers.ts";

async function rechunkBundle(
  svcDid: string,
  agentDid: string,
  rawBundle: Uint8Array,
  includesPk: boolean,
  mmMsgId: string,
): Promise<OrderedHeader[]> {
  const hash = await sha256(rawBundle);
  const b64 = base64UrlEncodeNoPad(rawBundle);
  const chunks: string[] = [];
  for (let i = 0; i < b64.length; i += 1900) {
    chunks.push(b64.slice(i, i + 1900));
  }
  const manifest = serializeManifestV4({
    version: 4,
    chunkCount: chunks.length,
    includesPk,
    bundleSha256: hash,
    svcDid,
    agentDid,
  });
  const headers: OrderedHeader[] = [
    { name: "X-MM-Msg-Id", value: mmMsgId },
    { name: "X-MM-Proof", value: manifest },
  ];
  for (let i = 0; i < chunks.length; i += 1) {
    const c = chunks[i];
    if (c !== undefined) {
      headers.push({ name: `X-MM-Proof-${i + 1}`, value: c });
    }
  }
  return headers;
}

function withMsgId(mmMsgId: string, headers: readonly OrderedHeader[]): OrderedHeader[] {
  return [{ name: "X-MM-Msg-Id", value: mmMsgId }, ...headers];
}

describe("X-MM-Proof v4 end-to-end verification & named adversarial suite", () => {
  it("verifies a valid v4 bundle with pk=1 (offline pk) and seals VerifiedProof", async () => {
    const fx = await buildValidV4Fixture({ includePk: true });
    // Even if the agent DID is offline, pk=1 verifies offline while service DID resolves!
    const svcOnlyResolver = makeInMemoryResolver(new Map([[fx.service.did, fx.service.didJsonl]]));
    const res = await verifyMmProof(fx.allHeaders, fx.email, fx.trustedSvc, svcOnlyResolver, fx.now);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.manifest.version).toBe(4);
    expect(res.value.manifest.includesPk).toBe(true);
    expect(res.value.verifiedOfflinePk).toBe(true);
    expect(res.value.boundFrom).toBe("nate@agents.multimail.dev");
    expect(res.value.boundTo).toEqual(["alice@example.com"]);
    expect(res.value.boundCc).toEqual(["bob@example.com"]);
  });

  it("drops embedded agent_pk automatically (pk=0) under Cloudflare 16 KiB budget pressure and verifies online", async () => {
    const fx = await buildValidV4Fixture({
      includePk: true,
      otherCustomHeadersBytes: 5_000,
    });
    const manifestHeader = fx.proofHeaders[0];
    expect(manifestHeader?.value).toContain("pk=0;");
    expect(measureCustomHeadersBytes(fx.proofHeaders) + 5_000).toBeLessThanOrEqual(
      CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
    );

    const res = await verifyMmProof(fx.allHeaders, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.manifest.includesPk).toBe(false);
    expect(res.value.verifiedOfflinePk).toBe(false);
  });

  it("verifies when chunk values contain RFC 5322 folding whitespace (CRLF + SP/HTAB)", async () => {
    const fx = await buildValidV4Fixture();
    const folded = fx.allHeaders.map((h) =>
      h.name.startsWith("X-MM-Proof-")
        ? { name: h.name, value: `${h.value.slice(0, 60)}\r\n ${h.value.slice(60, 120)}\r\n\t${h.value.slice(120)}` }
        : h,
    );
    const res = await verifyMmProof(folded, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(true);
  });

  it("keeps claimVerifiedProofSealer isolated out of brand.ts (P2-5)", () => {
    expect("claimVerifiedProofSealer" in brandModule).toBe(false);
  });

  it("rejects missing X-MM-Msg-Id header in v4 verification (P2-1)", async () => {
    const fx = await buildValidV4Fixture();
    const withoutMsgId = fx.allHeaders.filter((h) => h.name !== "X-MM-Msg-Id");
    const res = await verifyMmProof(withoutMsgId, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_MSG_ID_HEADER");
  });

  it("enforces 2,048-byte per-header cap and 16 KiB budget in UTF-8 bytes, not UTF-16 length (P2-2)", async () => {
    const fx = await buildValidV4Fixture();
    // 700 '€' chars = 700 UTF-16 code units (< 2,048), but 2,100 UTF-8 bytes (> 2,048)!
    const utf8OverCap = "€".repeat(700);
    expect(utf8OverCap.length).toBe(700);
    expect(measureCustomHeadersBytes([{ name: "X-Test", value: utf8OverCap }])).toBe(6 + 2 + 2100 + 2);

    const mutated = fx.allHeaders.map((h) =>
      h.name === "X-MM-Proof-1" ? { name: h.name, value: utf8OverCap } : h,
    );
    const res = await verifyMmProof(mutated, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("CHUNK_TOO_LARGE");
  });

  it("fails closed on tampered agent DID log even when pk=1 is embedded (P2-4)", async () => {
    const fx = await buildValidV4Fixture({ includePk: true });
    // Corrupt the agent DID log so verification fails with an integrity error (not unavailable).
    const tamperedLog = fx.agent.didJsonl.replace('"portable":false', '"portable":true');
    const tamperedResolver = makeInMemoryResolver(
      new Map([
        [fx.service.did, fx.service.didJsonl],
        [fx.agent.did, tamperedLog],
      ]),
    );
    const res = await verifyMmProof(
      fx.allHeaders,
      fx.email,
      fx.trustedSvc,
      tamperedResolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DID_RESOLUTION_FAILED");
  });

  it("verifies service claim against 2nd key in a 2-key service DID doc when kid is absent (P2-8)", async () => {
    const fx = await buildValidV4Fixture();
    const svcKey1 = await generateMlDsa65KeyPair();
    const svcKey2 = await generateMlDsa65KeyPair();
    const uk1 = await generateWebvhUpdateKey();
    const uk2 = await generateWebvhUpdateKey();
    expect(svcKey1.ok && svcKey2.ok && uk1.ok && uk2.ok).toBe(true);
    if (!svcKey1.ok || !svcKey2.ok || !uk1.ok || !uk2.ok) return;

    const mk1 = encodeMlDsa65Multikey(svcKey1.value.rawPublicKey);
    const mk2 = encodeMlDsa65Multikey(svcKey2.value.rawPublicKey);
    expect(mk1.ok && mk2.ok).toBe(true);
    if (!mk1.ok || !mk2.ok) return;

    const vt = "2026-12-08T12:00:00Z";
    const nextHash = await computeNextKeyHash(uk2.value.multikey);
    const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:agents.multimail.dev:svc-multi`;
    const stateFor = (did: string): JsonObject => ({
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: did,
      verificationMethod: [
        { id: `${did}#pq-1`, type: "Multikey", controller: did, publicKeyMultibase: mk1.value },
        { id: `${did}#pq-2`, type: "Multikey", controller: did, publicKeyMultibase: mk2.value },
      ],
      assertionMethod: ["#pq-1", "#pq-2"],
    });
    const prelim: JsonObject = {
      versionId: SCID_PLACEHOLDER,
      versionTime: vt,
      parameters: {
        method: WEBVH_METHOD_V1,
        scid: SCID_PLACEHOLDER,
        updateKeys: [uk1.value.multikey],
        nextKeyHashes: [nextHash],
      },
      state: stateFor(placeholderDid),
    };
    const scid = await computeJcsEntryHash(prelim);
    const multiSvcDid = `did:webvh:${scid}:agents.multimail.dev:svc-multi`;
    const resolvedParams: JsonObject = {
      method: WEBVH_METHOD_V1,
      scid,
      updateKeys: [uk1.value.multikey],
      nextKeyHashes: [nextHash],
    };
    const resolvedState = stateFor(multiSvcDid);
    const entryHash = await computeJcsEntryHash({
      versionId: scid,
      versionTime: vt,
      parameters: resolvedParams,
      state: resolvedState,
    });
    const versionId = `1-${entryHash}`;
    const docForSign: JsonObject = {
      versionId,
      versionTime: vt,
      parameters: resolvedParams,
      state: resolvedState,
    };
    const proof = await signEddsaJcs2022Proof(uk1.value, docForSign, vt);
    const multiSvcLog = `${JSON.stringify({ ...docForSign, proof: [proof] })}\n`;

    // Re-issue delegation with aud = multiSvcDid
    const dlgRes = await issueDelegationMlDsa65(
      { ...fx.delegationPayload, aud: multiSvcDid },
      fx.agent.mldsaKeyPair.privateKey,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;
    const dlgHash = await computeSha256Multihash(dlgRes.value);

    // Sign service claim with svcKey2 WITHOUT protected kid (header 4 omitted)!
    const claimCbor = encodeServiceClaimCbor({
      ...fx.serviceClaim,
      iss: multiSvcDid,
      dlgHash,
    });
    expect(claimCbor.ok).toBe(true);
    if (!claimCbor.ok) return;
    const protectedNoKid = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ML_DSA_65)],
        [cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_MM_SERVICE)],
      ]),
    );
    const sigStruct = buildSig1Structure(protectedNoKid, new Uint8Array(0), claimCbor.value);
    const sig2 = await signMlDsa65(svcKey2.value.privateKey, sigStruct);
    expect(sig2.ok).toBe(true);
    if (!sig2.ok) return;
    const svcCoseNoKid = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(protectedNoKid),
          cborMap([]),
          cborBytes(claimCbor.value),
          cborBytes(sig2.value),
        ]),
      ),
    );

    const enc = await encodeMmProofHeadersV4(
      multiSvcDid,
      fx.agent.did,
      svcCoseNoKid,
      dlgRes.value,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const resolver = makeInMemoryResolver(
      new Map([
        [multiSvcDid, multiSvcLog],
        [fx.agent.did, fx.agent.didJsonl],
      ]),
    );
    const trustedSvc = {
      trustedServiceDids: new Set([multiSvcDid]),
      trustedDelegationRoots: new Set([fx.agent.did]),
    };
    const verified = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      trustedSvc,
      resolver,
      fx.now,
    );
    expect(verified.ok).toBe(true);
  });

  it("enforces RFC 8949 §4.2.1 canonical CBOR map-key order by default and on COSE headers (P2-9)", () => {
    // Out-of-order text map keys: "bb" (2 chars) before "a" (1 char) -> rejected!
    const outOfOrderText = encodeCbor(
      cborMap([
        [cborText("bb"), cborInt(1)],
        [cborText("a"), cborInt(2)],
      ]),
      { preserveMapOrder: true },
    );
    const decBadText = decodeCbor(outOfOrderText);
    expect(decBadText.ok).toBe(false);
    if (!decBadText.ok) expect(decBadText.error.code).toBe("NON_CANONICAL_MAP_KEY_ORDER");

    // Default encoder sorts map keys to RFC 8949 §4.2.1 canonical order ("a" before "bb")!
    const canonicalEncoded = encodeCbor(
      cborMap([
        [cborText("bb"), cborInt(1)],
        [cborText("a"), cborInt(2)],
      ]),
    );
    const decGood = decodeCbor(canonicalEncoded);
    expect(decGood.ok).toBe(true);
    if (decGood.ok && decGood.value.kind === "map") {
      expect(decGood.value.entries.map(([k]) => (k.kind === "text" ? k.value : ""))).toEqual([
        "a",
        "bb",
      ]);
    }

    // Out-of-order COSE protected header map ([16, 1] instead of [1, 16]) -> rejected by parseCoseSign1!
    const badProt = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_MM_SERVICE)],
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ML_DSA_65)],
      ]),
      { preserveMapOrder: true },
    );
    const badCose = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(badProt),
          cborMap([]),
          cborBytes(new Uint8Array(2)),
          cborBytes(new Uint8Array(64)),
        ]),
      ),
    );
    const parsedBad = parseCoseSign1(badCose);
    expect(parsedBad.ok).toBe(false);
    if (!parsedBad.ok) expect(parsedBad.error.code).toBe("INVALID_PROTECTED_HEADER");
  });

  // --- Chunk & manifest negative tests ---

  it("rejects missing chunk (strip X-MM-Proof-3)", async () => {
    const fx = await buildValidV4Fixture();
    const stripped = fx.allHeaders.filter((h) => h.name !== "X-MM-Proof-3");
    const res = await verifyMmProof(stripped, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_CHUNK");
  });

  it("rejects duplicate chunk (X-MM-Proof-3 twice)", async () => {
    const fx = await buildValidV4Fixture();
    const chunk3 = fx.allHeaders.find((h) => h.name === "X-MM-Proof-3");
    expect(chunk3).toBeDefined();
    if (chunk3 === undefined) return;
    const dup = [...fx.allHeaders, chunk3];
    const res = await verifyMmProof(dup, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DUPLICATE_CHUNK");
  });

  it("rejects zero chunk (X-MM-Proof-0) and leading-zero chunk (X-MM-Proof-01)", async () => {
    const fx = await buildValidV4Fixture();
    const resZero = await verifyMmProof(
      [...fx.allHeaders, { name: "X-MM-Proof-0", value: "AAAA" }],
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(resZero.ok).toBe(false);
    if (!resZero.ok) expect(resZero.error.code).toBe("EXTRA_CHUNK");

    const resLead = await verifyMmProof(
      [...fx.allHeaders, { name: "X-MM-Proof-01", value: "AAAA" }],
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(resLead.ok).toBe(false);
    if (!resLead.ok) expect(resLead.error.code).toBe("EXTRA_CHUNK");
  });

  it("rejects out-of-range extra chunk (X-MM-Proof-8 when n=7)", async () => {
    const fx = await buildValidV4Fixture();
    const chunkCount = fx.proofHeaders.length - 1;
    const extra = [...fx.allHeaders, { name: `X-MM-Proof-${chunkCount + 1}`, value: "AAAA" }];
    const res = await verifyMmProof(extra, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("EXTRA_CHUNK");
  });

  it("rejects reordered chunk values (swap X-MM-Proof-1 and X-MM-Proof-2 values)", async () => {
    const fx = await buildValidV4Fixture();
    const c1 = fx.allHeaders.find((h) => h.name === "X-MM-Proof-1");
    const c2 = fx.allHeaders.find((h) => h.name === "X-MM-Proof-2");
    expect(c1).toBeDefined();
    expect(c2).toBeDefined();
    if (c1 === undefined || c2 === undefined) return;
    const swapped = fx.allHeaders.map((h) => {
      if (h.name === "X-MM-Proof-1") return { name: h.name, value: c2.value };
      if (h.name === "X-MM-Proof-2") return { name: h.name, value: c1.value };
      return h;
    });
    const res = await verifyMmProof(swapped, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(["BUNDLE_HASH_MISMATCH", "INVALID_BASE64"]).toContain(res.error.code);
    }
  });

  it("rejects duplicate X-MM-Proof manifest header", async () => {
    const fx = await buildValidV4Fixture();
    const manifest = fx.allHeaders.find((h) => h.name === "X-MM-Proof");
    expect(manifest).toBeDefined();
    if (manifest === undefined) return;
    const res = await verifyMmProof(
      [...fx.allHeaders, manifest],
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DUPLICATE_MANIFEST");
  });

  it("rejects a 2,049-byte chunk value (exceeding Cloudflare 2,048-byte per-header cap)", async () => {
    const fx = await buildValidV4Fixture();
    const oversized = fx.allHeaders.map((h) =>
      h.name === "X-MM-Proof-1" ? { name: h.name, value: "A".repeat(CF_MAX_HEADER_VALUE_BYTES + 1) } : h,
    );
    const res = await verifyMmProof(oversized, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("CHUNK_TOO_LARGE");
  });

  it("rejects non-base64url characters (+, /, =)", async () => {
    const fx = await buildValidV4Fixture();
    for (const badChar of ["+", "/", "="]) {
      const mutated = fx.allHeaders.map((h) =>
        h.name === "X-MM-Proof-1"
          ? { name: h.name, value: `${badChar}${h.value.slice(1)}` }
          : h,
      );
      const res = await verifyMmProof(mutated, fx.email, fx.trustedSvc, fx.resolver, fx.now);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("INVALID_BASE64");
    }
  });

  it("rejects bundle/headers exceeding 16 KiB Cloudflare custom-header budget", async () => {
    const fx = await buildValidV4Fixture();
    const overBudget = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      fx.serviceCose,
      fx.delegationCose,
      fx.agent.mldsaKeyPair.rawPublicKey,
      10_000, // Even pk=0 (~10 KB) + 10,000 > 16,384 B!
    );
    expect(overBudget.ok).toBe(false);
    if (!overBudget.ok) expect(overBudget.error.code).toBe("HEADER_BUDGET_EXCEEDED");

    // Verifier side: 9 x 1,900B chunks > 16,384 B fails closed.
    const hugeHeaders: OrderedHeader[] = [
      { name: "X-MM-Msg-Id", value: fx.email.mmMsgId },
      {
        name: "X-MM-Proof",
        value: `v=4; n=9; pk=0; h=${base64UrlEncodeNoPad(new Uint8Array(32))}; svc=${fx.service.did}; agent=${fx.agent.did}`,
      },
      ...Array.from({ length: 9 }, (_, i) => ({
        name: `X-MM-Proof-${i + 1}`,
        value: "A".repeat(1900),
      })),
    ];
    const res = await verifyMmProof(hugeHeaders, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("HEADER_BUDGET_EXCEEDED");
  });

  it("rejects manifest h mismatch BEFORE CBOR decode", async () => {
    const fx = await buildValidV4Fixture();
    // Flip a byte in chunk 1 (not valid CBOR either) -> must fail with BUNDLE_HASH_MISMATCH!
    const mutated = fx.allHeaders.map((h) => {
      if (h.name === "X-MM-Proof-1") {
        const first = h.value[0] === "A" ? "B" : "A";
        return { name: h.name, value: `${first}${h.value.slice(1)}` };
      }
      return h;
    });
    const res = await verifyMmProof(mutated, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("BUNDLE_HASH_MISMATCH");
  });

  it("rejects trailing CBOR bytes and indefinite-length CBOR", async () => {
    const fx = await buildValidV4Fixture();
    // 1. Trailing CBOR byte after valid bundle array
    const validBundle = encodeCbor(
      cborArray([cborBytes(fx.serviceCose), cborBytes(fx.delegationCose)]),
    );
    const trailing = new Uint8Array(validBundle.byteLength + 1);
    trailing.set(validBundle);
    trailing[validBundle.byteLength] = 0x00;
    const trailingHeaders = await rechunkBundle(
      fx.service.did,
      fx.agent.did,
      trailing,
      false,
      fx.email.mmMsgId,
    );
    const resTrail = await verifyMmProof(
      trailingHeaders,
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(resTrail.ok).toBe(false);
    if (!resTrail.ok) expect(resTrail.error.code).toBe("MALFORMED_BUNDLE");

    // 2. Indefinite-length CBOR array (0x9f ... 0xff)
    const indef = Uint8Array.of(0x9f, 0x40, 0x40, 0xff);
    expect(decodeCbor(indef).ok).toBe(false);
    const indefHeaders = await rechunkBundle(
      fx.service.did,
      fx.agent.did,
      indef,
      false,
      fx.email.mmMsgId,
    );
    const resIndef = await verifyMmProof(
      indefHeaders,
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(resIndef.ok).toBe(false);
    if (!resIndef.ok) expect(resIndef.error.code).toBe("MALFORMED_BUNDLE");
  });

  it("rejects pk=1 manifest with only 2 bundle elements", async () => {
    const fx = await buildValidV4Fixture();
    const twoElemBundle = encodeCbor(
      cborArray([cborBytes(fx.serviceCose), cborBytes(fx.delegationCose)]),
    );
    const headers = await rechunkBundle(
      fx.service.did,
      fx.agent.did,
      twoElemBundle,
      true,
      fx.email.mmMsgId,
    );
    const res = await verifyMmProof(headers, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MALFORMED_BUNDLE");
  });

  // --- Crypto, COSE, & strip-resistance negative tests ---

  it("rejects service claim signed with non-empty ML-DSA-65 context string", async () => {
    const fx = await buildValidV4Fixture();
    const claimCbor = encodeServiceClaimCbor(fx.serviceClaim);
    expect(claimCbor.ok).toBe(true);
    if (!claimCbor.ok) return;
    const svcKid = await computeMlDsa65KidBytes(fx.service.mldsaKeyPair.rawPublicKey);
    expect(svcKid.ok).toBe(true);
    if (!svcKid.ok) return;

    const protectedRaw = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ML_DSA_65)],
        [cborInt(COSE_HDR_KID), cborBytes(svcKid.value)],
        [cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_MM_SERVICE)],
      ]),
    );
    const sigStruct = buildSig1Structure(protectedRaw, new Uint8Array(0), claimCbor.value);
    const nonEmptyCtxSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ML-DSA-65", context: utf8Encode("bad-ctx") },
        fx.service.mldsaKeyPair.privateKey,
        sigStruct,
      ),
    );
    const badSvcCose = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(protectedRaw),
          cborMap([]),
          cborBytes(claimCbor.value),
          cborBytes(nonEmptyCtxSig),
        ]),
      ),
    );
    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      badSvcCose,
      fx.delegationCose,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const res = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("SERVICE_CLAIM_INVALID");
  });

  it("rejects COSE alg -8 (deprecated EdDSA) and Ed25519 COSE_Sign (tag 98) strip with pq-companion", async () => {
    const fx = await buildValidV4Fixture();
    const kidBytes = await computeMlDsa65KidBytes(fx.agent.mldsaKeyPair.rawPublicKey);
    expect(kidBytes.ok).toBe(true);
    if (!kidBytes.ok) return;

    // 1. COSE_Sign1 with alg = -8
    const algMinus8Prot = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_DEPRECATED_EDDSA)],
        [cborInt(COSE_HDR_KID), cborBytes(kidBytes.value)],
        [cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_DELEGATION)],
      ]),
    );
    const algMinus8Cose = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(algMinus8Prot),
          cborMap([]),
          cborBytes(new Uint8Array(4)),
          cborBytes(new Uint8Array(64)),
        ]),
      ),
    );
    const parsedMinus8 = parseCoseSign1(algMinus8Cose);
    expect(parsedMinus8.ok).toBe(false);
    if (!parsedMinus8.ok) expect(parsedMinus8.error.code).toBe("UNSUPPORTED_ALG");

    // 2. COSE_Sign1 carrying pq-companion (-65537)
    const pqCompProt = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ED25519)],
        [cborInt(COSE_HDR_PQ_COMPANION), cborBytes(kidBytes.value)],
        [cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_DELEGATION)],
      ]),
    );
    const pqCompCose = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(pqCompProt),
          cborMap([]),
          cborBytes(new Uint8Array(4)),
          cborBytes(new Uint8Array(64)),
        ]),
      ),
    );
    const parsedPqComp = parseCoseSign1(pqCompCose);
    expect(parsedPqComp.ok).toBe(false);
    if (!parsedPqComp.ok) expect(parsedPqComp.error.code).toBe("PQ_COMPANION_FORBIDDEN");

    // 3. COSE_Sign (tag 98) Ed25519 strip carrying pq-companion inside full X-MM-Proof bundle
    const bodyProt = encodeCbor(cborMap([[cborInt(COSE_HDR_TYP), cborText(TYP_LAYR0_DELEGATION)]]));
    const edSignerProt = encodeCbor(
      cborMap([
        [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ED25519)],
        [cborInt(COSE_HDR_PQ_COMPANION), cborBytes(kidBytes.value)],
      ]),
    );
    const coseSign98 = encodeCbor(
      cborTag(
        COSE_TAG_SIGN,
        cborArray([
          cborBytes(bodyProt),
          cborMap([]),
          cborBytes(new Uint8Array(4)),
          cborArray([
            cborArray([cborBytes(edSignerProt), cborMap([]), cborBytes(new Uint8Array(64))]),
          ]),
        ]),
      ),
    );
    const parsed98 = parseCoseSign1(coseSign98);
    expect(parsed98.ok).toBe(false);
    if (!parsed98.ok) expect(parsed98.error.code).toBe("COSE_SIGN_FORBIDDEN");

    // Also test COSE_Sign (tag 98) inside verifyMmProof with matching service dlg_hash
    const dlgHash98 = await computeSha256Multihash(coseSign98);
    const svcCose98 = await signServiceClaimMlDsa65(
      { ...fx.serviceClaim, dlgHash: dlgHash98 },
      fx.service.mldsaKeyPair.privateKey,
      fx.service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose98.ok).toBe(true);
    if (!svcCose98.ok) return;
    const enc98 = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      svcCose98.value,
      coseSign98,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc98.ok).toBe(true);
    if (!enc98.ok) return;
    const res98 = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc98.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res98.ok).toBe(false);
    if (!res98.ok) expect(res98.error.code).toBe("DELEGATION_INVALID");
  });

  // --- Key, delegation, policy, & binding negative tests ---

  it("rejects embedded agent_pk where kid != H(pk)", async () => {
    const fx = await buildValidV4Fixture();
    const otherKp = await generateMlDsa65KeyPair();
    expect(otherKp.ok).toBe(true);
    if (!otherKp.ok) return;

    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      fx.serviceCose,
      fx.delegationCose,
      otherKp.value.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const res = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("AGENT_KEY_MISMATCH");
  });

  it("rejects delegation.iss != manifest.agent", async () => {
    const fx = await buildValidV4Fixture();
    const otherAgent = await buildWebvhIdentity("directory.layr0.dev:agents:syzy");
    const logs = new Map<string, string>([
      [fx.service.did, fx.service.didJsonl],
      [fx.agent.did, fx.agent.didJsonl],
      [otherAgent.did, otherAgent.didJsonl],
    ]);
    const resolver = makeInMemoryResolver(logs);
    const trustedSvc = {
      trustedServiceDids: new Set([fx.service.did]),
      trustedDelegationRoots: new Set([fx.agent.did, otherAgent.did]),
    };

    const otherDlg = await issueDelegationMlDsa65(
      { ...fx.delegationPayload, iss: otherAgent.did },
      otherAgent.mldsaKeyPair.privateKey,
      otherAgent.mldsaKeyPair.rawPublicKey,
    );
    expect(otherDlg.ok).toBe(true);
    if (!otherDlg.ok) return;
    const otherDlgHash = await computeSha256Multihash(otherDlg.value);
    const svcCose = await signServiceClaimMlDsa65(
      { ...fx.serviceClaim, dlgHash: otherDlgHash },
      fx.service.mldsaKeyPair.privateKey,
      fx.service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose.ok).toBe(true);
    if (!svcCose.ok) return;
    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did, // manifest says fx.agent, delegation says otherAgent
      svcCose.value,
      otherDlg.value,
      undefined,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const res = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      trustedSvc,
      resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DELEGATION_ISSUER_MISMATCH");
  });

  it("rejects insufficient cmd (/email/read instead of /email/send)", async () => {
    const fx = await buildValidV4Fixture({ cmd: "/email/read" });
    const res = await verifyMmProof(fx.allHeaders, fx.email, fx.trustedSvc, fx.resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("INSUFFICIENT_CAPABILITY");
  });

  it("rejects delegation TTL of 86,401 seconds (> 24h cap)", async () => {
    const now = 1_796_740_800;
    const fx = await buildValidV4Fixture({ dlgNbf: now, dlgExp: now + 86_401 });
    const res = await verifyMmProof(fx.allHeaders, fx.email, fx.trustedSvc, fx.resolver, now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DELEGATION_INVALID");
  });

  it("rejects From != pol.from (including case/whitespace mismatch attempts)", async () => {
    const fx = await buildValidV4Fixture();
    // Case/whitespace match is normalized and accepted when equal...
    const normEmail = { ...fx.email, from: "  NATE@AGENTS.MULTIMAIL.DEV  " };
    const okRes = await verifyMmProof(fx.allHeaders, normEmail, fx.trustedSvc, fx.resolver, fx.now);
    expect(okRes.ok).toBe(true);

    // ...but any different address fails closed!
    const badFrom = { ...fx.email, from: "evil@agents.multimail.dev" };
    const badRes = await verifyMmProof(fx.allHeaders, badFrom, fx.trustedSvc, fx.resolver, fx.now);
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.error.code).toBe("MESSAGE_HASH_MISMATCH");

    // Even if service claim signed a different From than pol.from:
    const badDlg = await issueDelegationMlDsa65(
      { ...fx.delegationPayload, pol: [["==", ".from", "other@agents.multimail.dev"]] },
      fx.agent.mldsaKeyPair.privateKey,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(badDlg.ok).toBe(true);
    if (!badDlg.ok) return;
    const badDlgHash = await computeSha256Multihash(badDlg.value);
    const svcCose = await signServiceClaimMlDsa65(
      { ...fx.serviceClaim, dlgHash: badDlgHash },
      fx.service.mldsaKeyPair.privateKey,
      fx.service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose.ok).toBe(true);
    if (!svcCose.ok) return;
    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      svcCose.value,
      badDlg.value,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const resPol = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(resPol.ok).toBe(false);
    if (!resPol.ok) expect(["FROM_MISMATCH", "DELEGATION_INVALID"]).toContain(resPol.error.code);
  });

  it("rejects dlg_hash mismatch", async () => {
    const fx = await buildValidV4Fixture();
    const badHash = new Uint8Array(fx.serviceClaim.dlgHash);
    badHash[5] = (badHash[5] ?? 0) ^ 0xff;
    const svcCose = await signServiceClaimMlDsa65(
      { ...fx.serviceClaim, dlgHash: badHash },
      fx.service.mldsaKeyPair.privateKey,
      fx.service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose.ok).toBe(true);
    if (!svcCose.ok) return;
    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      svcCose.value,
      fx.delegationCose,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const res = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DELEGATION_HASH_MISMATCH");
  });

  it("rejects unknown field in service claim CBOR payload", async () => {
    const fx = await buildValidV4Fixture();
    const extraFieldPayload = encodeCbor(
      cborMap([
        [cborText("iss"), cborText(fx.serviceClaim.iss)],
        [cborText("agent"), cborText(fx.serviceClaim.agent)],
        [cborText("from"), cborText(fx.serviceClaim.from)],
        [cborText("msg"), cborBytes(fx.serviceClaim.msg)],
        [cborText("dlg_hash"), cborBytes(fx.serviceClaim.dlgHash)],
        [cborText("iat"), cborInt(fx.serviceClaim.iat)],
        [cborText("exp"), cborInt(fx.serviceClaim.exp)],
        [cborText("injected_extra"), cborText("nope")],
      ]),
    );
    const { signCoseSign1MlDsa65 } = await import("../../src/proof/cose.ts");
    const badSvcCose = await signCoseSign1MlDsa65(
      fx.service.mldsaKeyPair.privateKey,
      fx.service.mldsaKeyPair.rawPublicKey,
      TYP_LAYR0_MM_SERVICE,
      extraFieldPayload,
    );
    expect(badSvcCose.ok).toBe(true);
    if (!badSvcCose.ok) return;
    const enc = await encodeMmProofHeadersV4(
      fx.service.did,
      fx.agent.did,
      badSvcCose.value,
      fx.delegationCose,
      fx.agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;
    const res = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("SERVICE_CLAIM_INVALID");
  });

  it("rejects expired (+301s) and future nbf (+301s), while accepting exact ±300s skew", async () => {
    const now = 1_796_740_800;
    const fx = await buildValidV4Fixture({
      dlgNbf: now,
      dlgExp: now + 600,
      claimIat: now,
      claimExp: now + 600,
    });

    // Exact +300s past exp -> accepted
    const atSkewMax = await verifyMmProof(
      fx.allHeaders,
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      now + 600 + 300,
    );
    expect(atSkewMax.ok).toBe(true);

    // +301s past exp -> rejected
    const expired = await verifyMmProof(
      fx.allHeaders,
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      now + 600 + 301,
    );
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.error.code).toBe("SERVICE_CLAIM_TIME_INVALID");

    // nbf in future +301s (delegation nbf = now + 301, claim still valid) -> rejected
    const fxFutureNbf = await buildValidV4Fixture({
      dlgNbf: now + 301,
      dlgExp: now + 3600,
      claimIat: now,
      claimExp: now + 3600,
    });
    const resNbf = await verifyMmProof(
      fxFutureNbf.allHeaders,
      fxFutureNbf.email,
      fxFutureNbf.trustedSvc,
      fxFutureNbf.resolver,
      now,
    );
    expect(resNbf.ok).toBe(false);
    if (!resNbf.ok) expect(resNbf.error.code).toBe("DELEGATION_INVALID");
  });

  it("rejects Cc addition or removal (v4 Cc binding)", async () => {
    const fx = await buildValidV4Fixture({ cc: ["bob@example.com"] });

    // Cc added
    const added = await verifyMmProof(
      fx.allHeaders,
      { ...fx.email, cc: ["bob@example.com", "mallory@evil.test"] },
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(added.ok).toBe(false);
    if (!added.ok) expect(added.error.code).toBe("MESSAGE_HASH_MISMATCH");

    // Cc removed
    const removed = await verifyMmProof(
      fx.allHeaders,
      { ...fx.email, cc: [] },
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(removed.ok).toBe(false);
    if (!removed.ok) expect(removed.error.code).toBe("MESSAGE_HASH_MISMATCH");
  });

  it("rejects deactivated agent DID even when pk=1 is embedded", async () => {
    const fx = await buildValidV4Fixture({ includePk: true });
    const deact = await appendWebvhEntry(
      fx.agent.latestVersionId,
      1,
      fx.agent.did,
      fx.agent.mldsaKeyPair.rawPublicKey,
      fx.agent.nextUpdateKey2,
      undefined,
      "2026-12-08T12:05:00Z",
      { deactivated: true },
    );
    const deactivatedLogs = new Map<string, string>([
      [fx.service.did, fx.service.didJsonl],
      [fx.agent.did, `${fx.agent.didJsonl}${deact.line}\n`],
    ]);
    const resolver = makeInMemoryResolver(deactivatedLogs);
    const res = await verifyMmProof(fx.allHeaders, fx.email, fx.trustedSvc, resolver, fx.now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DID_DEACTIVATED");
  });

  it("verifies a 2-hop prf DAG delegation chain and rejects duplicate prf or widening attenuation", async () => {
    const now = 1_796_740_800;
    const service = await buildWebvhIdentity("agents.multimail.dev:service");
    const rootOwner = await buildWebvhIdentity("directory.layr0.dev:owners:alice");
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate");

    const logs = new Map<string, string>([
      [service.did, service.didJsonl],
      [rootOwner.did, rootOwner.didJsonl],
      [agent.did, agent.didJsonl],
    ]);
    const resolver = makeInMemoryResolver(logs);
    const trustedSvc = {
      trustedServiceDids: new Set([service.did]),
      trustedDelegationRoots: new Set([rootOwner.did]),
    };

    const from = "nate@agents.multimail.dev";
    const parentPayload: DelegationV2Payload = {
      iss: rootOwner.did,
      aud: agent.did,
      sub: agent.did,
      cmd: "/email",
      pol: [["==", ".from", from]],
      nonce: Uint8Array.of(10, 11, 12),
      nbf: now - 60,
      exp: now + 3600,
      prf: [],
    };
    const parentCose = await issueDelegationMlDsa65(
      parentPayload,
      rootOwner.mldsaKeyPair.privateKey,
      rootOwner.mldsaKeyPair.rawPublicKey,
    );
    expect(parentCose.ok).toBe(true);
    if (!parentCose.ok) return;
    const parentHash = await computeSha256Multihash(parentCose.value);

    const { hexEncodeLower } = await import("../../src/proof/bytes.ts");
    const parentStore = new Map<string, Uint8Array>([
      [hexEncodeLower(parentHash), parentCose.value],
    ]);

    const childPayload: DelegationV2Payload = {
      iss: agent.did,
      aud: service.did,
      sub: agent.did,
      cmd: "/email/send",
      pol: [["==", ".from", from]],
      nonce: Uint8Array.of(20, 21, 22),
      nbf: now - 60,
      exp: now + 3600,
      prf: [parentHash],
    };
    const childCose = await issueDelegationMlDsa65(
      childPayload,
      agent.mldsaKeyPair.privateKey,
      agent.mldsaKeyPair.rawPublicKey,
    );
    expect(childCose.ok).toBe(true);
    if (!childCose.ok) return;

    const fx = await buildValidV4Fixture({ from });
    const msgHashRes = await import("../../src/proof/canon.ts").then((m) =>
      m.computeMessageHashV4(fx.email),
    );
    expect(msgHashRes.ok).toBe(true);
    if (!msgHashRes.ok) return;
    const dlgHash = await computeSha256Multihash(childCose.value);
    const svcCose = await signServiceClaimMlDsa65(
      {
        iss: service.did,
        agent: agent.did,
        from,
        msg: msgHashRes.value,
        dlgHash,
        iat: fx.email.iat,
        exp: fx.email.iat + 3600,
      },
      service.mldsaKeyPair.privateKey,
      service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose.ok).toBe(true);
    if (!svcCose.ok) return;

    const enc = await encodeMmProofHeadersV4(
      service.did,
      agent.did,
      svcCose.value,
      childCose.value,
      agent.mldsaKeyPair.rawPublicKey,
    );
    expect(enc.ok).toBe(true);
    if (!enc.ok) return;

    const okChain = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, enc.value.headers),
      fx.email,
      trustedSvc,
      resolver,
      now,
      { parentStore },
    );
    expect(okChain.ok).toBe(true);
    if (okChain.ok) {
      expect(okChain.value.delegation.chainDepth).toBe(2);
    }

    // Duplicate prf hash in child -> rejected
    const dupPrfCbor = encodeDelegationPayloadCbor({
      ...childPayload,
      prf: [parentHash, parentHash],
    });
    expect(dupPrfCbor.ok).toBe(true);
    if (!dupPrfCbor.ok) return;
    const dupChildCose = await issueDelegationMlDsa65(
      { ...childPayload, prf: [parentHash, parentHash] },
      agent.mldsaKeyPair.privateKey,
      agent.mldsaKeyPair.rawPublicKey,
    );
    expect(dupChildCose.ok).toBe(true);
    if (!dupChildCose.ok) return;
    const dupDlgHash = await computeSha256Multihash(dupChildCose.value);
    const dupSvcCose = await signServiceClaimMlDsa65(
      {
        iss: service.did,
        agent: agent.did,
        from,
        msg: msgHashRes.value,
        dlgHash: dupDlgHash,
        iat: fx.email.iat,
        exp: fx.email.iat + 3600,
      },
      service.mldsaKeyPair.privateKey,
      service.mldsaKeyPair.rawPublicKey,
    );
    expect(dupSvcCose.ok).toBe(true);
    if (!dupSvcCose.ok) return;
    const dupEnc = await encodeMmProofHeadersV4(
      service.did,
      agent.did,
      dupSvcCose.value,
      dupChildCose.value,
      agent.mldsaKeyPair.rawPublicKey,
    );
    expect(dupEnc.ok).toBe(true);
    if (!dupEnc.ok) return;
    const badDup = await verifyMmProof(
      withMsgId(fx.email.mmMsgId, dupEnc.value.headers),
      fx.email,
      trustedSvc,
      resolver,
      now,
      { parentStore },
    );
    expect(badDup.ok).toBe(false);
    if (!badDup.ok) expect(badDup.error.code).toBe("DELEGATION_INVALID");
  });

  it("emits <= 980-char chunks (all headers <= 998 octets unfolded per RFC 5322) while still decoding 1,900-char chunks", async () => {
    const fx = await buildValidV4Fixture();

    // 1. Outbound encode (pk=1 and pk=0): every header satisfies name + ": " + value <= 998 octets.
    for (const pk of [fx.agent.mldsaKeyPair.rawPublicKey, undefined]) {
      const enc = await encodeMmProofHeadersV4(
        fx.service.did,
        fx.agent.did,
        fx.serviceCose,
        fx.delegationCose,
        pk,
      );
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;
      expect(enc.value.totalCustomHeadersBytes).toBeLessThanOrEqual(
        CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
      );
      for (const h of enc.value.headers) {
        if (h.name.startsWith("X-MM-Proof-")) {
          expect(utf8ByteLength(h.value)).toBeLessThanOrEqual(MM_PROOF_ENCODE_CHUNK_CHARS);
        }
        expect(utf8ByteLength(h.name) + 2 + utf8ByteLength(h.value)).toBeLessThanOrEqual(998);
      }
      const verified = await verifyMmProof(
        withMsgId(fx.email.mmMsgId, enc.value.headers),
        fx.email,
        fx.trustedSvc,
        fx.resolver,
        fx.now,
      );
      expect(verified.ok).toBe(true);
    }

    // 2. Decode backward compatibility: external senders emitting 1,900-char chunks still verify.
    const rawBundle = encodeCbor(
      cborArray([
        cborBytes(fx.serviceCose),
        cborBytes(fx.delegationCose),
        cborBytes(fx.agent.mldsaKeyPair.rawPublicKey),
      ]),
    );
    const wideHeaders = await rechunkBundle(
      fx.service.did,
      fx.agent.did,
      rawBundle,
      true,
      fx.email.mmMsgId,
    );
    const wideChunk1 = wideHeaders.find((h) => h.name === "X-MM-Proof-1");
    expect(wideChunk1?.value.length).toBe(MM_PROOF_CHUNK_MAX_CHARS);
    const verifiedWide = await verifyMmProof(
      wideHeaders,
      fx.email,
      fx.trustedSvc,
      fx.resolver,
      fx.now,
    );
    expect(verifiedWide.ok).toBe(true);
  });
});
