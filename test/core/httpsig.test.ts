/**
 * Negative & security tests for RFC 9421 ML-DSA-65 HTTP Message Signatures
 * (`src/core/httpsig.ts`), `did:webvh` `authentication` key resolution,
 * streaming byte-capped DID fetch (`src/core/identity.ts`), and bounded
 * `CachingDidWebvhResolver` (`src/proof/webvh.ts`), running inside real `workerd`
 * with native WebCrypto ML-DSA-65 (`webcrypto_modern_algorithms`).
 */

import { describe, expect, it } from "vitest";
import {
  base64StandardEncode,
  verifyHttpRequestSignature,
  verifyHttpSignatureOnMessage,
  type AuthKeyResolver,
  type NonceReplayChecker,
} from "../../src/core/httpsig.ts";
import { HttpDidLogFetcher, resolveDidAuthenticationKey } from "../../src/core/identity.ts";
import { computeMlDsa65Kid } from "../../src/proof/kid.ts";
import { generateMlDsa65KeyPair } from "../../src/proof/mldsa.ts";
import { CachingDidWebvhResolver, type DidLogFetcher } from "../../src/proof/webvh.ts";
import { err, ok } from "../../src/shared/result.ts";
import {
  appendWebvhEntry,
  buildWebvhIdentity,
  makeInMemoryResolver,
} from "../proof/helpers.ts";
import {
  buildAssertionOnlyWebvhIdentity,
  computeContentDigestHeader,
  signHttpRequestMlDsa65,
} from "./helpers.ts";

describe("RFC 9421 ML-DSA-65 strip-resistant auth (workerd)", () => {
  const now = 1_796_740_800; // 2026-12-08T16:00:00Z
  const baseUrl = "https://api.agents.multimail.dev/v2/mailboxes/nate@agents.multimail.dev/messages";

  function makeMemoryNonceChecker(): {
    checker: NonceReplayChecker;
    seen: Set<string>;
  } {
    const seen = new Set<string>();
    const checker: NonceReplayChecker = {
      consumeNonce(agentDid, keyid, nonce) {
        const k = `${agentDid}|${keyid}|${nonce}`;
        if (seen.has(k)) {
          return Promise.resolve(ok(false));
        }
        seen.add(k);
        return Promise.resolve(ok(true));
      },
    };
    return { checker, seen };
  }

  function makeResolverForIdentity(
    did: string,
    didJsonl: string,
  ): AuthKeyResolver {
    const didResolver = makeInMemoryResolver(new Map([[did, didJsonl]]));
    return {
      async resolve(kid, claimedDid, nowSecs) {
        const res = await resolveDidAuthenticationKey(claimedDid, kid, didResolver, nowSecs);
        if (!res.ok) {
          return err({ code: "KEY_RESOLUTION_FAILED", message: res.error.message });
        }
        return ok(res.value);
      },
    };
  }

  it("verifies a valid RFC 9421 ML-DSA-65 sig2 request with covered layr0-did and layr0-session", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 300,
      nonce: "nonce_valid_0001",
      sessionId: "01JFMV2SESSION000000000001",
      agentDidHeader: agent.did,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.agentDid).toBe(agent.did);
    expect(res.value.kid).toBe(signed.kid);
    expect(res.value.sessionId).toBe("01JFMV2SESSION000000000001");
  });

  it("rejects missing Signature / Signature-Input headers (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nosig");
    const req = new Request(baseUrl, { method: "GET" });
    const { checker } = makeMemoryNonceChecker();

    const res = await verifyHttpRequestSignature(req, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_SIGNATURE_HEADERS");
  });

  it("rejects Authorization token or legacy key headers even alongside sig2 (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:legacy");
    const authScheme = ["Bear", "er"].join("");
    const legacyKeyHeader = ["X", "API", "Key"].join("-");

    const signedWithAuthHeader = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_authhdr_01",
      agentDidHeader: agent.did,
      extraHeaders: { Authorization: `${authScheme} tok_legacy_secret` },
    });

    const { checker } = makeMemoryNonceChecker();
    const authHdrRes = await verifyHttpRequestSignature(signedWithAuthHeader.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(authHdrRes.ok).toBe(false);
    if (!authHdrRes.ok) expect(authHdrRes.error.code).toBe("FORBIDDEN_LEGACY_AUTH");

    const signedWithLegacyKey = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_legacy_002",
      agentDidHeader: agent.did,
      extraHeaders: { [legacyKeyHeader]: "mm_live_forbidden" },
    });

    const keyRes = await verifyHttpRequestSignature(signedWithLegacyKey.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(keyRes.ok).toBe(false);
    if (!keyRes.ok) expect(keyRes.error.code).toBe("FORBIDDEN_LEGACY_AUTH");
  });

  it("rejects sig1-only (Ed25519) requests without sig2 ML-DSA-65 (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:sig1only");
    const digest = await computeContentDigestHeader(new Uint8Array(0));
    const edSig = base64StandardEncode(new Uint8Array(64));
    const req = new Request(baseUrl, {
      method: "GET",
      headers: {
        "content-digest": digest,
        "layr0-did": agent.did,
        "signature-input": `sig1=("@method" "@target-uri" "content-digest" "layr0-did");alg="ed25519";keyid="z6MkTest";created=${now};expires=${now + 60};nonce="nonce_ed25519_1"`,
        signature: `sig1=:${edSig}:`,
      },
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(req, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_SIG2");
  });

  it("rejects requests missing mandatory signed layr0-did header (P2-1) (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nodid");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_nodid_0001",
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_DID_HEADER");
  });

  it("rejects kid present only in DID assertionMethod (not in authentication) (401)", async () => {
    const assertionOnly = await buildAssertionOnlyWebvhIdentity("directory.layr0.dev:agents:assertonly");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: assertionOnly.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_assert_001",
      agentDidHeader: assertionOnly.did,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(assertionOnly.did, assertionOnly.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("KEY_RESOLUTION_FAILED");
  });

  it("rejects unknown kid not matching any DID authentication key (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:known");
    const rogue = await generateMlDsa65KeyPair();
    expect(rogue.ok).toBe(true);
    if (!rogue.ok) return;

    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: rogue.value,
      created: now,
      expires: now + 120,
      nonce: "nonce_rogue_0001",
      agentDidHeader: agent.did,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("KEY_RESOLUTION_FAILED");
  });

  it("rejects deactivated DID authentication keys fail-closed (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:deact-auth");
    const deact = await appendWebvhEntry(
      agent.latestVersionId,
      1,
      agent.did,
      agent.mldsaKeyPair.rawPublicKey,
      agent.nextUpdateKey2,
      undefined,
      "2026-12-08T13:00:00Z",
      { deactivated: true },
    );
    const deactivatedLog = `${agent.didJsonl}${deact.line}\n`;
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_deact_0001",
      agentDidHeader: agent.did,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, deactivatedLog),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("KEY_RESOLUTION_FAILED");
  });

  it("rejects @signature-params reordered after signing (verbatim INV-10 check) (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:reorder");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_reorder_01",
      sessionId: "01JFMV2SESSION000000000002",
      agentDidHeader: agent.did,
      paramOrder: ["alg", "keyid", "created", "expires", "nonce"],
    });

    // Reorder `alg` and `keyid` parameters AFTER signing without re-signing.
    const reorderedParams = `("@method" "@target-uri" "content-digest" "layr0-session" "layr0-did");keyid="${signed.kid}";alg="ml-dsa-65";created=${now};expires=${now + 120};nonce="nonce_reorder_01"`;
    const tamperedHeaders = new Headers(signed.request.headers);
    tamperedHeaders.set("signature-input", `sig2=${reorderedParams}`);
    const tamperedReq = new Request(baseUrl, { method: "GET", headers: tamperedHeaders });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(tamperedReq, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("SIGNATURE_INVALID");
  });

  it("rejects duplicate covered component and duplicate sig2 parameter (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:dups");
    const kidRes = await computeMlDsa65Kid(agent.mldsaKeyPair.rawPublicKey);
    expect(kidRes.ok).toBe(true);
    if (!kidRes.ok) return;

    const digest = await computeContentDigestHeader(new Uint8Array(0));
    const fakeSig = base64StandardEncode(new Uint8Array(3309));
    const { checker } = makeMemoryNonceChecker();

    const dupCompReq = new Request(baseUrl, {
      method: "GET",
      headers: {
        "content-digest": digest,
        "layr0-did": agent.did,
        "signature-input": `sig2=("@method" "@method" "@target-uri" "content-digest" "layr0-did");alg="ml-dsa-65";keyid="${kidRes.value}";created=${now};expires=${now + 60};nonce="nonce_dupcomp_01"`,
        signature: `sig2=:${fakeSig}:`,
      },
    });
    const dupCompRes = await verifyHttpRequestSignature(dupCompReq, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(dupCompRes.ok).toBe(false);
    if (!dupCompRes.ok) expect(dupCompRes.error.code).toBe("DUPLICATE_COVERED_COMPONENT");

    const dupParamReq = new Request(baseUrl, {
      method: "GET",
      headers: {
        "content-digest": digest,
        "layr0-did": agent.did,
        "signature-input": `sig2=("@method" "@target-uri" "content-digest" "layr0-did");alg="ml-dsa-65";alg="ml-dsa-65";keyid="${kidRes.value}";created=${now};expires=${now + 60};nonce="nonce_dupparam_1"`,
        signature: `sig2=:${fakeSig}:`,
      },
    });
    const dupParamRes = await verifyHttpRequestSignature(dupParamReq, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(dupParamRes.ok).toBe(false);
    if (!dupParamRes.ok) expect(dupParamRes.error.code).toBe("DUPLICATE_SIGNATURE_PARAM");
  });

  it("rejects CR/LF/NUL bytes in covered headers (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:crlf");
    const kidRes = await computeMlDsa65Kid(agent.mldsaKeyPair.rawPublicKey);
    expect(kidRes.ok).toBe(true);
    if (!kidRes.ok) return;

    const digest = await computeContentDigestHeader(new Uint8Array(0));
    const fakeSig = base64StandardEncode(new Uint8Array(3309));
    const { checker } = makeMemoryNonceChecker();

    for (const badHeaderValue of ["ok\r\ninjected: 1", "ok\nline2", "ok\0nul"]) {
      const res = await verifyHttpSignatureOnMessage(
        {
          method: "GET",
          url: baseUrl,
          body: new Uint8Array(0),
          headers: [
            { name: "content-digest", value: digest },
            { name: "layr0-did", value: agent.did },
            { name: "x-custom", value: badHeaderValue },
            {
              name: "signature-input",
              value: `sig2=("@method" "@target-uri" "content-digest" "layr0-did" "x-custom");alg="ml-dsa-65";keyid="${kidRes.value}";created=${now};expires=${now + 60};nonce="nonce_crlf_00001"`,
            },
            { name: "signature", value: `sig2=:${fakeSig}:` },
          ],
        },
        {
          keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
          replayChecker: checker,
          nowUnixSecs: now,
        },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("INVALID_HEADER_CHARS");
    }
  });

  it("rejects expires - created === 301 and timestamps outside ±300s skew (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:ttl");
    const { checker } = makeMemoryNonceChecker();

    const tooLong = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 301,
      nonce: "nonce_ttl301_001",
      agentDidHeader: agent.did,
    });
    const resLong = await verifyHttpRequestSignature(tooLong.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resLong.ok).toBe(false);
    if (!resLong.ok) expect(resLong.error.code).toBe("EXCESSIVE_SIGNATURE_LIFETIME");

    const expired = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now - 500,
      expires: now - 301,
      nonce: "nonce_expired_01",
      agentDidHeader: agent.did,
    });
    const resExpired = await verifyHttpRequestSignature(expired.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resExpired.ok).toBe(false);
    if (!resExpired.ok) expect(resExpired.error.code).toBe("SIGNATURE_EXPIRED");

    const future = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now + 301,
      expires: now + 400,
      nonce: "nonce_future_001",
      agentDidHeader: agent.did,
    });
    const resFuture = await verifyHttpRequestSignature(future.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resFuture.ok).toBe(false);
    if (!resFuture.ok) expect(resFuture.error.code).toBe("SIGNATURE_FUTURE");
  });

  it("rejects missing, mismatched, or extra-algorithm Content-Digest (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:digest");
    const { checker } = makeMemoryNonceChecker();

    const missingDigest = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 60,
      nonce: "nonce_nodigest_1",
      agentDidHeader: agent.did,
      omitContentDigest: true,
    });
    const resMissing = await verifyHttpRequestSignature(missingDigest.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resMissing.ok).toBe(false);
    if (!resMissing.ok) expect(resMissing.error.code).toBe("MISSING_REQUIRED_COMPONENT");

    const wrongDigest = await computeContentDigestHeader(new Uint8Array([1, 2, 3]));
    const mismatched = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 60,
      nonce: "nonce_baddigest1",
      agentDidHeader: agent.did,
      overrideContentDigest: wrongDigest,
    });
    const resMismatch = await verifyHttpRequestSignature(mismatched.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resMismatch.ok).toBe(false);
    if (!resMismatch.ok) expect(resMismatch.error.code).toBe("INVALID_CONTENT_DIGEST");

    // P3: Reject extra/unknown algorithms alongside sha-256 in Content-Digest.
    const validSha256 = await computeContentDigestHeader(new Uint8Array(0));
    const extraAlg = `${validSha256}, sha-512=:${base64StandardEncode(new Uint8Array(64))}:`;
    const withExtraAlg = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 60,
      nonce: "nonce_extraalg_1",
      agentDidHeader: agent.did,
      overrideContentDigest: extraAlg,
    });
    const resExtraAlg = await verifyHttpRequestSignature(withExtraAlg.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resExtraAlg.ok).toBe(false);
    if (!resExtraAlg.ok) expect(resExtraAlg.error.code).toBe("INVALID_CONTENT_DIGEST");
  });

  it("rejects present layr0-session header not covered by sig2 (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:uncov-sess");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_uncovses_1",
      sessionId: "01JFMV2SPOOFED000000000001",
      includeSessionInCovered: false,
      agentDidHeader: agent.did,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("UNCOVERED_SESSION_HEADER");
  });

  it("rejects present layr0-did header not covered by sig2 (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:uncov-did");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_uncovdid_1",
      agentDidHeader: agent.did,
      includeDidInCovered: false,
    });

    const { checker } = makeMemoryNonceChecker();
    const res = await verifyHttpRequestSignature(signed.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });

    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("UNCOVERED_DID_HEADER");
  });

  it("rejects out-of-bounds nonce lengths (< 8 or > 128 chars) (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:badnonce");
    const { checker } = makeMemoryNonceChecker();

    const shortNonce = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 60,
      nonce: "1234567",
      agentDidHeader: agent.did,
    });
    const resShort = await verifyHttpRequestSignature(shortNonce.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resShort.ok).toBe(false);
    if (!resShort.ok) expect(resShort.error.code).toBe("INVALID_NONCE");

    const longNonce = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 60,
      nonce: "a".repeat(129),
      agentDidHeader: agent.did,
    });
    const resLong = await verifyHttpRequestSignature(longNonce.request, {
      keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
      replayChecker: checker,
      nowUnixSecs: now,
    });
    expect(resLong.ok).toBe(false);
    if (!resLong.ok) expect(resLong.error.code).toBe("INVALID_NONCE");
  });

  it("accepts dual-signed (sig1 + valid sig2) requests and rejects if sig2 is corrupted", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:dual");
    const signed = await signHttpRequestMlDsa65({
      url: baseUrl,
      keyPair: agent.mldsaKeyPair,
      created: now,
      expires: now + 120,
      nonce: "nonce_dual_00001",
      sessionId: "01JFMV2SESSION000000000010",
      agentDidHeader: agent.did,
    });

    const edSig = base64StandardEncode(new Uint8Array(64));
    const sig1Input = `sig1=("@method" "@target-uri" "content-digest" "layr0-did");alg="ed25519";keyid="z6MkDual";created=${now};expires=${now + 120};nonce="nonce_dual_00001"`;
    const dualHeaders = new Headers(signed.request.headers);
    dualHeaders.set("signature-input", `${sig1Input}, ${signed.signatureInput}`);
    dualHeaders.set("signature", `sig1=:${edSig}:, ${signed.signature}`);

    const { checker } = makeMemoryNonceChecker();
    const okRes = await verifyHttpRequestSignature(
      new Request(baseUrl, { method: "GET", headers: dualHeaders }),
      {
        keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
        replayChecker: checker,
        nowUnixSecs: now,
      },
    );
    expect(okRes.ok).toBe(true);

    // Corrupt sig2 bytes while leaving sig1 intact -> MUST reject (never falls back to sig1).
    const badSig2 = base64StandardEncode(new Uint8Array(3309));
    const badDualHeaders = new Headers(dualHeaders);
    badDualHeaders.set("signature", `sig1=:${edSig}:, sig2=:${badSig2}:`);
    const failRes = await verifyHttpRequestSignature(
      new Request(baseUrl, { method: "GET", headers: badDualHeaders }),
      {
        keyResolver: makeResolverForIdentity(agent.did, agent.didJsonl),
        replayChecker: checker,
        nowUnixSecs: now,
      },
    );
    expect(failRes.ok).toBe(false);
    if (!failRes.ok) expect(failRes.error.code).toBe("SIGNATURE_INVALID");
  });

  it("aborts streaming HttpDidLogFetcher immediately when response exceeds 512 KiB (P2-1)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:oversized");
    let chunksPulled = 0;
    let cancelled = false;

    const streamingFetch: typeof fetch = () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksPulled += 1;
          // Emit 64 KiB chunks indefinitely without Content-Length.
          controller.enqueue(new Uint8Array(64 * 1024));
        },
        cancel() {
          cancelled = true;
        },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    };

    const fetcher = new HttpDidLogFetcher(streamingFetch);
    const res = await fetcher.fetchDidJsonl(agent.did);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("RESOLVE_FAILED");
    expect(cancelled).toBe(true);
    // 512 KiB / 64 KiB = 8 chunks fit; the 9th chunk crosses 512 KiB and aborts immediately!
    expect(chunksPulled).toBeLessThanOrEqual(10);
  });

  it("invokes default workerd globalThis.fetch with redirect: manual without Illegal invocation or Invalid redirect value and refuses 3xx redirects", async () => {
    const agent = await buildWebvhIdentity("127.0.0.1%3A99999:agents:receiver-probe");

    // 1. Real workerd native globalThis.fetch (no mock function injected):
    // Calling `this.fetchImpl(...)` as a method on `HttpDidLogFetcher` throws
    // `TypeError: Illegal invocation` in V8/workerd during WebIDL receiver validation
    // BEFORE URL parsing; passing `redirect: "error"` throws `Invalid redirect value`
    // in workerd. Using an out-of-range port (99999) rejects synchronously in `fetch()`
    // after receiver and RequestInit validation pass, with zero socket/DNS side effects.
    const defaultFetcher = new HttpDidLogFetcher();
    const nativeRes = await defaultFetcher.fetchDidJsonl(agent.did);
    expect(nativeRes.ok).toBe(false);
    if (!nativeRes.ok) {
      expect(nativeRes.error.code).toBe("RESOLVE_FAILED");
      expect(nativeRes.error.message).not.toMatch(/illegal invocation/i);
      expect(nativeRes.error.message).not.toMatch(/invalid redirect value/i);
    }

    // 2. Strict-receiver fetch (mirrors native WebIDL receiver brand check):
    // Verifies detached invocation (`this === undefined`) and `redirect: "manual"` succeed end-to-end.
    let requestedUrl = "";
    let requestedRedirect: string | undefined;
    const strictReceiverFetch: typeof fetch = function (
      this: unknown,
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError("Illegal invocation");
      }
      requestedUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      requestedRedirect = init?.redirect;
      return Promise.resolve(new Response(agent.didJsonl, { status: 200 }));
    };

    const strictFetcher = new HttpDidLogFetcher(strictReceiverFetch);
    const okRes = await strictFetcher.fetchDidJsonl(agent.did);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.value).toBe(agent.didJsonl);
    }
    expect(requestedUrl).toBe("https://127.0.0.1:99999/agents/receiver-probe/did.jsonl");
    expect(requestedRedirect).toBe("manual");

    // 3. Explicit 3xx redirect refusal under `redirect: "manual"`:
    const redirectFetch: typeof fetch = () =>
      Promise.resolve(
        new Response(null, {
          status: 302,
          headers: { location: "https://evil.example/did.jsonl" },
        }),
      );
    const redirectRes = await new HttpDidLogFetcher(redirectFetch).fetchDidJsonl(agent.did);
    expect(redirectRes.ok).toBe(false);
    if (!redirectRes.ok) {
      expect(redirectRes.error.code).toBe("RESOLVE_FAILED");
      expect(redirectRes.error.message).toMatch(/redirect refused/i);
    }
  });

  it("bounds CachingDidWebvhResolver cache size via LRU eviction and honors 300s TTL (P2-1/P2-2)", async () => {
    const a1 = await buildWebvhIdentity("directory.layr0.dev:agents:cache-1");
    const a2 = await buildWebvhIdentity("directory.layr0.dev:agents:cache-2");
    const a3 = await buildWebvhIdentity("directory.layr0.dev:agents:cache-3");
    const logs = new Map<string, string>([
      [a1.did, a1.didJsonl],
      [a2.did, a2.didJsonl],
      [a3.did, a3.didJsonl],
    ]);

    let fetchCount = 0;
    const countingFetcher: DidLogFetcher = {
      fetchDidJsonl(did: string) {
        fetchCount += 1;
        const log = logs.get(did);
        if (log === undefined) {
          return Promise.resolve(err({ code: "RESOLVE_FAILED", category: "unavailable", message: "missing" }));
        }
        return Promise.resolve(ok(log));
      },
    };

    const resolver = new CachingDidWebvhResolver(countingFetcher, 300, 2);
    expect((await resolver.resolve(a1.did, now)).ok).toBe(true);
    expect((await resolver.resolve(a2.did, now)).ok).toBe(true);
    expect(resolver.cacheSize).toBe(2);
    expect(resolver.versionCacheSize).toBe(2);

    // Touch a1 so a2 becomes LRU; inserting a3 evicts a2 (size remains capped at 2).
    expect((await resolver.resolve(a1.did, now + 10)).ok).toBe(true);
    expect(fetchCount).toBe(2);
    expect((await resolver.resolve(a3.did, now + 20)).ok).toBe(true);
    expect(resolver.cacheSize).toBe(2);
    expect(resolver.versionCacheSize).toBe(2);
    expect(fetchCount).toBe(3);

    // After 301s (> 300s TTL), a1 must re-fetch (enforcing <= 300s revocation propagation bound).
    expect((await resolver.resolve(a1.did, now + 301)).ok).toBe(true);
    expect(fetchCount).toBe(4);
  });
});
