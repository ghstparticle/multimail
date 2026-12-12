/**
 * End-to-end `workerd` tests for the MultiMail v2 service `did:webvh` v1.0
 * bootstrap helper (`scripts/service-did-core.ts`):
 * - Freshly generated inception log passes `verifyDidWebvhLog`.
 * - Generated 32-byte `serviceMldsaSeedHex` imports identically into native
 *   `workerd` WebCrypto (`importMlDsa65KeyPairFromSeed`) and signs a valid
 *   `X-MM-Proof` v4 service claim verified by `verifyMmProof`.
 * - Pre-rotated Ed25519 `nextUpdateKey` JWK signs a valid entry #2 rotation
 *   that passes `verifyDidWebvhLog`.
 */

import { describe, expect, it } from "vitest";
import { generateServiceDidBootstrap } from "../../scripts/service-did-core.ts";
import { constantTimeEqual, utf8Encode } from "../../src/proof/bytes.ts";
import { computeMessageHashV4, computeMmBodyV1Hash } from "../../src/proof/canon.ts";
import { issueDelegationMlDsa65, type DelegationV2Payload } from "../../src/proof/delegation.ts";
import { computeMlDsa65Kid, computeSha256Multihash } from "../../src/proof/kid.ts";
import { generateMlDsa65KeyPair, importMlDsa65KeyPairFromSeed } from "../../src/proof/mldsa.ts";
import {
  encodeMmProofHeadersV4,
  signServiceClaimMlDsa65,
  verifyMmProof,
  type ServiceClaimPayload,
  type TrustedServiceSet,
} from "../../src/proof/mm-proof.ts";
import {
  generateWebvhUpdateKey,
  verifyDidWebvhLog,
  type GeneratedUpdateKey,
} from "../../src/proof/webvh.ts";
import { appendWebvhEntry, buildWebvhIdentity, makeInMemoryResolver } from "./helpers.ts";

describe("service did:webvh bootstrap helper (workerd)", () => {
  const now = 1_796_740_800; // 2026-12-08T14:40:00Z
  const inceptionTime = "2026-12-08T12:00:00Z";

  it("generates a self-verified did:webvh v1.0 inception log whose ML-DSA-65 seed signs a valid X-MM-Proof v4 service claim", async () => {
    const bootRes = await generateServiceDidBootstrap({
      host: "directory.layr0.dev",
      slug: "mmv2-service",
      versionTime: inceptionTime,
      nowUnixSecs: now,
    });
    if (!bootRes.ok) {
      throw new Error(`${bootRes.error.code}: ${bootRes.error.message}`);
    }

    const bundle = bootRes.value;
    expect(bundle.serviceDid.startsWith("did:webvh:")).toBe(true);
    expect(bundle.serviceDid.endsWith(":directory.layr0.dev:mmv2-service")).toBe(true);
    expect(bundle.logUrl).toBe("https://directory.layr0.dev/mmv2-service/did.jsonl");
    expect(bundle.serviceMldsaSeedHex).toMatch(/^[0-9a-f]{64}$/);
    expect(bundle.approvalHmacSecretHex).toMatch(/^[0-9a-f]{64}$/);

    // 1. Independently verify the generated `did.jsonl` log via `verifyDidWebvhLog`.
    const logRes = await verifyDidWebvhLog(bundle.serviceDid, bundle.didJsonl, now);
    expect(logRes.ok).toBe(true);
    if (!logRes.ok) return;
    expect(logRes.value.deactivated).toBe(false);
    expect(logRes.value.versions.length).toBe(1);
    expect(logRes.value.currentMlDsa65Keys.length).toBe(1);
    const verifiedPk = logRes.value.currentMlDsa65Keys[0];
    expect(verifiedPk).toBeDefined();
    if (verifiedPk === undefined) return;
    expect(constantTimeEqual(verifiedPk, bundle.rawMlDsa65PublicKey)).toBe(true);

    // 2. Import the generated hex seed into native `workerd` WebCrypto ML-DSA-65.
    const seedBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      seedBytes[i] = Number.parseInt(bundle.serviceMldsaSeedHex.slice(i * 2, i * 2 + 2), 16);
    }

    const nativeKpRes = await importMlDsa65KeyPairFromSeed(seedBytes);
    expect(nativeKpRes.ok).toBe(true);
    if (!nativeKpRes.ok) return;
    expect(constantTimeEqual(nativeKpRes.value.rawPublicKey, bundle.rawMlDsa65PublicKey)).toBe(
      true,
    );

    const nativeKidRes = await computeMlDsa65Kid(nativeKpRes.value.rawPublicKey);
    expect(nativeKidRes.ok).toBe(true);
    if (!nativeKidRes.ok) return;
    expect(nativeKidRes.value).toBe(bundle.kid);

    // 3. Sign a full X-MM-Proof v4 service claim with the bootstrapped service key
    //    and verify end-to-end with `verifyMmProof` resolving from the generated `did.jsonl`.
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate", inceptionTime);
    const resolver = makeInMemoryResolver(
      new Map([
        [bundle.serviceDid, bundle.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const trustedSvc: TrustedServiceSet = {
      trustedServiceDids: new Set([bundle.serviceDid]),
      trustedDelegationRoots: new Set([agent.did]),
    };

    const leaves = [
      {
        contentType: "text/plain; charset=utf-8",
        charset: "utf-8",
        content: utf8Encode("Bootstrapped service DID proof verification test.\n"),
      },
    ] as const;
    const bodyHashRes = await computeMmBodyV1Hash(leaves);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const from = "nate@agents.multimail.dev";
    const email = {
      mmMsgId: "01JFMV2BOOT000000000000001@agents.multimail.dev",
      from,
      to: ["alice@example.com"],
      cc: [],
      subject: "Service DID Bootstrap Verification",
      iat: now,
      bodySha256: bodyHashRes.value,
    };
    const msgHashRes = await computeMessageHashV4(email);
    expect(msgHashRes.ok).toBe(true);
    if (!msgHashRes.ok) return;

    const delegationPayload: DelegationV2Payload = {
      iss: agent.did,
      aud: bundle.serviceDid,
      sub: agent.did,
      cmd: "/email/send",
      pol: [["==", ".from", from]],
      nonce: Uint8Array.of(9, 8, 7, 6, 5, 4, 3, 2),
      nbf: now - 60,
      exp: now + 3600,
      prf: [],
    };
    const dlgRes = await issueDelegationMlDsa65(
      delegationPayload,
      agent.mldsaKeyPair.privateKey,
      agent.mldsaKeyPair.rawPublicKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    const dlgHash = await computeSha256Multihash(dlgRes.value);
    const serviceClaim: ServiceClaimPayload = {
      iss: bundle.serviceDid,
      agent: agent.did,
      from,
      msg: msgHashRes.value,
      dlgHash,
      iat: now,
      exp: now + 3600,
    };
    const svcCoseRes = await signServiceClaimMlDsa65(
      serviceClaim,
      nativeKpRes.value.privateKey,
      nativeKpRes.value.rawPublicKey,
    );
    expect(svcCoseRes.ok).toBe(true);
    if (!svcCoseRes.ok) return;

    const encodedRes = await encodeMmProofHeadersV4(
      bundle.serviceDid,
      agent.did,
      svcCoseRes.value,
      dlgRes.value,
      agent.mldsaKeyPair.rawPublicKey,
      0,
    );
    expect(encodedRes.ok).toBe(true);
    if (!encodedRes.ok) return;

    const allHeaders = [
      { name: "X-MM-Msg-Id", value: email.mmMsgId },
      ...encodedRes.value.headers,
    ];
    const verifiedRes = await verifyMmProof(
      allHeaders,
      email,
      trustedSvc,
      resolver,
      now,
      { requiredCmd: "/email/send" },
    );
    if (!verifiedRes.ok) {
      throw new Error(`${verifiedRes.error.code}: ${verifiedRes.error.message}`);
    }
    expect(verifiedRes.value.serviceClaim.iss).toBe(bundle.serviceDid);
    expect(verifiedRes.value.manifest.svcDid).toBe(bundle.serviceDid);
    expect(verifiedRes.value.serviceClaim.agent).toBe(agent.did);
    expect(verifiedRes.value.manifest.agentDid).toBe(agent.did);
  });

  it("exports a usable pre-rotated Ed25519 nextUpdateKey JWK for entry 2 key rotation", async () => {
    const bootRes = await generateServiceDidBootstrap({
      host: "directory.layr0.dev",
      slug: "mmv2-rotate-test",
      versionTime: inceptionTime,
      nowUnixSecs: now,
    });
    if (!bootRes.ok) {
      throw new Error(`${bootRes.error.code}: ${bootRes.error.message}`);
    }

    const bundle = bootRes.value;
    const nextRec = bundle.webvhUpdateKeyRecord.nextUpdateKey;

    const privateKey = await crypto.subtle.importKey(
      "jwk",
      nextRec.privateJwk,
      { name: "Ed25519" },
      true,
      ["sign"],
    );
    expect(typeof nextRec.privateJwk.kty).toBe("string");
    expect(typeof nextRec.privateJwk.crv).toBe("string");
    expect(typeof nextRec.privateJwk.x).toBe("string");
    if (
      typeof nextRec.privateJwk.kty !== "string" ||
      typeof nextRec.privateJwk.crv !== "string" ||
      typeof nextRec.privateJwk.x !== "string"
    ) {
      return;
    }
    const publicJwk: JsonWebKey = {
      kty: nextRec.privateJwk.kty,
      crv: nextRec.privateJwk.crv,
      x: nextRec.privateJwk.x,
    };
    const publicKey = await crypto.subtle.importKey("jwk", publicJwk, { name: "Ed25519" }, true, [
      "verify",
    ]);
    const rawPubBuf = await crypto.subtle.exportKey("raw", publicKey);
    expect(rawPubBuf instanceof ArrayBuffer).toBe(true);
    if (!(rawPubBuf instanceof ArrayBuffer)) return;

    const importedNextKey: GeneratedUpdateKey = {
      publicKey,
      privateKey,
      rawPublicKey: new Uint8Array(rawPubBuf),
      multikey: nextRec.multikey,
    };

    const rotatedPq = await generateMlDsa65KeyPair();
    const uk3 = await generateWebvhUpdateKey();
    expect(rotatedPq.ok && uk3.ok).toBe(true);
    if (!rotatedPq.ok || !uk3.ok) return;

    const entry2 = await appendWebvhEntry(
      bundle.versionId,
      1,
      bundle.serviceDid,
      rotatedPq.value.rawPublicKey,
      importedNextKey,
      uk3.value,
      "2026-12-08T13:00:00Z",
    );

    const rotatedLogRes = await verifyDidWebvhLog(
      bundle.serviceDid,
      `${bundle.didJsonl}${entry2.line}\n`,
      now,
    );
    expect(rotatedLogRes.ok).toBe(true);
    if (!rotatedLogRes.ok) return;
    expect(rotatedLogRes.value.versions.length).toBe(2);
    const activeKey = rotatedLogRes.value.currentMlDsa65Keys[0];
    expect(activeKey).toBeDefined();
    if (activeKey === undefined) return;
    expect(constantTimeEqual(activeKey, rotatedPq.value.rawPublicKey)).toBe(true);
  });

  it("rejects invalid host or slug inputs fail-closed", async () => {
    const badHost = await generateServiceDidBootstrap({
      host: "evil.example/path",
      slug: "mmv2-service",
    });
    expect(badHost.ok).toBe(false);
    if (!badHost.ok) {
      expect(badHost.error.code).toBe("INVALID_HOST");
    }

    const badSlug = await generateServiceDidBootstrap({
      host: "directory.layr0.dev",
      slug: "../escape",
    });
    expect(badSlug.ok).toBe(false);
    if (!badSlug.ok) {
      expect(badSlug.error.code).toBe("INVALID_SLUG");
    }
  });
});
