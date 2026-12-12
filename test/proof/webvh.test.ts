/**
 * Tests for strict `did:webvh` v1.0 log verification (SCID, entryHash, mandatory
 * single-use pre-rotated `nextKeyHashes`, `eddsa-jcs-2022` via WebCrypto Ed25519,
 * deactivated DID handling, and `versionId` resolver caching).
 */

import { describe, expect, it } from "vitest";
import { encodeMlDsa65Multikey } from "../../src/proof/kid.ts";
import { generateMlDsa65KeyPair } from "../../src/proof/mldsa.ts";
import {
  computeJcsEntryHash,
  computeNextKeyHash,
  generateWebvhUpdateKey,
  parseJsonNoDuplicateKeys,
  SCID_PLACEHOLDER,
  signEddsaJcs2022Proof,
  verifyDidWebvhLog,
  WEBVH_METHOD_V1,
  type JsonObject,
} from "../../src/proof/webvh.ts";
import { appendWebvhEntry, buildWebvhIdentity, makeInMemoryResolver } from "./helpers.ts";

describe("did:webvh v1.0 strict log verifier & resolver cache", () => {
  const now = 1_796_740_800; // 2026-12-08T16:00:00Z

  it("verifies a valid rotated 2-entry did:webvh log and caches by versionId", async () => {
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:nate");
    const newPq = await generateMlDsa65KeyPair();
    const uk3 = await generateWebvhUpdateKey();
    expect(newPq.ok && uk3.ok).toBe(true);
    if (!newPq.ok || !uk3.ok) return;

    const entry2 = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      newPq.value.rawPublicKey,
      id.nextUpdateKey2,
      uk3.value,
      "2026-12-08T13:00:00Z",
    );

    const fullLog = `${id.didJsonl}${entry2.line}\n`;
    const resolver = makeInMemoryResolver(new Map([[id.did, fullLog]]));
    const res = await resolver.resolve(id.did, now);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.versions.length).toBe(2);
    expect(res.value.latestVersionId).toBe(entry2.versionId);
    expect(res.value.deactivated).toBe(false);
    expect(res.value.currentMlDsa65Keys.length).toBe(1);
    expect(resolver.getCachedByVersionId(id.did, entry2.versionId)).toBeDefined();
  });

  it("rejects reused update key across entries (mandatory single-use pre-rotation)", async () => {
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:reused");
    const uk3 = await generateWebvhUpdateKey();
    expect(uk3.ok).toBe(true);
    if (!uk3.ok) return;

    // Attempt to reuse updateKey1 in entry 2
    const badEntry2 = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      id.updateKey1,
      uk3.value,
      "2026-12-08T13:00:00Z",
    );
    const res = await verifyDidWebvhLog(id.did, `${id.didJsonl}${badEntry2.line}\n`, now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("REUSED_UPDATE_KEY");
  });

  it("rejects missing nextKeyHashes on a non-deactivating entry", async () => {
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:nonext");
    const badEntry2 = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      id.nextUpdateKey2,
      undefined,
      "2026-12-08T13:00:00Z",
      { omitNextKeyHashes: true },
    );
    const res = await verifyDidWebvhLog(id.did, `${id.didJsonl}${badEntry2.line}\n`, now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MISSING_NEXT_KEY_HASHES");
  });

  it("rejects an updateKey not committed in previous nextKeyHashes", async () => {
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:uncommitted");
    const rogueKey = await generateWebvhUpdateKey();
    const uk3 = await generateWebvhUpdateKey();
    expect(rogueKey.ok && uk3.ok).toBe(true);
    if (!rogueKey.ok || !uk3.ok) return;

    const badEntry2 = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      rogueKey.value,
      uk3.value,
      "2026-12-08T13:00:00Z",
    );
    const res = await verifyDidWebvhLog(id.did, `${id.didJsonl}${badEntry2.line}\n`, now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("PREROTATION_MISMATCH");
  });

  it("exposes zero active keys for deactivated DIDs and rejects post-deactivation entries", async () => {
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:deact");
    const deact = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      id.nextUpdateKey2,
      undefined,
      "2026-12-08T13:00:00Z",
      { deactivated: true },
    );

    const res = await verifyDidWebvhLog(id.did, `${id.didJsonl}${deact.line}\n`, now);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.deactivated).toBe(true);
    expect(res.value.currentMlDsa65Keys).toEqual([]);

    // Adding an entry after deactivation MUST fail
    const uk3 = await generateWebvhUpdateKey();
    const uk4 = await generateWebvhUpdateKey();
    expect(uk3.ok && uk4.ok).toBe(true);
    if (!uk3.ok || !uk4.ok) return;
    const post = await appendWebvhEntry(
      deact.versionId,
      2,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      uk3.value,
      uk4.value,
      "2026-12-08T14:00:00Z",
    );
    const postRes = await verifyDidWebvhLog(
      id.did,
      `${id.didJsonl}${deact.line}\n${post.line}\n`,
      now,
    );
    expect(postRes.ok).toBe(false);
    if (!postRes.ok) expect(postRes.error.code).toBe("POST_DEACTIVATION_ENTRY");
  });

  it("rejects duplicate JSON keys and future versionTime (+301s skew)", async () => {
    const dupJson = parseJsonNoDuplicateKeys('{"a":1,"a":2}');
    expect(dupJson.ok).toBe(false);
    if (!dupJson.ok) expect(dupJson.error.code).toBe("DUPLICATE_JSON_KEY");

    const futureId = await buildWebvhIdentity(
      "directory.layr0.dev:agents:future",
      "2026-12-08T16:05:01Z", // now + 301 s
    );
    const res = await verifyDidWebvhLog(futureId.did, futureId.didJsonl, now);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("INVALID_VERSION_TIME");
  });

  it("rejects active parameters.witness fail-closed (P2-3) while allowing empty witness {}", async () => {
    const pq = await generateMlDsa65KeyPair();
    const uk1 = await generateWebvhUpdateKey();
    const uk2 = await generateWebvhUpdateKey();
    const witnessKey = await generateWebvhUpdateKey();
    expect(pq.ok && uk1.ok && uk2.ok && witnessKey.ok).toBe(true);
    if (!pq.ok || !uk1.ok || !uk2.ok || !witnessKey.ok) return;

    const mk = encodeMlDsa65Multikey(pq.value.rawPublicKey);
    expect(mk.ok).toBe(true);
    if (!mk.ok) return;

    const makeLogWithWitness = async (witnessParam: JsonObject) => {
      const vt = "2026-12-08T12:00:00Z";
      const nextHash = await computeNextKeyHash(uk2.value.multikey);
      const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:directory.layr0.dev:agents:witnessed`;
      const stateFor = (did: string): JsonObject => ({
        "@context": ["https://www.w3.org/ns/did/v1"],
        id: did,
        verificationMethod: [
          { id: `${did}#pq-1`, type: "Multikey", controller: did, publicKeyMultibase: mk.value },
        ],
        assertionMethod: ["#pq-1"],
      });
      const prelim: JsonObject = {
        versionId: SCID_PLACEHOLDER,
        versionTime: vt,
        parameters: {
          method: WEBVH_METHOD_V1,
          scid: SCID_PLACEHOLDER,
          updateKeys: [uk1.value.multikey],
          nextKeyHashes: [nextHash],
          witness: witnessParam,
        },
        state: stateFor(placeholderDid),
      };
      const scid = await computeJcsEntryHash(prelim);
      const did = `did:webvh:${scid}:directory.layr0.dev:agents:witnessed`;
      const resolvedParams: JsonObject = {
        method: WEBVH_METHOD_V1,
        scid,
        updateKeys: [uk1.value.multikey],
        nextKeyHashes: [nextHash],
        witness: witnessParam,
      };
      const resolvedState = stateFor(did);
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
      return { did, jsonl: `${JSON.stringify({ ...docForSign, proof: [proof] })}\n` };
    };

    // Active witness config MUST fail closed with UNSUPPORTED_WITNESS (category: integrity).
    const active = await makeLogWithWitness({
      threshold: 1,
      witnesses: [{ id: `did:key:${witnessKey.value.multikey}`, weight: 1 }],
    });
    const activeRes = await verifyDidWebvhLog(active.did, active.jsonl, now);
    expect(activeRes.ok).toBe(false);
    if (!activeRes.ok) {
      expect(activeRes.error.code).toBe("UNSUPPORTED_WITNESS");
      expect(activeRes.error.category).toBe("integrity");
    }

    // Empty `{}` disables witnesses per did:webvh v1.0 and MUST be accepted.
    const empty = await makeLogWithWitness({});
    const emptyRes = await verifyDidWebvhLog(empty.did, empty.jsonl, now);
    expect(emptyRes.ok).toBe(true);
  });
});
