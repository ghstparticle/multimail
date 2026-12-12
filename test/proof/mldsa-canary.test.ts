/**
 * Canary test proving native `workerd` WebCrypto ML-DSA-65 (`webcrypto_modern_algorithms`)
 * is active, interoperates bidirectionally with `@noble/post-quantum` (test-only oracle),
 * and rejects non-empty context strings (INV-1 / F5 / F6).
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { concatBytes, constantTimeEqual, utf8Encode } from "../../src/proof/bytes.ts";
import {
  assertMlDsa65Available,
  generateMlDsa65KeyPair,
  importMlDsa65KeyPairFromSeed,
  importMlDsa65PublicKeyRaw,
  importMlDsa65PublicKeySpki,
  MLDSA65_PK_RAW_BYTES,
  MLDSA65_PK_SPKI_BYTES,
  MLDSA65_SIG_BYTES,
  MLDSA65_SPKI_PREFIX,
  signMlDsa65,
  verifyMlDsa65Key,
  verifyMlDsa65Raw,
} from "../../src/proof/mldsa.ts";

describe("workerd ML-DSA-65 native WebCrypto canary", () => {
  it("asserts native crypto.subtle ML-DSA-65 availability (fails closed if flag absent)", async () => {
    const avail = await assertMlDsa65Available();
    expect(avail.ok).toBe(true);
  });

  it("interoperates bidirectionally between native workerd WebCrypto and @noble/post-quantum", async () => {
    const kpRes = await generateMlDsa65KeyPair();
    expect(kpRes.ok).toBe(true);
    if (!kpRes.ok) return;

    const { privateKey, rawPublicKey, spkiPublicKey } = kpRes.value;
    expect(rawPublicKey.byteLength).toBe(MLDSA65_PK_RAW_BYTES);
    expect(spkiPublicKey.byteLength).toBe(MLDSA65_PK_SPKI_BYTES);
    expect(constantTimeEqual(spkiPublicKey.slice(0, 22), MLDSA65_SPKI_PREFIX)).toBe(true);

    const msg = utf8Encode("multimail-v2-workerd-canary-payload");
    const sigRes = await signMlDsa65(privateKey, msg);
    expect(sigRes.ok).toBe(true);
    if (!sigRes.ok) return;
    expect(sigRes.value.byteLength).toBe(MLDSA65_SIG_BYTES);

    // Direction 1: workerd -> @noble/post-quantum
    expect(ml_dsa65.verify(sigRes.value, msg, rawPublicKey)).toBe(true);

    // Direction 2: @noble/post-quantum -> workerd (raw-public and SPKI)
    const seed = new Uint8Array(32).fill(0x5a);
    const nobleKeys = ml_dsa65.keygen(seed);
    const nobleSig = ml_dsa65.sign(msg, nobleKeys.secretKey);

    const verifyRawRes = await verifyMlDsa65Raw(nobleKeys.publicKey, msg, nobleSig);
    expect(verifyRawRes).toEqual({ ok: true, value: true });

    const spkiFromNoble = concatBytes([MLDSA65_SPKI_PREFIX, nobleKeys.publicKey]);
    const importedSpki = await importMlDsa65PublicKeySpki(spkiFromNoble);
    expect(importedSpki.ok).toBe(true);
    if (!importedSpki.ok) return;
    const verifySpkiRes = await verifyMlDsa65Key(importedSpki.value, msg, nobleSig);
    expect(verifySpkiRes).toEqual({ ok: true, value: true });
  });

  it("rejects ML-DSA-65 signatures created with a non-empty context string (INV-1)", async () => {
    const msg = utf8Encode("empty-context-only");
    const seed = new Uint8Array(32).fill(0x77);
    const nobleKeys = ml_dsa65.keygen(seed);

    // Sign with non-empty context "x" using noble oracle.
    const nonEmptyCtxSig = ml_dsa65.sign(msg, nobleKeys.secretKey, {
      context: utf8Encode("x"),
    });
    expect(
      ml_dsa65.verify(nonEmptyCtxSig, msg, nobleKeys.publicKey, { context: utf8Encode("x") }),
    ).toBe(true);

    // Native verifier pins ctx = "" -> MUST reject!
    const res = await verifyMlDsa65Raw(nobleKeys.publicKey, msg, nonEmptyCtxSig);
    expect(res).toEqual({ ok: true, value: false });

    // Also test native workerd sign with non-empty context directly.
    const kpRes = await generateMlDsa65KeyPair();
    expect(kpRes.ok).toBe(true);
    if (!kpRes.ok) return;
    const nativeNonEmptySig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ML-DSA-65", context: utf8Encode("ctx") },
        kpRes.value.privateKey,
        msg,
      ),
    );
    const resNative = await verifyMlDsa65Raw(kpRes.value.rawPublicKey, msg, nativeNonEmptySig);
    expect(resNative).toEqual({ ok: true, value: false });
  });

  it("rejects invalid public key length and invalid signature length fail-closed", async () => {
    const badPk = await importMlDsa65PublicKeyRaw(new Uint8Array(100));
    expect(badPk.ok).toBe(false);
    if (!badPk.ok) {
      expect(badPk.error.code).toBe("INVALID_PUBLIC_KEY");
    }

    const kpRes = await generateMlDsa65KeyPair();
    expect(kpRes.ok).toBe(true);
    if (!kpRes.ok) return;
    const badSig = await verifyMlDsa65Raw(
      kpRes.value.rawPublicKey,
      utf8Encode("hi"),
      new Uint8Array(64),
    );
    expect(badSig.ok).toBe(false);
    if (!badSig.ok) {
      expect(badSig.error.code).toBe("INVALID_SIGNATURE_LENGTH");
    }
  });

  it("imports deterministic ML-DSA-65 keypair from 32-byte raw-seed matching @noble/post-quantum", async () => {
    const seed = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      seed[i] = (i * 7 + 13) & 0xff;
    }
    const nobleKeys = ml_dsa65.keygen(seed);
    const nativeRes = await importMlDsa65KeyPairFromSeed(seed);
    expect(nativeRes.ok).toBe(true);
    if (!nativeRes.ok) return;

    expect(constantTimeEqual(nativeRes.value.rawPublicKey, nobleKeys.publicKey)).toBe(true);

    const msg = utf8Encode("service-seed-determinism-check");
    const sigRes = await signMlDsa65(nativeRes.value.privateKey, msg);
    expect(sigRes.ok).toBe(true);
    if (!sigRes.ok) return;
    expect(ml_dsa65.verify(sigRes.value, msg, nobleKeys.publicKey)).toBe(true);

    const badSeed = await importMlDsa65KeyPairFromSeed(new Uint8Array(16));
    expect(badSeed.ok).toBe(false);
    if (!badSeed.ok) {
      expect(badSeed.error.code).toBe("INVALID_SEED");
    }
  });
});
