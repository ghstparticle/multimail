/**
 * Regression tests for the canonical full-length constant-time comparison
 * helpers (`constantTimeEqual`, `constantTimeStringEqual`) and their
 * security-sensitive call sites, against caller-controlled-length attacks:
 * empty input, proper prefix of a valid secret/MAC/digest, superset with a
 * valid prefix, multi-byte UTF-8 length mismatch, lone-surrogate collisions,
 * and single-bit flips at the start, middle, and end.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  constantTimeEqual,
  constantTimeStringEqual,
  hexEncodeLower,
  sha256,
  utf8Encode,
} from "../../src/proof/bytes.ts";
import { computeMlDsa65KidBytes, kidMatchesMlDsa65PublicKey } from "../../src/proof/kid.ts";
import { createApprovalLinkToken, verifyApprovalLinkToken } from "../../src/policy/approval.ts";
import { generateUlid, parseHex32 } from "../../src/shared/brand.ts";

const HMAC_SECRET = "s".repeat(32) + "-test-only-approval-hmac-secret";
const NOW = 1_800_000_000;

function flipBit(bytes: Uint8Array, byteIndex: number, bit: number): Uint8Array {
  const out = new Uint8Array(bytes);
  out[byteIndex] = (out[byteIndex] ?? 0) ^ (1 << bit);
  return out;
}

function flipHexChar(s: string, index: number): string {
  const c = s.charAt(index);
  const replacement = c === "0" ? "1" : "0";
  return s.slice(0, index) + replacement + s.slice(index + 1);
}

describe("constantTimeEqual (bytes)", () => {
  const mac = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 0xff);

  it("workerd provides native crypto.subtle.timingSafeEqual (native path under test)", () => {
    expect("timingSafeEqual" in crypto.subtle).toBe(true);
  });

  it("accepts identical non-empty buffers", () => {
    expect(constantTimeEqual(mac, new Uint8Array(mac))).toBe(true);
  });

  it("rejects empty inputs, including empty vs empty", () => {
    const empty = new Uint8Array(0);
    expect(constantTimeEqual(empty, empty)).toBe(false);
    expect(constantTimeEqual(empty, mac)).toBe(false);
    expect(constantTimeEqual(mac, empty)).toBe(false);
  });

  it("rejects every proper prefix of a valid MAC in both argument orders", () => {
    for (let len = 0; len < mac.byteLength; len += 1) {
      const prefix = mac.slice(0, len);
      expect(constantTimeEqual(prefix, mac)).toBe(false);
      expect(constantTimeEqual(mac, prefix)).toBe(false);
    }
  });

  it("rejects a superset that carries the full valid MAC as its prefix", () => {
    const superset = new Uint8Array(mac.byteLength + 1);
    superset.set(mac);
    expect(constantTimeEqual(superset, mac)).toBe(false);
    expect(constantTimeEqual(mac, superset)).toBe(false);
  });

  it("rejects single-bit flips at the start, middle, and end", () => {
    for (const idx of [0, mac.byteLength >> 1, mac.byteLength - 1]) {
      for (let bit = 0; bit < 8; bit += 1) {
        expect(constantTimeEqual(mac, flipBit(mac, idx, bit))).toBe(false);
      }
    }
  });

  it("compares subarray views by their own byte length", () => {
    const backing = new Uint8Array(64);
    backing.set(mac, 16);
    const view = backing.subarray(16, 48);
    expect(constantTimeEqual(view, mac)).toBe(true);
    expect(constantTimeEqual(backing.subarray(16, 47), mac)).toBe(false);
  });

  it("property: equal iff non-empty and byte-identical", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 64 }), fc.uint8Array({ maxLength: 64 }), (a, b) => {
        const expected =
          a.byteLength > 0 && a.byteLength === b.byteLength && a.every((v, i) => v === b[i]);
        expect(constantTimeEqual(a, b)).toBe(expected);
      }),
    );
  });

  it("property: any proper prefix or strict superset is rejected", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.nat(),
        fc.uint8Array({ minLength: 1, maxLength: 8 }),
        (secret, cut, extra) => {
          const prefix = secret.slice(0, cut % secret.byteLength);
          const superset = new Uint8Array(secret.byteLength + extra.byteLength);
          superset.set(secret);
          superset.set(extra, secret.byteLength);
          expect(constantTimeEqual(prefix, secret)).toBe(false);
          expect(constantTimeEqual(secret, prefix)).toBe(false);
          expect(constantTimeEqual(superset, secret)).toBe(false);
          expect(constantTimeEqual(secret, superset)).toBe(false);
        },
      ),
    );
  });

  it("property: any single-bit flip is rejected", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.nat(),
        fc.integer({ min: 0, max: 7 }),
        (secret, pos, bit) => {
          expect(constantTimeEqual(secret, flipBit(secret, pos % secret.byteLength, bit))).toBe(false);
        },
      ),
    );
  });
});

describe("constantTimeStringEqual (exact UTF-8 bytes)", () => {
  const digest = "a".repeat(32) + "0123456789abcdef".repeat(2);

  it("accepts identical non-empty strings", () => {
    expect(constantTimeStringEqual(digest, digest.slice(0))).toBe(true);
  });

  it("rejects empty inputs, including empty vs empty", () => {
    expect(constantTimeStringEqual("", "")).toBe(false);
    expect(constantTimeStringEqual("", digest)).toBe(false);
    expect(constantTimeStringEqual(digest, "")).toBe(false);
  });

  it("rejects proper prefixes and supersets of a valid digest", () => {
    for (let len = 0; len < digest.length; len += 1) {
      expect(constantTimeStringEqual(digest.slice(0, len), digest)).toBe(false);
    }
    expect(constantTimeStringEqual(`${digest}0`, digest)).toBe(false);
    expect(constantTimeStringEqual(digest, `${digest}\u0000`)).toBe(false);
  });

  it("rejects multi-byte UTF-8 length mismatches regardless of JS .length", () => {
    // Same JS length (2), different UTF-8 byte length (3 vs 2).
    expect(constantTimeStringEqual("aé", "ab")).toBe(false);
    // Same UTF-8 byte length (3), different JS length (1 vs 3).
    expect(constantTimeStringEqual("€", "abc")).toBe(false);
    // Astral code point: JS length 2, UTF-8 length 4.
    expect(constantTimeStringEqual("\u{1F600}", "ab")).toBe(false);
    expect(constantTimeStringEqual("\u{1F600}", "abcd")).toBe(false);
    // Precomposed vs decomposed: no Unicode normalization, exact bytes only.
    expect(constantTimeStringEqual("é", "é")).toBe(false);
    expect(constantTimeStringEqual("\u{1F600}", "\u{1F600}")).toBe(true);
  });

  it("rejects lone surrogates that TextEncoder would collapse to U+FFFD", () => {
    expect(hexEncodeLower(utf8Encode("\uD800"))).toBe(hexEncodeLower(utf8Encode("\uDBFF")));
    expect(constantTimeStringEqual("\uD800", "\uDBFF")).toBe(false);
    expect(constantTimeStringEqual("\uD800", "\uD800")).toBe(false);
    expect(constantTimeStringEqual("\uDC00", "�")).toBe(false);
    expect(constantTimeStringEqual("x\uD800", "x�")).toBe(false);
  });

  it("rejects single-character flips at the start, middle, and end", () => {
    for (const idx of [0, digest.length >> 1, digest.length - 1]) {
      expect(constantTimeStringEqual(digest, flipHexChar(digest, idx))).toBe(false);
    }
  });

  it("property: agrees with === for non-empty well-formed strings", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "grapheme", maxLength: 16 }),
        fc.string({ unit: "grapheme", maxLength: 16 }),
        (a, b) => {
          expect(constantTimeStringEqual(a, b)).toBe(a.length > 0 && a === b);
          expect(constantTimeStringEqual(a, a)).toBe(a.length > 0);
        },
      ),
    );
  });

  it("property: any proper prefix or strict superset of a well-formed secret is rejected", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "grapheme", minLength: 1, maxLength: 16 }),
        fc.string({ unit: "grapheme", minLength: 1, maxLength: 4 }),
        (secret, extra) => {
          const bytes = utf8Encode(secret);
          for (let cut = 0; cut < secret.length; cut += 1) {
            const prefix = secret.slice(0, cut);
            if (utf8Encode(prefix).byteLength < bytes.byteLength) {
              expect(constantTimeStringEqual(prefix, secret)).toBe(false);
            }
          }
          expect(constantTimeStringEqual(secret + extra, secret)).toBe(false);
          expect(constantTimeStringEqual(secret, secret + extra)).toBe(false);
        },
      ),
    );
  });
});

describe("call sites reject caller-length MAC / kid attacks", () => {
  async function mintToken(): Promise<{
    readonly approvalId: ReturnType<typeof generateUlid>;
    readonly digest: string;
    readonly version: string;
    readonly action: string;
    readonly exp: string;
    readonly mac: Uint8Array;
  }> {
    const approvalId = generateUlid(NOW * 1000);
    const digestHex = hexEncodeLower(await sha256(utf8Encode("prepared message")));
    const digestRes = parseHex32(digestHex);
    if (!digestRes.ok) throw new Error("bad digest");
    const tokRes = await createApprovalLinkToken(
      HMAC_SECRET,
      approvalId,
      digestRes.value,
      "confirm",
      NOW,
      NOW + 3600,
    );
    if (!tokRes.ok) throw new Error(tokRes.error.message);
    const [version, action, exp, macB64] = tokRes.value.token.split(".");
    const macRes = base64UrlDecodeNoPad(macB64 ?? "");
    if (version === undefined || action === undefined || exp === undefined || !macRes.ok) {
      throw new Error("bad token");
    }
    return { approvalId, digest: digestHex, version, action, exp, mac: macRes.value };
  }

  async function verifyWithMac(t: Awaited<ReturnType<typeof mintToken>>, mac: Uint8Array) {
    const digestRes = parseHex32(t.digest);
    if (!digestRes.ok) throw new Error("bad digest");
    const token = `${t.version}.${t.action}.${t.exp}.${base64UrlEncodeNoPad(mac)}`;
    return verifyApprovalLinkToken(HMAC_SECRET, token, t.approvalId, digestRes.value, "confirm", NOW);
  }

  it("approval-link token: valid MAC verifies", async () => {
    const t = await mintToken();
    expect((await verifyWithMac(t, t.mac)).ok).toBe(true);
  });

  it("approval-link token: empty, prefix, and superset MACs are rejected", async () => {
    const t = await mintToken();
    const superset = new Uint8Array(t.mac.byteLength + 1);
    superset.set(t.mac);
    for (const mac of [new Uint8Array(0), t.mac.slice(0, 1), t.mac.slice(0, 31), superset]) {
      const res = await verifyWithMac(t, mac);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("INVALID_TOKEN");
    }
  });

  it("approval-link token: single-bit MAC flips at start, middle, end are rejected", async () => {
    const t = await mintToken();
    for (const idx of [0, 16, 31]) {
      const res = await verifyWithMac(t, flipBit(t.mac, idx, 0));
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("INVALID_TOKEN");
    }
  });

  it("kid: H(pk) == kid rejects empty, prefix, superset, and bit-flipped kids", async () => {
    const pk = new Uint8Array(1952).map((_, i) => (i * 7) & 0xff);
    const kidRes = await computeMlDsa65KidBytes(pk);
    if (!kidRes.ok) throw new Error("kid compute failed");
    const kid = kidRes.value;
    expect(await kidMatchesMlDsa65PublicKey(kid, pk)).toBe(true);
    const superset = new Uint8Array(kid.byteLength + 1);
    superset.set(kid);
    const bad = [
      new Uint8Array(0),
      kid.slice(0, kid.byteLength - 1),
      superset,
      flipBit(kid, 2, 0),
      flipBit(kid, kid.byteLength >> 1, 3),
      flipBit(kid, kid.byteLength - 1, 7),
    ];
    for (const k of bad) {
      expect(await kidMatchesMlDsa65PublicKey(k, pk)).toBe(false);
    }
  });
});
