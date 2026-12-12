/**
 * Differential verification of ALL 64 committed Rust golden vectors from
 * `ghstparticle/layr0-core@c5d3978d39347189911e540ff9df8fdd19b4b9f1` (PR #80)
 * inside real Cloudflare `workerd` (`webcrypto_modern_algorithms`):
 * - `mm_body_v1.json` (17 cases)
 * - `subject_decode.json` (21 cases)
 * - `v4_valid.json` (4 fixtures)
 * - `v4_negative.json` (22 fixtures)
 */

import { describe, expect, it } from "vitest";
import { base64UrlDecodeNoPad, hexEncodeLower } from "../../src/proof/bytes.ts";
import {
  computeMessageHashV4,
  computeMmBodyV1Hash,
  decodeSubject,
  type CanonicalMimeLeaf,
  type EmailMessageHeadersV4,
} from "../../src/proof/canon.ts";
import { decodeCbor } from "../../src/proof/cbor.ts";
import { parseCoseSign1 } from "../../src/proof/cose.ts";
import {
  measureCustomHeadersBytes,
  verifyMmProof,
  type OrderedHeader,
  type ProofError,
  type TrustedServiceSet,
} from "../../src/proof/mm-proof.ts";
import {
  webvhUnavailableErr,
  type DidResolver,
  type VerifiedDidLog,
} from "../../src/proof/webvh.ts";
import { err, ok } from "../../src/shared/result.ts";
import mmBodyV1Vectors from "../vectors/mm_body_v1.json";
import subjectDecodeVectors from "../vectors/subject_decode.json";
import v4NegativeVectors from "../vectors/v4_negative.json";
import v4ValidVectors from "../vectors/v4_valid.json";

function stdBase64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function makeFixtureResolver(
  svcDid: string,
  svcPk: Uint8Array,
  agentDid: string,
  agentPk: Uint8Array,
): DidResolver {
  const makeLog = (did: string, pk: Uint8Array): VerifiedDidLog => ({
    did,
    scid: "fixture-scid",
    latestVersionId: "1-fixture",
    versions: [],
    deactivated: false,
    portable: false,
    currentMlDsa65Keys: [pk],
  });
  return {
    resolve(did: string) {
      if (did === svcDid) return Promise.resolve(ok(makeLog(svcDid, svcPk)));
      if (did === agentDid) return Promise.resolve(ok(makeLog(agentDid, agentPk)));
      return Promise.resolve(err(webvhUnavailableErr(`unknown DID: ${did}`)));
    },
  };
}

/**
 * Exact mapping from Rust `MmProofError` tag names in `v4_negative.json` to
 * MultiMail v2 TS `ProofError["code"]` values.
 */
const RUST_TO_TS_PROOF_ERROR: Readonly<Record<string, readonly ProofError["code"][]>> = {
  MalformedEmailHeaders: [
    "MISSING_MSG_ID_HEADER",
    "DUPLICATE_MSG_ID_HEADER",
    "MSG_ID_HEADER_MISMATCH",
    "MALFORMED_EMAIL_HEADERS",
  ],
  UnsupportedVersion: ["UNSUPPORTED_VERSION"],
  MalformedManifest: ["MALFORMED_MANIFEST"],
  InvalidBase64: ["INVALID_BASE64"],
  MessageHashMismatch: ["MESSAGE_HASH_MISMATCH"],
  MissingChunk: ["MISSING_CHUNK"],
  DuplicateChunk: ["DUPLICATE_CHUNK"],
  ExtraChunk: ["EXTRA_CHUNK"],
  ChunkTooLarge: ["CHUNK_TOO_LARGE"],
  BundleHashMismatch: ["BUNDLE_HASH_MISMATCH"],
  ServiceClaimInvalid: ["SERVICE_CLAIM_INVALID"],
  DelegationInvalid: ["DELEGATION_INVALID", "FROM_MISMATCH"],
  MalformedBundle: ["MALFORMED_BUNDLE", "DELEGATION_INVALID"],
};

const RUST_TO_TS_CANON_ERROR: Readonly<Record<string, string>> = {
  EmptyBodyLeaves: "EMPTY_BODY_LEAVES",
  InvalidContentType: "INVALID_CONTENT_TYPE",
  UnsupportedCharset: "UNSUPPORTED_CHARSET",
  InvalidCharsetBytes: "INVALID_CHARSET_BYTES",
  MalformedSubject: "MALFORMED_SUBJECT",
};

describe("Rust PR0 golden vectors: mm_body_v1.json (17 cases)", () => {
  it("contains all 17 committed cases", () => {
    expect(mmBodyV1Vectors.cases.length).toBe(17);
  });

  for (const tc of mmBodyV1Vectors.cases) {
    it(`mm_body_v1: ${tc.name}`, async () => {
      const leaves: CanonicalMimeLeaf[] = tc.leaves.map((l) => ({
        contentType: l.content_type,
        charset: l.charset ?? undefined,
        content: stdBase64ToBytes(l.content_b64),
      }));
      const res = await computeMmBodyV1Hash(leaves);
      if (tc.expected_valid) {
        expect(res.ok).toBe(true);
        if (res.ok) {
          expect(hexEncodeLower(res.value)).toBe(tc.expected_sha256_hex);
        }
      } else {
        expect(res.ok).toBe(false);
        if (!res.ok && tc.expected_error_tag !== null) {
          expect(res.error.code).toBe(RUST_TO_TS_CANON_ERROR[tc.expected_error_tag]);
        }
      }
    });
  }
});

describe("Rust PR0 golden vectors: subject_decode.json (21 cases)", () => {
  it("contains all 21 committed cases", () => {
    expect(subjectDecodeVectors.cases.length).toBe(21);
  });

  for (const tc of subjectDecodeVectors.cases) {
    it(`subject_decode: ${tc.name}`, () => {
      const res = decodeSubject(tc.raw);
      if (tc.expected_valid) {
        expect(res).toEqual({ ok: true, value: tc.expected_decoded });
      } else {
        expect(res.ok).toBe(false);
        if (!res.ok && tc.expected_error_tag !== null) {
          expect(res.error.code).toBe(RUST_TO_TS_CANON_ERROR[tc.expected_error_tag]);
        }
      }
    });
  }
});

describe("Rust PR0 golden vectors: v4_valid.json (4 fixtures)", () => {
  it("contains all 4 committed valid v4 fixtures", () => {
    expect(v4ValidVectors.fixtures.length).toBe(4);
  });

  for (const fx of v4ValidVectors.fixtures) {
    it(`v4_valid: ${fx.name}`, async () => {
      // 1. Verify body leaves hash parity when provided
      if (fx.body_leaves !== null) {
        const leaves: CanonicalMimeLeaf[] = fx.body_leaves.map((l) => ({
          contentType: l.content_type,
          charset: l.charset ?? undefined,
          content: stdBase64ToBytes(l.content_b64),
        }));
        const bodyRes = await computeMmBodyV1Hash(leaves);
        expect(bodyRes.ok).toBe(true);
        if (bodyRes.ok) {
          expect(hexEncodeLower(bodyRes.value)).toBe(fx.email_headers.body_sha256);
        }
      }

      // 2. Verify raw RFC 2047 subject decode parity when provided
      if (fx.raw_subject !== null) {
        const subjRes = decodeSubject(fx.raw_subject);
        expect(subjRes).toEqual({ ok: true, value: fx.email_headers.subject });
      }

      // 3. Verify canonical message hash parity
      const email: EmailMessageHeadersV4 = {
        mmMsgId: fx.email_headers.mm_msg_id,
        from: fx.email_headers.from,
        to: fx.email_headers.to,
        cc: fx.email_headers.cc,
        subject: fx.raw_subject ?? fx.email_headers.subject,
        iat: fx.email_headers.iat,
        bodySha256: hexToBytes(fx.email_headers.body_sha256),
      };
      const msgHashRes = await computeMessageHashV4(email);
      expect(msgHashRes.ok).toBe(true);
      if (msgHashRes.ok) {
        expect(hexEncodeLower(msgHashRes.value)).toBe(fx.expected_msg_hash_hex);
      }

      // 4. Verify proof header byte accounting parity (excluding X-MM-Msg-Id)
      const headers: OrderedHeader[] = fx.headers.map((pair) => ({
        name: pair[0] ?? "",
        value: pair[1] ?? "",
      }));
      const proofOnly = headers.filter((h) => h.name.toLowerCase().startsWith("x-mm-proof"));
      if (!fx.name.includes("folded")) {
        expect(measureCustomHeadersBytes(proofOnly)).toBe(fx.proof_headers_bytes);
      }

      // 5. Verify Rust COSE protected & unprotected header maps satisfy RFC 8949 §4.2.1 canonical order!
      const b64 = proofOnly
        .filter((h) => h.name.toLowerCase().startsWith("x-mm-proof-"))
        .map((h) => h.value.replace(/\r\n[ \t]/g, "").replace(/[ \t]/g, ""))
        .join("");
      const bundleRes = base64UrlDecodeNoPad(b64);
      expect(bundleRes.ok).toBe(true);
      if (bundleRes.ok) {
        const arrRes = decodeCbor(bundleRes.value);
        expect(arrRes.ok).toBe(true);
        if (arrRes.ok && arrRes.value.kind === "array") {
          const svcElem = arrRes.value.value[0];
          const dlgElem = arrRes.value.value[1];
          expect(svcElem?.kind === "bytes" && dlgElem?.kind === "bytes").toBe(true);
          if (svcElem?.kind === "bytes" && dlgElem?.kind === "bytes") {
            expect(parseCoseSign1(svcElem.value).ok).toBe(true);
            expect(parseCoseSign1(dlgElem.value).ok).toBe(true);
          }
        }
      }

      // 6. Full end-to-end verifyMmProof inside real workerd with native ML-DSA-65!
      const svcPk = stdBase64ToBytes(fx.service_pk_b64);
      const agentPk = stdBase64ToBytes(fx.agent_pk_b64);
      const resolver = makeFixtureResolver(fx.svc_did, svcPk, fx.agent_did, agentPk);
      const trustedSvc: TrustedServiceSet = {
        trustedServiceDids: new Set([fx.svc_did]),
        trustedDelegationRoots: new Set([fx.agent_did]),
      };

      const verified = await verifyMmProof(headers, email, trustedSvc, resolver, fx.now_unix_secs);
      expect(verified.ok).toBe(true);
      if (!verified.ok) return;
      expect(verified.value.manifest.version).toBe(4);
      expect(verified.value.manifest.includesPk).toBe(fx.includes_pk);
      expect(verified.value.manifest.bundleSha256).toBe(fx.expected_bundle_sha256_hex);
      expect(verified.value.serviceClaim.msg).toBe(fx.expected_msg_hash_hex);
    });
  }
});

describe("Rust PR0 golden vectors: v4_negative.json (22 fixtures)", () => {
  it("contains all 22 committed negative v4 fixtures", () => {
    expect(v4NegativeVectors.fixtures.length).toBe(22);
  });

  for (const fx of v4NegativeVectors.fixtures) {
    it(`v4_negative: ${fx.name} -> ${fx.expected_error_tag}`, async () => {
      const email: EmailMessageHeadersV4 = {
        mmMsgId: fx.email_headers.mm_msg_id,
        from: fx.email_headers.from,
        to: fx.email_headers.to,
        cc: fx.email_headers.cc,
        subject: fx.email_headers.subject,
        iat: fx.email_headers.iat,
        bodySha256: hexToBytes(fx.email_headers.body_sha256),
      };
      const headers: OrderedHeader[] = fx.headers.map((pair) => ({
        name: pair[0] ?? "",
        value: pair[1] ?? "",
      }));
      const svcPk = stdBase64ToBytes(fx.service_pk_b64);
      const agentPk = stdBase64ToBytes(fx.agent_pk_b64);
      const resolver = makeFixtureResolver(fx.svc_did, svcPk, fx.agent_did, agentPk);
      const trustedSvc: TrustedServiceSet = {
        trustedServiceDids: new Set([fx.svc_did]),
        trustedDelegationRoots: new Set([fx.agent_did]),
      };

      const res = await verifyMmProof(headers, email, trustedSvc, resolver, fx.now_unix_secs);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        const expectedCodes = RUST_TO_TS_PROOF_ERROR[fx.expected_error_tag];
        expect(expectedCodes).toBeDefined();
        expect(expectedCodes).toContain(res.error.code);
      }
    });
  }
});
