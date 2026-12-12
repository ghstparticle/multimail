/**
 * Comprehensive unit, property (`fast-check`), negative/adversarial, and
 * cross-language golden vector tests for `layr0-delegation-v1` and
 * `layr0-approval-v1` running inside real Cloudflare `workerd` WebCrypto ML-DSA-65.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  base58Encode,
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  hexEncodeLower,
  sha256,
  utf8Encode,
} from "../../src/proof/bytes.ts";
import {
  APPROVAL_V1_VERSION,
  areScopesAttenuatedV1,
  buildApprovalSigningBytesV1,
  buildDelegationSigningBytesV1,
  canonicalizeApprovalPayloadV1,
  canonicalizeDelegationPayloadV1,
  computeActionDigestV1,
  computeDelegationDigestV1,
  createWebvhKeyResolver,
  DELEGATION_V1_VERSION,
  emailScopeToUcanPolicy,
  findAuthorizingScopeV1,
  isCapabilityAttenuatedV1,
  isScopeAttenuatedV1,
  MLDSA65_ALG_V1,
  parseApprovalV1Json,
  parseCapabilityV1,
  parseDelegationV1Json,
  signApprovalV1,
  signDelegationV1,
  validateApprovalV1,
  validateDelegationV1,
  verifyDelegationChain,
  verifyOwnerApproval,
  type DelegationRecordV1,
  type DelegationScopeV1,
  type DelegationV1KeyResolver,
  type UnsignedApprovalV1,
  type UnsignedDelegationV1,
  type VerifiedDelegationChainV1,
} from "../../src/proof/delegation-v1.ts";
import { computeSha256Multihash } from "../../src/proof/kid.ts";
import {
  importMlDsa65KeyPairFromSeed,
  type GeneratedMlDsa65KeyPair,
} from "../../src/proof/mldsa.ts";
import {
  parseJsonNoDuplicateKeys,
  parseWebvhDid,
  webvhUnavailableErr,
  type DidResolver,
  type VerifiedDidLog,
} from "../../src/proof/webvh.ts";
import { err, ok } from "../../src/shared/result.ts";
import goldenVectors from "../vectors/delegation-approval-v1.json";

interface TestActor {
  readonly did: string;
  readonly kp: GeneratedMlDsa65KeyPair;
  readonly kidB58: string;
}

async function makeActorFromSeed(name: string, seedByte: number): Promise<TestActor> {
  const seed = new Uint8Array(32).fill(seedByte);
  const kpRes = await importMlDsa65KeyPairFromSeed(seed);
  if (!kpRes.ok) {
    throw new Error(`failed to import seed for ${name}: ${kpRes.error.message}`);
  }
  const scidBytes = await computeSha256Multihash(utf8Encode(`test-scid:${name}`));
  const did = `did:webvh:${base58Encode(scidBytes)}:${name}.example.com`;
  const kidBytes = await computeSha256Multihash(kpRes.value.rawPublicKey);
  return {
    did,
    kp: kpRes.value,
    kidB58: base58Encode(kidBytes),
  };
}

function makeResolver(actors: readonly TestActor[]): DelegationV1KeyResolver {
  const byDid = new Map<string, Uint8Array>();
  for (const a of actors) {
    byDid.set(a.did, a.kp.rawPublicKey);
  }
  return (did: string) => byDid.get(did);
}

function makeGoldenResolver(): DelegationV1KeyResolver {
  const byDid = new Map<string, Uint8Array>();
  for (const actor of Object.values(goldenVectors.actors)) {
    const pkRes = base64UrlDecodeNoPad(actor.pk_raw_b64url);
    if (!pkRes.ok) {
      throw new Error(`invalid pk in golden vector for ${actor.did}: ${pkRes.error}`);
    }
    byDid.set(actor.did, pkRes.value);
  }
  return (did: string) => byDid.get(did);
}

const NOW = 1_770_000_500;

describe("layr0-delegation-v1 & layr0-approval-v1 golden vectors (cross-language parity)", () => {
  const resolver = makeGoldenResolver();

  it("verifies all valid golden delegation chains with exact JCS, preimage SHA-256, and digests", async () => {
    for (const vec of goldenVectors.valid_delegation_chains) {
      const validated = validateDelegationV1(vec.leaf);
      expect(validated.ok).toBe(true);
      if (!validated.ok) return;

      const unsigned: UnsignedDelegationV1 = {
        version: validated.value.version,
        id: validated.value.id,
        issuer: validated.value.issuer,
        subject: validated.value.subject,
        scopes: validated.value.scopes,
        not_before: validated.value.not_before,
        expires_at: validated.value.expires_at,
        ...(validated.value.prf !== undefined ? { prf: validated.value.prf } : {}),
      };
      expect(canonicalizeDelegationPayloadV1(unsigned)).toBe(vec.leaf_jcs_unsigned);
      const preimageHash = hexEncodeLower(await sha256(buildDelegationSigningBytesV1(unsigned)));
      expect(preimageHash).toBe(vec.leaf_signing_bytes_sha256);

      const digest = await computeDelegationDigestV1(validated.value);
      expect(digest).toBe(vec.leaf_digest);

      const res = await verifyDelegationChain({
        leaf: vec.leaf,
        parents: vec.parents,
        resolveIssuerKey: resolver,
        trustedRoots: new Set(vec.trusted_roots),
        nowUnixSecs: vec.now_unix_secs,
        expectedSubject: vec.expected_subject_did,
      });
      expect(res.ok).toBe(true);
      if (!res.ok) return;
      expect(res.value.depth).toBe(vec.expected_depth);
      expect(res.value.rootOwnerDid).toBe(vec.expected_root_owner_did);
      expect(res.value.subjectDid).toBe(vec.expected_subject_did);
      expect(res.value.leafDigest).toBe(vec.leaf_digest);
    }
  });

  it("verifies all valid golden owner approvals bound to verified delegation chains", async () => {
    const verifiedChains = new Map<string, VerifiedDelegationChainV1>();
    for (const vec of goldenVectors.valid_delegation_chains) {
      const chainRes = await verifyDelegationChain({
        leaf: vec.leaf,
        parents: vec.parents,
        resolveIssuerKey: resolver,
        trustedRoots: new Set(vec.trusted_roots),
        nowUnixSecs: vec.now_unix_secs,
      });
      expect(chainRes.ok).toBe(true);
      if (!chainRes.ok) return;
      verifiedChains.set(vec.name, chainRes.value);
    }

    for (const vec of goldenVectors.valid_approvals) {
      const chain = verifiedChains.get(vec.delegation_chain_name);
      expect(chain).toBeDefined();
      if (chain === undefined) return;

      const computedActionDigest = await computeActionDigestV1(vec.action_payload);
      expect(computedActionDigest).toBe(vec.action_digest);

      const validated = validateApprovalV1(vec.approval);
      expect(validated.ok).toBe(true);
      if (!validated.ok) return;

      const unsigned: UnsignedApprovalV1 = {
        version: validated.value.version,
        id: validated.value.id,
        owner_did: validated.value.owner_did,
        agent_did: validated.value.agent_did,
        delegation_digest: validated.value.delegation_digest,
        action_kind: validated.value.action_kind,
        action_digest: validated.value.action_digest,
        issued_at: validated.value.issued_at,
        expires_at: validated.value.expires_at,
        nonce: validated.value.nonce,
      };
      expect(canonicalizeApprovalPayloadV1(unsigned)).toBe(vec.jcs_unsigned);
      const preimageHash = hexEncodeLower(await sha256(buildApprovalSigningBytesV1(unsigned)));
      expect(preimageHash).toBe(vec.signing_bytes_sha256);

      const res = await verifyOwnerApproval({
        approval: vec.approval,
        verifiedDelegation: chain,
        resolveOwnerKey: resolver,
        expectedActionKind: vec.action_kind,
        expectedActionDigest: vec.action_digest,
        actionResource: "action_resource" in vec ? vec.action_resource : undefined,
        actionAmountMinor: "action_amount_minor" in vec ? vec.action_amount_minor : undefined,
        actionCurrency: "action_currency" in vec ? vec.action_currency : undefined,
        nowUnixSecs: vec.now_unix_secs,
        usedNonces: new Set(),
      });
      expect(res.ok).toBe(true);
      if (!res.ok) return;
      expect(res.value.ownerDid).toBe(chain.rootOwnerDid);
      expect(res.value.agentDid).toBe(chain.subjectDid);
      expect(res.value.actionDigest).toBe(vec.action_digest);
    }
  });

  it("rejects all negative golden delegation and approval vectors with exact error codes", async () => {
    for (const neg of goldenVectors.negative_delegation_cases) {
      const res = await verifyDelegationChain({
        leaf: neg.leaf,
        parents: neg.parents,
        resolveIssuerKey: resolver,
        trustedRoots: new Set(neg.trusted_roots),
        nowUnixSecs: neg.now_unix_secs,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe(neg.expected_error_code);
      }
    }

    const threeHop = goldenVectors.valid_delegation_chains.find(
      (c) => c.name === "three_hop_attenuated_chain",
    );
    expect(threeHop).toBeDefined();
    if (threeHop === undefined) return;
    const chainRes = await verifyDelegationChain({
      leaf: threeHop.leaf,
      parents: threeHop.parents,
      resolveIssuerKey: resolver,
      trustedRoots: new Set(threeHop.trusted_roots),
      nowUnixSecs: threeHop.now_unix_secs,
    });
    expect(chainRes.ok).toBe(true);
    if (!chainRes.ok) return;

    for (const neg of goldenVectors.negative_approval_cases) {
      const res = await verifyOwnerApproval({
        approval: neg.approval,
        verifiedDelegation: chainRes.value,
        resolveOwnerKey: resolver,
        expectedActionKind: neg.expected_action_kind,
        expectedActionDigest: neg.expected_action_digest,
        actionAmountMinor: neg.action_amount_minor,
        actionCurrency: neg.action_currency,
        nowUnixSecs: neg.now_unix_secs,
        usedNonces: new Set(),
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe(neg.expected_error_code);
      }
    }
  });
});

describe("layr0-delegation-v1 & layr0-approval-v1 formal claim mirrors & adversarial suite", () => {
  it("scope_attenuates_trans: preorder transitivity holds across capability, approval, monetary, and rate bounds (fast-check)", () => {
    const capArb = fc.oneof(
      fc.constant("email:*"),
      fc.constant("email:send:*"),
      fc.constant("email:send:ops@example.com"),
      fc.constant("email:send:sales@example.com"),
      fc.constant("relay:*"),
      fc.constant("relay:message:*"),
      fc.constant("relay:message:did:webvh:QmPeer:peer.example"),
      fc.constant("deal:*"),
      fc.constant("deal:propose"),
      fc.constant("deal:commit"),
      fc.constant("deal:commit:escrow-1"),
    );
    const scopeArb: fc.Arbitrary<DelegationScopeV1> = fc
      .record({
        capability: capArb,
        requires_approval: fc.boolean(),
        hasAmount: fc.boolean(),
        max_amount_minor: fc.integer({ min: 0, max: 1_000_000 }),
        currency: fc.constantFrom("USD", "EUR"),
        max_per_hour: fc.option(fc.integer({ min: 1, max: 100 }), { nil: undefined }),
        max_per_day: fc.option(fc.integer({ min: 100, max: 1_000 }), { nil: undefined }),
      })
      .map((r) => ({
        capability: r.capability,
        requires_approval: r.requires_approval,
        ...(r.hasAmount ? { max_amount_minor: r.max_amount_minor, currency: r.currency } : {}),
        ...(r.max_per_hour !== undefined ? { max_per_hour: r.max_per_hour } : {}),
        ...(r.max_per_day !== undefined ? { max_per_day: r.max_per_day } : {}),
      }));

    fc.assert(
      fc.property(scopeArb, scopeArb, scopeArb, (a, b, c) => {
        // Reflexivity
        expect(isScopeAttenuatedV1(a, a)).toBe(true);
        // Transitivity
        if (isScopeAttenuatedV1(a, b) && isScopeAttenuatedV1(b, c)) {
          expect(isScopeAttenuatedV1(a, c)).toBe(true);
        }
      }),
      { numRuns: 300 },
    );

    // Concrete boundary checks
    expect(isCapabilityAttenuatedV1("email:send:a@x.com", "email:send:*")).toBe(true);
    expect(isCapabilityAttenuatedV1("email:send:*", "email:send:a@x.com")).toBe(false);
    expect(isCapabilityAttenuatedV1("email:send", "email:send:a@x.com")).toBe(false);
    expect(isCapabilityAttenuatedV1("deal:commit", "email:*")).toBe(false);
  });

  it("chain_scope_attenuation_monotone: 3-hop chain enforces transitive scope attenuation and rejects any capability, approval, monetary, or rate widening", async () => {
    const owner = await makeActorFromSeed("owner-s", 0xa1);
    const d1 = await makeActorFromSeed("d1-s", 0xa2);
    const d2 = await makeActorFromSeed("d2-s", 0xa3);
    const agent = await makeActorFromSeed("agent-s", 0xa4);
    const resolver = makeResolver([owner, d1, d2, agent]);

    const rootRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8A0000000000000000001",
        issuer: owner.did,
        subject: d1.did,
        scopes: [
          {
            capability: "email:send:*",
            requires_approval: false,
            max_per_hour: 50,
            max_per_day: 200,
          },
          {
            capability: "deal:commit",
            requires_approval: true,
            max_amount_minor: 500_000,
            currency: "USD",
          },
        ],
        not_before: NOW - 1000,
        expires_at: NOW + 10_000,
      },
      owner.kp.privateKey,
      owner.kp.rawPublicKey,
    );
    expect(rootRes.ok).toBe(true);
    if (!rootRes.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootRes.value);

    const midRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8A0000000000000000002",
        issuer: d1.did,
        subject: d2.did,
        scopes: [
          {
            capability: "email:send:bot@example.com",
            requires_approval: true,
            max_per_hour: 20,
            max_per_day: 100,
          },
          {
            capability: "deal:commit",
            requires_approval: true,
            max_amount_minor: 100_000,
            currency: "USD",
          },
        ],
        not_before: NOW - 500,
        expires_at: NOW + 5_000,
        prf: rootDigest,
      },
      d1.kp.privateKey,
      d1.kp.rawPublicKey,
    );
    expect(midRes.ok).toBe(true);
    if (!midRes.ok) return;
    const midDigest = await computeDelegationDigestV1(midRes.value);

    const leafRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8A0000000000000000003",
        issuer: d2.did,
        subject: agent.did,
        scopes: [
          {
            capability: "deal:commit",
            requires_approval: true,
            max_amount_minor: 25_000,
            currency: "USD",
          },
        ],
        not_before: NOW - 100,
        expires_at: NOW + 2_000,
        prf: midDigest,
      },
      d2.kp.privateKey,
      d2.kp.rawPublicKey,
    );
    expect(leafRes.ok).toBe(true);
    if (!leafRes.ok) return;

    const validChain = await verifyDelegationChain({
      leaf: leafRes.value,
      parents: [midRes.value, rootRes.value],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(validChain.ok).toBe(true);
    if (!validChain.ok) return;
    expect(areScopesAttenuatedV1(validChain.value.leaf.scopes, validChain.value.root.scopes)).toBe(
      true,
    );

    // Cross-check native WebCrypto signature with @noble/post-quantum oracle
    const leafSigBytes = base64UrlDecodeNoPad(leafRes.value.sig.value);
    expect(leafSigBytes.ok).toBe(true);
    if (!leafSigBytes.ok) return;
    const leafSigningBytes = buildDelegationSigningBytesV1({
      version: leafRes.value.version,
      id: leafRes.value.id,
      issuer: leafRes.value.issuer,
      subject: leafRes.value.subject,
      scopes: leafRes.value.scopes,
      not_before: leafRes.value.not_before,
      expires_at: leafRes.value.expires_at,
      prf: leafRes.value.prf,
    });
    expect(ml_dsa65.verify(leafSigBytes.value, leafSigningBytes, d2.kp.rawPublicKey)).toBe(true);

    // Reject each widening axis
    const wideningAttempts: readonly (readonly DelegationScopeV1[])[] = [
      // Widen capability back to wildcard
      [{ capability: "email:send:*", requires_approval: true, max_per_hour: 10, max_per_day: 50 }],
      // Relax requires_approval true -> false
      [{ capability: "deal:commit", requires_approval: false, max_amount_minor: 25_000, currency: "USD" }],
      // Exceed monetary cap (100_001 > 100_000)
      [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 100_001, currency: "USD" }],
      // Switch currency USD -> EUR
      [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 10_000, currency: "EUR" }],
      // Drop monetary cap entirely
      [{ capability: "deal:commit", requires_approval: true }],
      // Exceed hourly rate limit (21 > 20)
      [{ capability: "email:send:bot@example.com", requires_approval: true, max_per_hour: 21, max_per_day: 50 }],
      // Exceed daily rate limit (101 > 100)
      [{ capability: "email:send:bot@example.com", requires_approval: true, max_per_hour: 10, max_per_day: 101 }],
      // Introduce unrelated domain
      [{ capability: "payment:authorize", requires_approval: true, max_amount_minor: 1_000, currency: "USD" }],
    ];

    for (let i = 0; i < wideningAttempts.length; i += 1) {
      const badScopes = wideningAttempts[i];
      if (badScopes === undefined) continue;
      const badLeaf = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: `01JQX8A000000000000000010${i}`,
          issuer: d2.did,
          subject: agent.did,
          scopes: badScopes,
          not_before: NOW - 100,
          expires_at: NOW + 2_000,
          prf: midDigest,
        },
        d2.kp.privateKey,
      );
      expect(badLeaf.ok).toBe(true);
      if (!badLeaf.ok) return;

      const res = await verifyDelegationChain({
        leaf: badLeaf.value,
        parents: [midRes.value, rootRes.value],
        resolveIssuerKey: resolver,
        trustedRoots: new Set([owner.did]),
        nowUnixSecs: NOW,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("SCOPE_ATTENUATION_VIOLATION");
      }
    }
  });

  it("chain_window_attenuation_monotone: 3-hop chain enforces transitive [not_before, expires_at] containment and rejects expiry or not_before widening", async () => {
    const owner = await makeActorFromSeed("owner-w", 0xb1);
    const d1 = await makeActorFromSeed("d1-w", 0xb2);
    const agent = await makeActorFromSeed("agent-w", 0xb3);
    const resolver = makeResolver([owner, d1, agent]);

    const rootRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8B0000000000000000001",
        issuer: owner.did,
        subject: d1.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(rootRes.ok).toBe(true);
    if (!rootRes.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootRes.value);

    // Child starts earlier than parent (not_before < parent.not_before)
    const earlyChild = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8B0000000000000000002",
        issuer: d1.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 101,
        expires_at: NOW + 500,
        prf: rootDigest,
      },
      d1.kp.privateKey,
    );
    expect(earlyChild.ok).toBe(true);
    if (!earlyChild.ok) return;
    const earlyRes = await verifyDelegationChain({
      leaf: earlyChild.value,
      parents: [rootRes.value],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(earlyRes.ok).toBe(false);
    if (!earlyRes.ok) expect(earlyRes.error.code).toBe("WINDOW_ATTENUATION_VIOLATION");

    // Child expires later than parent (expires_at > parent.expires_at)
    const lateChild = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8B0000000000000000003",
        issuer: d1.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 50,
        expires_at: NOW + 1_001,
        prf: rootDigest,
      },
      d1.kp.privateKey,
    );
    expect(lateChild.ok).toBe(true);
    if (!lateChild.ok) return;
    const lateRes = await verifyDelegationChain({
      leaf: lateChild.value,
      parents: [rootRes.value],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(lateRes.ok).toBe(false);
    if (!lateRes.ok) expect(lateRes.error.code).toBe("WINDOW_ATTENUATION_VIOLATION");
  });

  it("chain_bounded_depth_and_acyclic: accepts depth-1..4 chains and rejects depth-5 chains, prf cycles, and duplicate parent proofs", async () => {
    const actors = [
      await makeActorFromSeed("d0", 0xc0),
      await makeActorFromSeed("d1", 0xc1),
      await makeActorFromSeed("d2", 0xc2),
      await makeActorFromSeed("d3", 0xc3),
      await makeActorFromSeed("d4", 0xc4),
      await makeActorFromSeed("d5", 0xc5),
    ];
    const resolver = makeResolver(actors);

    const chainRecords: DelegationRecordV1[] = [];
    let prevDigest: string | undefined;
    for (let hop = 0; hop < 5; hop += 1) {
      const iss = actors[hop];
      const sub = actors[hop + 1];
      if (iss === undefined || sub === undefined) throw new Error("missing actor");
      const recRes = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: `01JQX8C000000000000000000${hop}`,
          issuer: iss.did,
          subject: sub.did,
          scopes: [{ capability: "deal:propose", requires_approval: false }],
          not_before: NOW - 500 + hop * 10,
          expires_at: NOW + 5_000 - hop * 10,
          ...(prevDigest !== undefined ? { prf: prevDigest } : {}),
        },
        iss.kp.privateKey,
      );
      expect(recRes.ok).toBe(true);
      if (!recRes.ok) return;
      chainRecords.push(recRes.value);
      prevDigest = await computeDelegationDigestV1(recRes.value);
    }

    const rootActor = actors[0];
    const depth4Leaf = chainRecords[3];
    const depth5Leaf = chainRecords[4];
    if (rootActor === undefined || depth4Leaf === undefined || depth5Leaf === undefined) return;

    // Depth 4 succeeds (exact upper bound)
    const d4Res = await verifyDelegationChain({
      leaf: depth4Leaf,
      parents: chainRecords.slice(0, 3),
      resolveIssuerKey: resolver,
      trustedRoots: new Set([rootActor.did]),
      nowUnixSecs: NOW,
    });
    expect(d4Res.ok).toBe(true);
    if (d4Res.ok) {
      expect(d4Res.value.depth).toBe(4);
      expect(new Set(d4Res.value.digests).size).toBe(4);
    }

    // Depth 5 rejects with CHAIN_TOO_DEEP
    const d5Res = await verifyDelegationChain({
      leaf: depth5Leaf,
      parents: chainRecords.slice(0, 4),
      resolveIssuerKey: resolver,
      trustedRoots: new Set([rootActor.did]),
      nowUnixSecs: NOW,
    });
    expect(d5Res.ok).toBe(false);
    if (!d5Res.ok) {
      expect(d5Res.error.code).toBe("CHAIN_TOO_DEEP");
    }

    // Duplicate parent proof in array rejects with DUPLICATE_PARENT_PROOF
    const dupRes = await verifyDelegationChain({
      leaf: depth4Leaf,
      parents: [chainRecords[0], chainRecords[0], chainRecords[1], chainRecords[2]],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([rootActor.did]),
      nowUnixSecs: NOW,
    });
    expect(dupRes.ok).toBe(false);
    if (!dupRes.ok) {
      expect(dupRes.error.code).toBe("DUPLICATE_PARENT_PROOF");
    }
  });

  it("prf_walk_rejects_cycle_and_overflow: prf cycle and depth-5 chain always fail closed without hanging", async () => {
    const a1 = await makeActorFromSeed("cyc1", 0xd1);
    const a2 = await makeActorFromSeed("cyc2", 0xd2);
    const resolver = makeResolver([a1, a2]);

    const fakePrf = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const nodeARes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8D0000000000000000001",
        issuer: a1.did,
        subject: a2.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
        prf: fakePrf,
      },
      a1.kp.privateKey,
    );
    expect(nodeARes.ok).toBe(true);
    if (!nodeARes.ok) return;

    // Self-loop via adversarial parentStore pointing nodeA.prf -> nodeA
    const selfLoopStore = new Map<string, DelegationRecordV1>([[fakePrf, nodeARes.value]]);
    const selfLoopRes = await verifyDelegationChain({
      leaf: nodeARes.value,
      parents: selfLoopStore,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([a1.did]),
      nowUnixSecs: NOW,
    });
    expect(selfLoopRes.ok).toBe(false);
    if (!selfLoopRes.ok) {
      expect(selfLoopRes.error.code).toBe("CYCLE_DETECTED");
    }

    // 2-node cycle: nodeB -> nodeA -> nodeB via adversarial parentStore
    const nodeADigest = await computeDelegationDigestV1(nodeARes.value);
    const nodeBRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8D0000000000000000002",
        issuer: a2.did,
        subject: a1.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 50,
        expires_at: NOW + 500,
        prf: nodeADigest,
      },
      a2.kp.privateKey,
    );
    expect(nodeBRes.ok).toBe(true);
    if (!nodeBRes.ok) return;

    const twoCycleStore = new Map<string, DelegationRecordV1>([
      [nodeADigest, nodeARes.value],
      [fakePrf, nodeBRes.value],
    ]);
    const twoCycleRes = await verifyDelegationChain({
      leaf: nodeBRes.value,
      parents: twoCycleStore,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([a1.did]),
      nowUnixSecs: NOW,
    });
    expect(twoCycleRes.ok).toBe(false);
    if (!twoCycleRes.ok) {
      expect(twoCycleRes.error.code).toBe("CYCLE_DETECTED");
    }
  });

  it("approval_digest_binding_sound: approval for action_digest_1 never authorizes action_digest_2 or tampered payload", async () => {
    const owner = await makeActorFromSeed("owner-ad", 0xe1);
    const agent = await makeActorFromSeed("agent-ad", 0xe2);
    const resolver = makeResolver([owner, agent]);

    const dlgRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8E0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 50_000, currency: "USD" }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    const chainRes = await verifyDelegationChain({
      leaf: dlgRes.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(chainRes.ok).toBe(true);
    if (!chainRes.ok) return;

    const digest1 = await computeActionDigestV1({ deal: "A", amount_minor: 10_000 });
    const digest2 = await computeActionDigestV1({ deal: "A", amount_minor: 49_000 });
    expect(digest1).not.toBe(digest2);

    const approvalRes = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8E0000000000000000002",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: chainRes.value.leafDigest,
        action_kind: "deal:commit",
        action_digest: digest1,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "nonce_digest_binding_000000000001",
      },
      owner.kp.privateKey,
      owner.kp.rawPublicKey,
    );
    expect(approvalRes.ok).toBe(true);
    if (!approvalRes.ok) return;

    // Exact digest1 succeeds
    const okRes = await verifyOwnerApproval({
      approval: approvalRes.value,
      verifiedDelegation: chainRes.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: digest1,
      actionAmountMinor: 10_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(okRes.ok).toBe(true);

    // Different digest2 fails with ACTION_DIGEST_MISMATCH
    const badRes = await verifyOwnerApproval({
      approval: approvalRes.value,
      verifiedDelegation: chainRes.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: digest2,
      actionAmountMinor: 49_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.error.code).toBe("ACTION_DIGEST_MISMATCH");

    // Mutating approval.action_digest in-place to match digest2 fails SIGNATURE_INVALID
    const tampered = { ...approvalRes.value, action_digest: digest2 };
    const tamperedRes = await verifyOwnerApproval({
      approval: tampered,
      verifiedDelegation: chainRes.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: digest2,
      actionAmountMinor: 49_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(tamperedRes.ok).toBe(false);
    if (!tamperedRes.ok) expect(tamperedRes.error.code).toBe("SIGNATURE_INVALID");
  });

  it("approval_agent_binding_sound: approval for agent_1 never authorizes agent_2 or mismatched leaf subject", async () => {
    const owner = await makeActorFromSeed("owner-ag", 0xe3);
    const agent1 = await makeActorFromSeed("agent1-ag", 0xe4);
    const agent2 = await makeActorFromSeed("agent2-ag", 0xe5);
    const resolver = makeResolver([owner, agent1, agent2]);

    const dlg1 = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8F0000000000000000001",
        issuer: owner.did,
        subject: agent1.did,
        scopes: [{ capability: "email:send:a@example.com", requires_approval: true }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    const dlg2 = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8F0000000000000000002",
        issuer: owner.did,
        subject: agent2.did,
        scopes: [{ capability: "email:send:a@example.com", requires_approval: true }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(dlg1.ok && dlg2.ok).toBe(true);
    if (!dlg1.ok || !dlg2.ok) return;

    const chain1 = await verifyDelegationChain({
      leaf: dlg1.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    const chain2 = await verifyDelegationChain({
      leaf: dlg2.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(chain1.ok && chain2.ok).toBe(true);
    if (!chain1.ok || !chain2.ok) return;

    const actionDigest = await computeActionDigestV1({ mailbox: "a@example.com", body: "hi" });
    const approvalForAgent1 = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8F0000000000000000003",
        owner_did: owner.did,
        agent_did: agent1.did,
        delegation_digest: chain1.value.leafDigest,
        action_kind: "email:send",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "nonce_agent_binding_000000000001",
      },
      owner.kp.privateKey,
    );
    expect(approvalForAgent1.ok).toBe(true);
    if (!approvalForAgent1.ok) return;

    // Presenting agent1's approval under agent2's chain fails AGENT_DID_MISMATCH
    const swappedChainRes = await verifyOwnerApproval({
      approval: approvalForAgent1.value,
      verifiedDelegation: chain2.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "email:send",
      expectedActionDigest: actionDigest,
      actionResource: "a@example.com",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(swappedChainRes.ok).toBe(false);
    if (!swappedChainRes.ok) expect(swappedChainRes.error.code).toBe("AGENT_DID_MISMATCH");

    // Passing expectedAgentDid = agent2 under agent1's chain also fails AGENT_DID_MISMATCH
    const swappedExpectedRes = await verifyOwnerApproval({
      approval: approvalForAgent1.value,
      verifiedDelegation: chain1.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "email:send",
      expectedActionDigest: actionDigest,
      expectedAgentDid: agent2.did,
      actionResource: "a@example.com",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(swappedExpectedRes.ok).toBe(false);
    if (!swappedExpectedRes.ok) expect(swappedExpectedRes.error.code).toBe("AGENT_DID_MISMATCH");
  });

  it("approval_root_owner_and_no_escalation: approval requires exact root owner DID and never escalates beyond root owner scopes or monetary bounds", async () => {
    const owner = await makeActorFromSeed("owner-esc", 0xf1);
    const delegate = await makeActorFromSeed("del-esc", 0xf2);
    const agent = await makeActorFromSeed("agent-esc", 0xf3);
    const resolver = makeResolver([owner, delegate, agent]);

    const rootDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8G0000000000000000001",
        issuer: owner.did,
        subject: delegate.did,
        scopes: [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 50_000, currency: "USD" }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(rootDlg.ok).toBe(true);
    if (!rootDlg.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootDlg.value);

    const leafDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8G0000000000000000002",
        issuer: delegate.did,
        subject: agent.did,
        scopes: [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 20_000, currency: "USD" }],
        not_before: NOW - 50,
        expires_at: NOW + 500,
        prf: rootDigest,
      },
      delegate.kp.privateKey,
    );
    expect(leafDlg.ok).toBe(true);
    if (!leafDlg.ok) return;

    const chain = await verifyDelegationChain({
      leaf: leafDlg.value,
      parents: [rootDlg.value],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(chain.ok).toBe(true);
    if (!chain.ok) return;

    const actionDigest = await computeActionDigestV1({ action: "wire", amount_minor: 30_000 });

    // 1. Intermediate delegate signs approval as owner_did -> OWNER_DID_MISMATCH
    const delegateApproval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8G0000000000000000003",
        owner_did: delegate.did,
        agent_did: agent.did,
        delegation_digest: chain.value.leafDigest,
        action_kind: "deal:commit",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "nonce_wrong_root_owner_00000001",
      },
      delegate.kp.privateKey,
    );
    expect(delegateApproval.ok).toBe(true);
    if (!delegateApproval.ok) return;
    const wrongOwnerRes = await verifyOwnerApproval({
      approval: delegateApproval.value,
      verifiedDelegation: chain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: actionDigest,
      actionAmountMinor: 10_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(wrongOwnerRes.ok).toBe(false);
    if (!wrongOwnerRes.ok) expect(wrongOwnerRes.error.code).toBe("OWNER_DID_MISMATCH");

    // 2. Even root owner cannot authorize payment:authorize when delegation only covers deal:commit
    const ungrantedKindApproval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8G0000000000000000004",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: chain.value.leafDigest,
        action_kind: "payment:authorize",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "nonce_escalation_kind_000000002",
      },
      owner.kp.privateKey,
    );
    expect(ungrantedKindApproval.ok).toBe(true);
    if (!ungrantedKindApproval.ok) return;
    const ungrantedRes = await verifyOwnerApproval({
      approval: ungrantedKindApproval.value,
      verifiedDelegation: chain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "payment:authorize",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(ungrantedRes.ok).toBe(false);
    if (!ungrantedRes.ok) expect(ungrantedRes.error.code).toBe("SCOPE_NOT_AUTHORIZED");

    // 3. Monetary amount 30_000 > leaf cap 20_000 fails SCOPE_NOT_AUTHORIZED
    const overCapApproval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8G0000000000000000005",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: chain.value.leafDigest,
        action_kind: "deal:commit",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "nonce_over_monetary_cap_0000003",
      },
      owner.kp.privateKey,
    );
    expect(overCapApproval.ok).toBe(true);
    if (!overCapApproval.ok) return;
    const overCapRes = await verifyOwnerApproval({
      approval: overCapApproval.value,
      verifiedDelegation: chain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: actionDigest,
      actionAmountMinor: 30_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(overCapRes.ok).toBe(false);
    if (!overCapRes.ok) expect(overCapRes.error.code).toBe("SCOPE_NOT_AUTHORIZED");
  });

  it("approval_nonce_replay_rejected: replaying an already-consumed approval nonce fails closed with REPLAYED_NONCE", async () => {
    const owner = await makeActorFromSeed("owner-nr", 0xf4);
    const agent = await makeActorFromSeed("agent-nr", 0xf5);
    const resolver = makeResolver([owner, agent]);

    const dlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8H0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: true }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(dlg.ok).toBe(true);
    if (!dlg.ok) return;
    const chain = await verifyDelegationChain({
      leaf: dlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(chain.ok).toBe(true);
    if (!chain.ok) return;

    const actionDigest = await computeActionDigestV1({ msg: "execute once" });
    const approval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8H0000000000000000002",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: chain.value.leafDigest,
        action_kind: "relay:message",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 300,
        nonce: "single_use_nonce_0123456789abcdef",
      },
      owner.kp.privateKey,
    );
    expect(approval.ok).toBe(true);
    if (!approval.ok) return;

    const usedNonces = new Set<string>();
    const first = await verifyOwnerApproval({
      approval: approval.value,
      verifiedDelegation: chain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "relay:message",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces,
    });
    expect(first.ok).toBe(true);
    if (!first.ok) return;

    // Record consumed nonce atomically, then replay
    usedNonces.add(first.value.nonce);
    const replay = await verifyOwnerApproval({
      approval: approval.value,
      verifiedDelegation: chain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "relay:message",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces,
    });
    expect(replay.ok).toBe(false);
    if (!replay.ok) {
      expect(replay.error.code).toBe("REPLAYED_NONCE");
    }
  });

  it("enforces fail-closed schema validation, duplicate JSON key rejection, PQ-only alg, non-empty ctx rejection, and email UCAN bridge", async () => {
    const owner = await makeActorFromSeed("owner-sc", 0xf6);
    const agent = await makeActorFromSeed("agent-sc", 0xf7);
    const resolver = makeResolver([owner, agent]);

    const baseDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8J0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "email:send:ops@example.com", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
      owner.kp.rawPublicKey,
    );
    expect(baseDlg.ok).toBe(true);
    if (!baseDlg.ok) return;

    // 1. Unknown top-level field rejected
    const withExtra = { ...baseDlg.value, extra_field: true };
    const extraRes = validateDelegationV1(withExtra);
    expect(extraRes.ok).toBe(false);
    if (!extraRes.ok) expect(extraRes.error.code).toBe("UNKNOWN_FIELD");

    // 2. Duplicate JSON key rejected on raw JSON parse
    const dupJson = `{"version":"layr0-delegation-v1","version":"layr0-delegation-v1"}`;
    const dupJsonRes = parseDelegationV1Json(dupJson);
    expect(dupJsonRes.ok).toBe(false);
    if (!dupJsonRes.ok) expect(dupJsonRes.error.code).toBe("DUPLICATE_JSON_KEY");

    const dupApprovalRes = parseApprovalV1Json(
      `{"version":"layr0-approval-v1","nonce":"a","nonce":"b"}`,
    );
    expect(dupApprovalRes.ok).toBe(false);
    if (!dupApprovalRes.ok) expect(dupApprovalRes.error.code).toBe("DUPLICATE_JSON_KEY");

    // 3. Classical & non-ML-DSA-65 algorithms rejected
    for (const badAlg of ["Ed25519", "ES256", "RS256", "ML-DSA-44", "ML-DSA-87"]) {
      const badAlgDlg = {
        ...baseDlg.value,
        sig: { alg: badAlg, value: baseDlg.value.sig.value },
      };
      const algRes = validateDelegationV1(badAlgDlg);
      expect(algRes.ok).toBe(false);
      if (!algRes.ok) expect(algRes.error.code).toBe("UNSUPPORTED_ALG");
    }

    // 4. Non-empty ML-DSA-65 context string rejected (INV-1)
    const nobleKp = ml_dsa65.keygen(new Uint8Array(32).fill(0xf6));
    const signingBytes = buildDelegationSigningBytesV1({
      version: baseDlg.value.version,
      id: baseDlg.value.id,
      issuer: baseDlg.value.issuer,
      subject: baseDlg.value.subject,
      scopes: baseDlg.value.scopes,
      not_before: baseDlg.value.not_before,
      expires_at: baseDlg.value.expires_at,
    });
    const nonEmptyCtxSig = ml_dsa65.sign(signingBytes, nobleKp.secretKey, {
      context: utf8Encode("non-empty"),
    });
    const nonEmptyCtxDlg: DelegationRecordV1 = {
      ...baseDlg.value,
      sig: { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(nonEmptyCtxSig) },
    };
    const ctxRes = await verifyDelegationChain({
      leaf: nonEmptyCtxDlg,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(ctxRes.ok).toBe(false);
    if (!ctxRes.ok) expect(ctxRes.error.code).toBe("SIGNATURE_INVALID");

    // 5. Wrong sig.kid fails KID_MISMATCH
    const wrongKidDlg: DelegationRecordV1 = {
      ...baseDlg.value,
      sig: { ...baseDlg.value.sig, kid: agent.kidB58 },
    };
    const kidRes = await verifyDelegationChain({
      leaf: wrongKidDlg,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(kidRes.ok).toBe(false);
    if (!kidRes.ok) expect(kidRes.error.code).toBe("KID_MISMATCH");

    // 6. Untrusted root fails UNTRUSTED_ROOT
    const untrustedRes = await verifyDelegationChain({
      leaf: baseDlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([agent.did]),
      nowUnixSecs: NOW,
    });
    expect(untrustedRes.ok).toBe(false);
    if (!untrustedRes.ok) expect(untrustedRes.error.code).toBe("UNTRUSTED_ROOT");

    // 7. Bridge helper projects email:send:<mailbox> to X-MM-Proof v4 UCAN policy
    const firstScope = baseDlg.value.scopes[0];
    expect(firstScope).toBeDefined();
    if (firstScope !== undefined) {
      const bridgeRes = emailScopeToUcanPolicy(firstScope);
      expect(bridgeRes).toEqual({
        ok: true,
        value: { cmd: "/email/send", pol: [["==", ".from", "ops@example.com"]] },
      });
    }
    const wildcardEmailBridge = emailScopeToUcanPolicy({
      capability: "email:send:*",
      requires_approval: false,
    });
    expect(wildcardEmailBridge.ok).toBe(false);
  });

  it("rejects broken chain, missing/mismatched parent, expired/not-yet-valid windows, duplicate capabilities, and cross-record signature reuse", async () => {
    const owner = await makeActorFromSeed("owner-adv", 0xd7);
    const d1 = await makeActorFromSeed("d1-adv", 0xd8);
    const agent = await makeActorFromSeed("agent-adv", 0xd9);
    const resolver = makeResolver([owner, d1, agent]);

    // Duplicate capability rejected on schema validation
    const dupCapRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8K0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [
          { capability: "deal:commit", requires_approval: true },
          { capability: "deal:commit", requires_approval: false },
        ],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(dupCapRes.ok).toBe(false);
    if (!dupCapRes.ok) expect(dupCapRes.error.code).toBe("DUPLICATE_CAPABILITY");

    const rootDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8K0000000000000000002",
        issuer: owner.did,
        subject: d1.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(rootDlg.ok).toBe(true);
    if (!rootDlg.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootDlg.value);

    // Not-yet-valid delegation
    const notYetRes = await verifyDelegationChain({
      leaf: rootDlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW - 101,
    });
    expect(notYetRes.ok).toBe(false);
    if (!notYetRes.ok) expect(notYetRes.error.code).toBe("NOT_YET_VALID");

    // Expired delegation
    const expiredRes = await verifyDelegationChain({
      leaf: rootDlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW + 1_001,
    });
    expect(expiredRes.ok).toBe(false);
    if (!expiredRes.ok) expect(expiredRes.error.code).toBe("EXPIRED");

    // Broken chain: child.issuer (agent) != parent.subject (d1)
    const brokenChild = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8K0000000000000000003",
        issuer: agent.did,
        subject: owner.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 50,
        expires_at: NOW + 500,
        prf: rootDigest,
      },
      agent.kp.privateKey,
    );
    expect(brokenChild.ok).toBe(true);
    if (!brokenChild.ok) return;

    const brokenRes = await verifyDelegationChain({
      leaf: brokenChild.value,
      parents: [rootDlg.value],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(brokenRes.ok).toBe(false);
    if (!brokenRes.ok) expect(brokenRes.error.code).toBe("BROKEN_CHAIN");

    // Missing parent proof
    const missingParentRes = await verifyDelegationChain({
      leaf: brokenChild.value,
      parents: [],
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(missingParentRes.ok).toBe(false);
    if (!missingParentRes.ok) expect(missingParentRes.error.code).toBe("MISSING_PARENT_PROOF");

    // Parent digest mismatch in explicit Map
    const wrongParent = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX8K0000000000000000004",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(wrongParent.ok).toBe(true);
    if (!wrongParent.ok) return;
    const mismatchRes = await verifyDelegationChain({
      leaf: brokenChild.value,
      parents: new Map([[rootDigest, wrongParent.value]]),
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(mismatchRes.ok).toBe(false);
    if (!mismatchRes.ok) expect(mismatchRes.error.code).toBe("PARENT_DIGEST_MISMATCH");

    // Approval negative checks: delegation_digest mismatch, action_kind mismatch, not-yet-valid, cross-type sig reuse
    const validChain = await verifyDelegationChain({
      leaf: wrongParent.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(validChain.ok).toBe(true);
    if (!validChain.ok) return;

    const actionDigest = await computeActionDigestV1({ msg: "hello" });
    const goodApproval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX8K0000000000000000005",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: validChain.value.leafDigest,
        action_kind: "relay:message",
        action_digest: actionDigest,
        issued_at: NOW,
        expires_at: NOW + 60,
        nonce: "nonce_adv_checks_0123456789abcdef",
      },
      owner.kp.privateKey,
    );
    expect(goodApproval.ok).toBe(true);
    if (!goodApproval.ok) return;

    const wrongDlgDigest = await verifyOwnerApproval({
      approval: {
        ...goodApproval.value,
        delegation_digest: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      },
      verifiedDelegation: validChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "relay:message",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(wrongDlgDigest.ok).toBe(false);
    if (!wrongDlgDigest.ok) expect(wrongDlgDigest.error.code).toBe("DELEGATION_DIGEST_MISMATCH");

    const wrongKind = await verifyOwnerApproval({
      approval: goodApproval.value,
      verifiedDelegation: validChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(wrongKind.ok).toBe(false);
    if (!wrongKind.ok) expect(wrongKind.error.code).toBe("ACTION_KIND_MISMATCH");

    const notYetApproval = await verifyOwnerApproval({
      approval: goodApproval.value,
      verifiedDelegation: validChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "relay:message",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW - 1,
      usedNonces: new Set(),
    });
    expect(notYetApproval.ok).toBe(false);
    if (!notYetApproval.ok) expect(notYetApproval.error.code).toBe("NOT_YET_VALID");

    // Cross-record signature reuse: delegation sig transplanted onto approval fails SIGNATURE_INVALID
    const crossSigReuse = await verifyOwnerApproval({
      approval: { ...goodApproval.value, sig: wrongParent.value.sig },
      verifiedDelegation: validChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "relay:message",
      expectedActionDigest: actionDigest,
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(crossSigReuse.ok).toBe(false);
    if (!crossSigReuse.ok) expect(crossSigReuse.error.code).toBe("SIGNATURE_INVALID");
  });

  it("P1-1: rejects __proto__ prototype injection in JSON/object parsing and prevents computeActionDigestV1 collisions", async () => {
    const validVec = goldenVectors.valid_delegation_chains[0];
    const validApprVec = goldenVectors.valid_approvals[0];
    expect(validVec).toBeDefined();
    expect(validApprVec).toBeDefined();
    if (validVec === undefined || validApprVec === undefined) return;

    const validDlgJson = JSON.stringify(validVec.leaf);
    const validApprJson = JSON.stringify(validApprVec.approval);

    // 1. Primitive __proto__ injected into delegation JSON -> UNKNOWN_FIELD
    const primProtoDlg = `{"__proto__":"smuggled",${validDlgJson.slice(1)}`;
    const primRes = parseDelegationV1Json(primProtoDlg);
    expect(primRes.ok).toBe(false);
    if (!primRes.ok) expect(primRes.error.code).toBe("UNKNOWN_FIELD");

    // 2. Object __proto__ injected into delegation JSON -> UNKNOWN_FIELD
    const objProtoDlg = `{"__proto__":{"evil_extra":true,"not_before":0},${validDlgJson.slice(1)}`;
    const objRes = parseDelegationV1Json(objProtoDlg);
    expect(objRes.ok).toBe(false);
    if (!objRes.ok) expect(objRes.error.code).toBe("UNKNOWN_FIELD");

    // 3. Required field moved inside __proto__ -> UNKNOWN_FIELD
    const parsedValid = parseJsonNoDuplicateKeys(validDlgJson);
    expect(parsedValid.ok).toBe(true);
    if (!parsedValid.ok || typeof parsedValid.value !== "object" || parsedValid.value === null || Array.isArray(parsedValid.value)) return;
    const withoutNbf = Object.fromEntries(
      Object.entries(parsedValid.value).filter(([k]) => k !== "not_before"),
    );
    const smuggledNbfJson = `{"__proto__":{"not_before":1770000000,"smuggled":123},${JSON.stringify(withoutNbf).slice(1)}`;
    const smuggledRes = parseDelegationV1Json(smuggledNbfJson);
    expect(smuggledRes.ok).toBe(false);
    if (!smuggledRes.ok) expect(smuggledRes.error.code).toBe("UNKNOWN_FIELD");

    // 4. Object __proto__ injected into approval JSON -> UNKNOWN_FIELD
    const protoApprJson = `{"__proto__":{"smuggled":true},${validApprJson.slice(1)}`;
    const apprRes = parseApprovalV1Json(protoApprJson);
    expect(apprRes.ok).toBe(false);
    if (!apprRes.ok) expect(apprRes.error.code).toBe("UNKNOWN_FIELD");

    // 5. Custom-prototype JS object rejected by validateDelegationV1
    const protoBacked: unknown = Object.create(validVec.leaf);
    const protoBackedRes = validateDelegationV1(protoBacked);
    expect(protoBackedRes.ok).toBe(false);
    if (!protoBackedRes.ok) expect(protoBackedRes.error.code).toBe("INVALID_JSON");

    // 6. computeActionDigestV1 MUST NOT collide between clean JSON and __proto__-injected JSON
    const cleanPayload = parseJsonNoDuplicateKeys('{"amount":100}');
    const pollutedPayload = parseJsonNoDuplicateKeys(
      '{"__proto__":{"counterparty":"evil"},"amount":100}',
    );
    expect(cleanPayload.ok && pollutedPayload.ok).toBe(true);
    if (!cleanPayload.ok || !pollutedPayload.ok) return;
    expect(typeof pollutedPayload.value === "object" && pollutedPayload.value !== null).toBe(true);
    if (typeof pollutedPayload.value !== "object" || pollutedPayload.value === null) return;
    expect(Object.getPrototypeOf(pollutedPayload.value)).toBe(Object.prototype);
    expect(Object.hasOwn(pollutedPayload.value, "__proto__")).toBe(true);
    const dClean = await computeActionDigestV1(cleanPayload.value);
    const dPolluted = await computeActionDigestV1(pollutedPayload.value);
    expect(dClean).not.toBe(dPolluted);
  });

  it("P1-2: verifyOwnerApproval rejects expired or not-yet-valid cached VerifiedDelegationChainV1 even when approval is unexpired", async () => {
    const owner = await makeActorFromSeed("owner-p12", 0x91);
    const agent = await makeActorFromSeed("agent-p12", 0x92);
    const resolver = makeResolver([owner, agent]);

    // Delegation valid in [NOW - 100, NOW + 100]
    const dlgRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9A0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "deal:commit", requires_approval: true, max_amount_minor: 50_000, currency: "USD" }],
        not_before: NOW - 100,
        expires_at: NOW + 100,
      },
      owner.kp.privateKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    // Verify delegation while currently valid at NOW
    const cachedChain = await verifyDelegationChain({
      leaf: dlgRes.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(cachedChain.ok).toBe(true);
    if (!cachedChain.ok) return;

    // Approval valid in [NOW - 500, NOW + 1000] (still valid at NOW + 500 and NOW - 200!)
    const actionDigest = await computeActionDigestV1({ deal: "stale-chain" });
    const approvalRes = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX9A0000000000000000002",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: cachedChain.value.leafDigest,
        action_kind: "deal:commit",
        action_digest: actionDigest,
        issued_at: NOW - 500,
        expires_at: NOW + 1_000,
        nonce: "nonce_stale_delegation_check_0001",
      },
      owner.kp.privateKey,
    );
    expect(approvalRes.ok).toBe(true);
    if (!approvalRes.ok) return;

    // At NOW + 500, approval is unexpired, but cached delegation expired 400s ago -> EXPIRED!
    const expiredDlgRes = await verifyOwnerApproval({
      approval: approvalRes.value,
      verifiedDelegation: cachedChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: actionDigest,
      actionAmountMinor: 10_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW + 500,
      usedNonces: new Set(),
    });
    expect(expiredDlgRes.ok).toBe(false);
    if (!expiredDlgRes.ok) expect(expiredDlgRes.error.code).toBe("EXPIRED");

    // At NOW - 200, approval is valid, but cached delegation is not yet valid -> NOT_YET_VALID!
    const notYetDlgRes = await verifyOwnerApproval({
      approval: approvalRes.value,
      verifiedDelegation: cachedChain.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "deal:commit",
      expectedActionDigest: actionDigest,
      actionAmountMinor: 10_000,
      actionCurrency: "USD",
      nowUnixSecs: NOW - 200,
      usedNonces: new Set(),
    });
    expect(notYetDlgRes.ok).toBe(false);
    if (!notYetDlgRes.ok) expect(notYetDlgRes.error.code).toBe("NOT_YET_VALID");
  });

  it("P2-1: toggling optional sig.kid cannot malleate delegation_digest and mutating sig.kid fails KID_MISMATCH", async () => {
    const owner = await makeActorFromSeed("owner-p21", 0x93);
    const agent = await makeActorFromSeed("agent-p21", 0x94);
    const resolver = makeResolver([owner, agent]);

    const withKidRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9B0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
      owner.kp.rawPublicKey,
    );
    expect(withKidRes.ok).toBe(true);
    if (!withKidRes.ok) return;

    const withoutKid: DelegationRecordV1 = {
      ...withKidRes.value,
      sig: { alg: MLDSA65_ALG_V1, value: withKidRes.value.sig.value },
    };

    const digestWithKid = await computeDelegationDigestV1(withKidRes.value);
    const digestWithoutKid = await computeDelegationDigestV1(withoutKid);
    expect(digestWithKid).toBe(digestWithoutKid);

    // Mutating sig.kid to a different key fails KID_MISMATCH
    const badKid: DelegationRecordV1 = {
      ...withKidRes.value,
      sig: { alg: MLDSA65_ALG_V1, value: withKidRes.value.sig.value, kid: agent.kidB58 },
    };
    const badKidRes = await verifyDelegationChain({
      leaf: badKid,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: NOW,
    });
    expect(badKidRes.ok).toBe(false);
    if (!badKidRes.ok) expect(badKidRes.error.code).toBe("KID_MISMATCH");
  });

  it("P2-3: supports multi-key rotation without sig.kid, enforces !deactivated in createWebvhKeyResolver, and rejects malformed did:webvh", async () => {
    const ownerOld = await makeActorFromSeed("owner-rot-old", 0x95);
    const ownerNew = await makeActorFromSeed("owner-rot-new", 0x96);
    const agent = await makeActorFromSeed("agent-rot", 0x97);

    // Sign delegation with ownerNew WITHOUT sig.kid
    const rotatedDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9C0000000000000000001",
        issuer: ownerOld.did,
        subject: agent.did,
        scopes: [{ capability: "relay:message:*", requires_approval: false }],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      ownerNew.kp.privateKey,
    );
    expect(rotatedDlg.ok).toBe(true);
    if (!rotatedDlg.ok) return;

    // Multi-key resolver returning [oldPk, newPk] verifies cleanly
    const makeLog = (did: string, keys: readonly Uint8Array[], deactivated: boolean): VerifiedDidLog => ({
      did,
      scid: "fixture-scid",
      latestVersionId: "2-fixture",
      versions: [],
      deactivated,
      portable: false,
      currentMlDsa65Keys: keys,
    });

    const activeDidResolver: DidResolver = {
      resolve(did: string) {
        if (did === ownerOld.did) {
          return Promise.resolve(ok(makeLog(did, [ownerOld.kp.rawPublicKey, ownerNew.kp.rawPublicKey], false)));
        }
        return Promise.resolve(err(webvhUnavailableErr("unknown")));
      },
    };
    const activeRes = await verifyDelegationChain({
      leaf: rotatedDlg.value,
      resolveIssuerKey: createWebvhKeyResolver(activeDidResolver, NOW),
      trustedRoots: new Set([ownerOld.did]),
      nowUnixSecs: NOW,
    });
    expect(activeRes.ok).toBe(true);

    // Deactivated DID fails closed with UNKNOWN_ISSUER
    const deactivatedDidResolver: DidResolver = {
      resolve(did: string) {
        if (did === ownerOld.did) {
          return Promise.resolve(ok(makeLog(did, [ownerNew.kp.rawPublicKey], true)));
        }
        return Promise.resolve(err(webvhUnavailableErr("unknown")));
      },
    };
    const deactRes = await verifyDelegationChain({
      leaf: rotatedDlg.value,
      resolveIssuerKey: createWebvhKeyResolver(deactivatedDidResolver, NOW),
      trustedRoots: new Set([ownerOld.did]),
      nowUnixSecs: NOW,
    });
    expect(deactRes.ok).toBe(false);
    if (!deactRes.ok) expect(deactRes.error.code).toBe("UNKNOWN_ISSUER");

    // Tight parseWebvhDid rejects @, whitespace, CR/LF, NUL, non-ASCII, and lone surrogates
    const scid = ownerOld.did.split(":")[2] ?? "";
    const badDids = [
      `did:webvh:${scid}:evil.com@owner.example.com`,
      `did:webvh:${scid}:owner.example.com:path with space`,
      `did:webvh:${scid}:owner.example.com\r\n`,
      `did:webvh:${scid}:owner.example.com\x00`,
      `did:webvh:${scid}:owner.example.com:café`,
      `did:webvh:${scid}:owner.example.com:\uD800`,
    ];
    for (const bad of badDids) {
      expect(parseWebvhDid(bad).ok).toBe(false);
    }
  });

  it("P2-4 & P3: rejects semantic duplicate capabilities, wildcard actionResource, bad email mailboxes, excessive parents, post-signature nonce oracle, and timestamp overflow", async () => {
    const owner = await makeActorFromSeed("owner-p24", 0x98);
    const owner2 = await makeActorFromSeed("owner2-p24", 0x99);
    const agent = await makeActorFromSeed("agent-p24", 0x9a);
    const resolver = makeResolver([owner, owner2, agent]);

    // 1. Semantic duplicate capability: deal:commit vs deal:commit:* -> DUPLICATE_CAPABILITY
    const semDupRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9D0000000000000000001",
        issuer: owner.did,
        subject: agent.did,
        scopes: [
          { capability: "deal:commit", requires_approval: true, max_amount_minor: 100, currency: "USD" },
          { capability: "deal:commit:*", requires_approval: false },
        ],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(semDupRes.ok).toBe(false);
    if (!semDupRes.ok) expect(semDupRes.error.code).toBe("DUPLICATE_CAPABILITY");

    // 2. Email case-insensitive semantic duplicate -> DUPLICATE_CAPABILITY
    const emailDupRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9D0000000000000000002",
        issuer: owner.did,
        subject: agent.did,
        scopes: [
          { capability: "email:send:Ops@Example.com", requires_approval: true },
          { capability: "email:send:ops@example.com", requires_approval: false },
        ],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(emailDupRes.ok).toBe(false);
    if (!emailDupRes.ok) expect(emailDupRes.error.code).toBe("DUPLICATE_CAPABILITY");

    // 3. Invalid email mailboxes rejected in parseCapabilityV1 & emailScopeToUcanPolicy
    for (const badMailbox of ["@", "a@", "@b", "a@b@c", "a@nodot"]) {
      expect(parseCapabilityV1(`email:send:${badMailbox}`).ok).toBe(false);
      expect(
        emailScopeToUcanPolicy({ capability: `email:send:${badMailbox}`, requires_approval: false }).ok,
      ).toBe(false);
    }

    // 4. Case-consistent email matching & wildcard actionResource rejection
    const mixedCaseScope: DelegationScopeV1 = {
      capability: "email:send:Ops@Example.com",
      requires_approval: true,
    };
    expect(isCapabilityAttenuatedV1("email:send:ops@example.com", mixedCaseScope.capability)).toBe(true);
    expect(findAuthorizingScopeV1([mixedCaseScope], "email:send", "ops@example.com")).toBeDefined();
    expect(
      findAuthorizingScopeV1([{ capability: "email:send:*", requires_approval: true }], "email:send", "*"),
    ).toBeUndefined();

    // 5. P3-1: excessive parents array (> 16) rejected; lazy Map ignores unrelated junk
    const baseDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9D0000000000000000003",
        issuer: owner.did,
        subject: agent.did,
        scopes: [mixedCaseScope],
        not_before: NOW - 100,
        expires_at: NOW + 1_000,
      },
      owner.kp.privateKey,
    );
    expect(baseDlg.ok).toBe(true);
    if (!baseDlg.ok) return;

    const tooManyParents = Array.from({ length: 17 }, () => baseDlg.value);
    const tooManyRes = await verifyDelegationChain({
      leaf: baseDlg.value,
      parents: tooManyParents,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did, owner2.did]),
      nowUnixSecs: NOW,
    });
    expect(tooManyRes.ok).toBe(false);
    if (!tooManyRes.ok) expect(tooManyRes.error.code).toBe("TOO_MANY_PARENT_PROOFS");

    const lazyMap = new Map<string, unknown>([["not-even-hex", { garbage: true }]]);
    const lazyRes = await verifyDelegationChain({
      leaf: baseDlg.value,
      parents: lazyMap,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did, owner2.did]),
      nowUnixSecs: NOW,
    });
    expect(lazyRes.ok).toBe(true);
    if (!lazyRes.ok) return;

    // 6. Multi-root isolation: owner2 in trustedRoots STILL cannot approve owner1's chain
    const actionDigest = await computeActionDigestV1({ mailbox: "ops@example.com" });
    const owner2Approval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX9D0000000000000000004",
        owner_did: owner2.did,
        agent_did: agent.did,
        delegation_digest: lazyRes.value.leafDigest,
        action_kind: "email:send",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 100,
        nonce: "nonce_multi_root_isolation_00001",
      },
      owner2.kp.privateKey,
    );
    expect(owner2Approval.ok).toBe(true);
    if (!owner2Approval.ok) return;
    const multiRootRes = await verifyOwnerApproval({
      approval: owner2Approval.value,
      verifiedDelegation: lazyRes.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "email:send",
      expectedActionDigest: actionDigest,
      actionResource: "ops@example.com",
      nowUnixSecs: NOW,
      usedNonces: new Set(),
    });
    expect(multiRootRes.ok).toBe(false);
    if (!multiRootRes.ok) expect(multiRootRes.error.code).toBe("OWNER_DID_MISMATCH");

    // 7. P3-2: forged signature with an already-consumed nonce fails SIGNATURE_INVALID (no nonce oracle)
    const realApproval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX9D0000000000000000005",
        owner_did: owner.did,
        agent_did: agent.did,
        delegation_digest: lazyRes.value.leafDigest,
        action_kind: "email:send",
        action_digest: actionDigest,
        issued_at: NOW - 10,
        expires_at: NOW + 100,
        nonce: "nonce_already_consumed_secret_01",
      },
      owner.kp.privateKey,
    );
    expect(realApproval.ok).toBe(true);
    if (!realApproval.ok) return;

    const forgedSigBytes = new Uint8Array(3309).fill(0x42);
    const forgedApproval = {
      ...realApproval.value,
      sig: { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(forgedSigBytes) },
    };
    const oracleCheck = await verifyOwnerApproval({
      approval: forgedApproval,
      verifiedDelegation: lazyRes.value,
      resolveOwnerKey: resolver,
      expectedActionKind: "email:send",
      expectedActionDigest: actionDigest,
      actionResource: "ops@example.com",
      nowUnixSecs: NOW,
      usedNonces: new Set([realApproval.value.nonce]),
    });
    expect(oracleCheck.ok).toBe(false);
    if (!oracleCheck.ok) expect(oracleCheck.error.code).toBe("SIGNATURE_INVALID");

    // 8. P3-3: overflow-safe timestamp subtraction near Number.MAX_SAFE_INTEGER
    const maxSafe = Number.MAX_SAFE_INTEGER;
    const highTsDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX9D0000000000000000006",
        issuer: owner.did,
        subject: agent.did,
        scopes: [mixedCaseScope],
        not_before: maxSafe - 100,
        expires_at: maxSafe - 10,
      },
      owner.kp.privateKey,
    );
    expect(highTsDlg.ok).toBe(true);
    if (!highTsDlg.ok) return;

    const exactSkewOk = await verifyDelegationChain({
      leaf: highTsDlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: maxSafe,
      clockSkewSecs: 10,
    });
    expect(exactSkewOk.ok).toBe(true);

    const exactSkewExpired = await verifyDelegationChain({
      leaf: highTsDlg.value,
      resolveIssuerKey: resolver,
      trustedRoots: new Set([owner.did]),
      nowUnixSecs: maxSafe,
      clockSkewSecs: 9,
    });
    expect(exactSkewExpired.ok).toBe(false);
    if (!exactSkewExpired.ok) expect(exactSkewExpired.error.code).toBe("EXPIRED");
  });
});
