/**
 * Real-`workerd` integration & adversarial tests for `mmv2-ingress` verification
 * of incoming `layr0-delegation-v1` (`X-MM-Delegation*`) and `layr0-approval-v1`
 * (`X-MM-Approval*`) headers against `TRUSTED_DELEGATION_ROOTS`.
 *
 * Verifies:
 * - Full outbound `signServiceClaim` -> inbound `processInboundEmail` roundtrip
 * - Multi-hop delegation + approval inbound verification
 * - 100% backward compatibility when owner delegation headers are absent
 * - Fail-closed trust tier invariant: invalid/untrusted/expired/mismatched/replayed
 *   owner headers NEVER upgrade trust_tier and NEVER drop valid X-MM-Proof v4
 */

import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { validateUntrustedEmailEnvelope } from "../../src/ingress/envelope.ts";
import type { IngressQueueMessage } from "../../src/ingress/store.ts";
import {
  processInboundEmail,
  type InboundEmailInput,
  type IngressEnv,
} from "../../src/ingress/worker.ts";
import { hexEncodeLower, utf8Encode } from "../../src/proof/bytes.ts";
import { computeMmBodyV1Hash } from "../../src/proof/canon.ts";
import {
  computeEmailSendActionDigestV1,
  EMAIL_SEND_ACTION_KIND_V1,
  encodeOwnerApprovalHeadersV1,
  encodeOwnerDelegationHeadersV1,
} from "../../src/proof/delegation-headers.ts";
import {
  APPROVAL_V1_VERSION,
  computeDelegationDigestV1,
  DELEGATION_V1_VERSION,
  signApprovalV1,
  signDelegationV1,
} from "../../src/proof/delegation-v1.ts";
import type { OrderedHeader } from "../../src/proof/mm-proof.ts";
import {
  buildValidV4Fixture,
  buildWebvhIdentity,
  makeInMemoryResolver,
  type BuiltWebvhIdentity,
} from "../proof/helpers.ts";

function makeResolverFromIdentities(identities: readonly BuiltWebvhIdentity[]) {
  return makeInMemoryResolver(new Map(identities.map((id) => [id.did, id.didJsonl])));
}

function bytesToStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

function makeFakeQueue() {
  const sent: IngressQueueMessage[] = [];
  const queue: Queue<IngressQueueMessage> = {
    async metrics() {
      return env.INGRESS_QUEUE.metrics();
    },
    async send(body, options) {
      sent.push(body);
      return env.INGRESS_QUEUE.send(body, options);
    },
    async sendBatch(messages, options) {
      const list = [...messages];
      for (const m of list) {
        sent.push(m.body);
      }
      return env.INGRESS_QUEUE.sendBatch(list, options);
    },
  };
  return { queue, sent };
}

function makeIngressEnv(queue: Queue<IngressQueueMessage>): IngressEnv {
  return {
    MAILBOX_DO: env.MAILBOX_DO,
    RAW_BUCKET: env.RAW_BUCKET,
    QUARANTINE_BUCKET: env.QUARANTINE_BUCKET,
    INGRESS_QUEUE: queue,
    DIRECTORY_URL: env.DIRECTORY_URL,
    ALLOWED_MAILBOXES: "*",
  };
}

function makeEmailInput(opts: {
  readonly from: string;
  readonly to: string;
  readonly rawBytes: Uint8Array;
}): InboundEmailInput {
  return {
    from: opts.from,
    to: opts.to,
    raw: bytesToStream(opts.rawBytes),
    rawSize: opts.rawBytes.byteLength,
    setReject() {
      // no-op in test
    },
  };
}

function buildRawEml(opts: {
  readonly from: string;
  readonly to: readonly string[];
  readonly cc?: readonly string[];
  readonly subject: string;
  readonly headers: readonly OrderedHeader[];
  readonly bodyText: string;
  readonly arHeaders?: readonly string[];
  readonly messageId?: string;
}): Uint8Array {
  const lines: string[] = [];
  if (opts.arHeaders !== undefined) {
    for (const ar of opts.arHeaders) {
      lines.push(`Authentication-Results: ${ar}`);
    }
  }
  lines.push(`From: ${opts.from}`);
  lines.push(`To: ${opts.to.join(", ")}`);
  if (opts.cc !== undefined && opts.cc.length > 0) {
    lines.push(`Cc: ${opts.cc.join(", ")}`);
  }
  lines.push(`Subject: ${opts.subject}`);
  lines.push("Date: Tue, 08 Dec 2026 16:00:00 +0000");
  lines.push(`Message-ID: ${opts.messageId ?? "<owner-dlg-test@agents.multimail.dev>"}`);
  for (const h of opts.headers) {
    lines.push(`${h.name}: ${h.value}`);
  }
  lines.push("Content-Type: text/plain; charset=utf-8");
  return utf8Encode(`${lines.join("\r\n")}\r\n\r\n${opts.bodyText}`);
}

describe("mmv2-ingress Inbound layr0-delegation-v1 & layr0-approval-v1 Verification (workerd)", () => {
  const nowUnixSecs = 1_796_740_800; // 2026-12-08T16:00:00Z
  const nowMs = nowUnixSecs * 1000;

  it("verifies valid X-MM-Proof v4 + 1-hop X-MM-Delegation end-to-end and surfaces verified owner metadata", async () => {
    const owner = await buildWebvhIdentity("owner.example.com:ingress-ok");
    const bodyText = "Hello from an owner-delegated agent!";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const rcpt = "inbox-dlg-ok@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      from: "sender-bot@agents.multimail.dev",
      to: [rcpt],
      cc: [],
      subject: "Delegated Greeting",
      leaves: [
        { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
      ],
      includePk: false,
    });

    const dlgRes = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9E1",
        issuer: owner.did,
        subject: fx.agent.did,
        scopes: [
          {
            capability: "email:send:sender-bot@agents.multimail.dev",
            requires_approval: false,
            max_per_hour: 20,
          },
        ],
        not_before: nowUnixSecs - 60,
        expires_at: nowUnixSecs + 3600,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(dlgRes.ok).toBe(true);
    if (!dlgRes.ok) return;

    const encDlg = await encodeOwnerDelegationHeadersV1(dlgRes.value);
    expect(encDlg.ok).toBe(true);
    if (!encDlg.ok) return;

    const rawBytes = buildRawEml({
      from: fx.email.from,
      to: fx.email.to,
      subject: fx.email.subject,
      headers: [...fx.allHeaders, ...encDlg.value.headers],
      bodyText,
    });

    const { queue } = makeFakeQueue();
    const resolver = makeResolverFromIdentities([fx.service, fx.agent, owner]);
    const outcome = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: rcpt, rawBytes }),
      makeIngressEnv(queue),
      {
        didResolver: resolver,
        trustedServices: {
          trustedServiceDids: new Set([fx.service.did]),
          trustedDelegationRoots: new Set([fx.agent.did]),
          trustedOwnerRoots: new Set([owner.did]),
        },
        nowMs,
      },
    );

    expect(outcome.kind).toBe("stored");
    if (outcome.kind !== "stored" || outcome.stored.envelope === undefined) return;

    const envVal = outcome.stored.envelope;
    expect(validateUntrustedEmailEnvelope(envVal).ok).toBe(true);
    expect(envVal.trust_tier).toBe("verified_agent_mldsa65");
    expect(envVal.provenance).toBe("verified_agent_mldsa65");
    expect(envVal.auth.owner_delegation).toBeDefined();
    const od = envVal.auth.owner_delegation;
    expect(od?.owner_delegation_verified).toBe(true);
    if (od?.owner_delegation_verified === true) {
      expect(od.owner_did).toBe(owner.did);
      expect(od.subject_did).toBe(fx.agent.did);
      expect(od.depth).toBe(1);
      expect(od.capabilities).toEqual(["email:send:sender-bot@agents.multimail.dev"]);
      expect(od.requires_approval).toBe(false);
      expect(od.approval_verified).toBe(false);
      expect(od.approval).toEqual({ status: "absent" });
    }
  });

  it("verifies multi-hop X-MM-Delegation (depth 2) + X-MM-Approval end-to-end on inbound email", async () => {
    const owner = await buildWebvhIdentity("owner.example.com:ingress-app");
    const mid = await buildWebvhIdentity("mid.example.com:ingress-app");
    const bodyText = "Binding commitment approved by human owner.";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const rcpt = "inbox-dlg-app@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      from: "deal-bot@agents.multimail.dev",
      to: [rcpt],
      cc: [],
      subject: "Approved Commitment",
      leaves: [
        { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
      ],
      includePk: false,
    });

    const rootDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9E2",
        issuer: owner.did,
        subject: mid.did,
        scopes: [{ capability: "email:send:*", requires_approval: true }],
        not_before: nowUnixSecs - 120,
        expires_at: nowUnixSecs + 7200,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(rootDlg.ok).toBe(true);
    if (!rootDlg.ok) return;
    const rootDigest = await computeDelegationDigestV1(rootDlg.value);

    const leafDlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8T9E3",
        issuer: mid.did,
        subject: fx.agent.did,
        scopes: [{ capability: "email:send:deal-bot@agents.multimail.dev", requires_approval: true }],
        not_before: nowUnixSecs - 60,
        expires_at: nowUnixSecs + 3600,
        prf: rootDigest,
      },
      mid.mldsaKeyPair.privateKey,
    );
    expect(leafDlg.ok).toBe(true);
    if (!leafDlg.ok) return;
    const leafDigest = await computeDelegationDigestV1(leafDlg.value);

    const actionDigestRes = await computeEmailSendActionDigestV1({
      from: fx.email.from,
      to: fx.email.to,
      cc: fx.email.cc,
      subject: fx.email.subject,
      bodySha256Hex: hexEncodeLower(bodyHashRes.value),
    });
    expect(actionDigestRes.ok).toBe(true);
    if (!actionDigestRes.ok) return;

    const approval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX7Y8A1B2C3D4E5F6G7H899",
        owner_did: owner.did,
        agent_did: fx.agent.did,
        delegation_digest: leafDigest,
        action_kind: EMAIL_SEND_ACTION_KIND_V1,
        action_digest: actionDigestRes.value,
        issued_at: nowUnixSecs - 10,
        expires_at: nowUnixSecs + 600,
        nonce: "inbound_approval_nonce_123456",
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(approval.ok).toBe(true);
    if (!approval.ok) return;

    const encDlg = await encodeOwnerDelegationHeadersV1(leafDlg.value, [rootDlg.value]);
    const encApp = await encodeOwnerApprovalHeadersV1(approval.value);
    expect(encDlg.ok && encApp.ok).toBe(true);
    if (!encDlg.ok || !encApp.ok) return;

    const rawBytes = buildRawEml({
      from: fx.email.from,
      to: fx.email.to,
      subject: fx.email.subject,
      headers: [...fx.allHeaders, ...encDlg.value.headers, ...encApp.value.headers],
      bodyText,
    });

    const { queue } = makeFakeQueue();
    const resolver = makeResolverFromIdentities([fx.service, fx.agent, mid, owner]);
    const outcome = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: rcpt, rawBytes }),
      makeIngressEnv(queue),
      {
        didResolver: resolver,
        trustedServices: {
          trustedServiceDids: new Set([fx.service.did]),
          trustedDelegationRoots: new Set([fx.agent.did]),
          trustedOwnerRoots: new Set([owner.did]),
        },
        nowMs,
      },
    );

    expect(outcome.kind).toBe("stored");
    if (outcome.kind !== "stored" || outcome.stored.envelope === undefined) return;
    const envVal = outcome.stored.envelope;
    expect(validateUntrustedEmailEnvelope(envVal).ok).toBe(true);
    expect(envVal.trust_tier).toBe("verified_agent_mldsa65");
    const od = envVal.auth.owner_delegation;
    expect(od?.owner_delegation_verified).toBe(true);
    if (od?.owner_delegation_verified === true) {
      expect(od.owner_did).toBe(owner.did);
      expect(od.depth).toBe(2);
      expect(od.approval_verified).toBe(true);
      expect(od.approval.status).toBe("verified");
      if (od.approval.status === "verified") {
        expect(od.approval.approval_id).toBe("01JQX7Y8A1B2C3D4E5F6G7H899");
        expect(od.approval.action_digest).toBe(actionDigestRes.value);
        expect(od.approval.nonce).toBe("inbound_approval_nonce_123456");
      }
    }
  });

  it("backward compatibility: omits auth.owner_delegation when no owner delegation headers are present", async () => {
    const bodyText = "Standard X-MM-Proof v4 email.";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const rcpt = "inbox-compat@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      from: "bot@agents.multimail.dev",
      to: [rcpt],
      cc: [],
      subject: "Plain v4",
      leaves: [
        { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
      ],
    });
    const rawBytes = buildRawEml({
      from: fx.email.from,
      to: fx.email.to,
      subject: fx.email.subject,
      headers: fx.allHeaders,
      bodyText,
    });
    const { queue } = makeFakeQueue();
    const outcome = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: rcpt, rawBytes }),
      makeIngressEnv(queue),
      {
        didResolver: fx.resolver,
        trustedServices: fx.trustedSvc,
        nowMs,
      },
    );
    expect(outcome.kind).toBe("stored");
    if (outcome.kind !== "stored" || outcome.stored.envelope === undefined) return;
    expect(outcome.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
    expect("owner_delegation" in outcome.stored.envelope.auth).toBe(false);
  });

  it("fail-closed trust tier invariants: invalid/untrusted/expired/mismatched/replayed owner headers never upgrade tier and never drop valid X-MM-Proof v4", async () => {
    const owner = await buildWebvhIdentity("owner.example.com:ingress-neg");
    const untrustedOwner = await buildWebvhIdentity("untrusted.example.com:ingress-neg");
    const otherAgent = await buildWebvhIdentity("other-agent.example.com:ingress-neg");

    const bodyText = "Adversarial owner delegation test body.";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const makeFixture = async (rcpt: string) =>
      buildValidV4Fixture({
        from: "sender@agents.multimail.dev",
        to: [rcpt],
        cc: [],
        subject: "Neg Test",
        leaves: [
          { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
        ],
        includePk: false,
      });

    // Case 1: Untrusted root -> X-MM-Proof stays verified_agent_mldsa65, owner_delegation_verified=false (UNTRUSTED_ROOT)
    {
      const rcpt = "inbox-neg-untrusted@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F1",
          issuer: untrustedOwner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        untrustedOwner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, untrustedOwner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]), // untrustedOwner NOT included
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "UNTRUSTED_ROOT",
        });
      }
    }

    // Case 2: Mismatched leaf.subject !== proof.agent_did -> SUBJECT_MISMATCH, valid X-MM-Proof intact
    {
      const rcpt = "inbox-neg-subj@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F2",
          issuer: owner.did,
          subject: otherAgent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner, otherAgent]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          reason_code: "SUBJECT_MISMATCH",
        });
      }
    }

    // Case 3: Expired delegation -> EXPIRED, valid X-MM-Proof intact
    {
      const rcpt = "inbox-neg-exp@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F3",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 3600,
          expires_at: nowUnixSecs - 1,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          reason_code: "EXPIRED",
        });
      }
    }

    // Case 4: Valid X-MM-Delegation WITHOUT X-MM-Proof -> NEVER upgrades tier!
    {
      const rcpt = "inbox-neg-noproof@agents.multimail.dev";
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F4",
          issuer: owner.did,
          subject: otherAgent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: "sender@agents.multimail.dev",
          to: rcpt,
          rawBytes: buildRawEml({
            from: "sender@agents.multimail.dev",
            to: [rcpt],
            subject: "No X-MM-Proof",
            headers: enc.value.headers,
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([owner, otherAgent]),
          trustedServices: {
            trustedServiceDids: new Set(),
            trustedDelegationRoots: new Set(),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("unverified_external");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "PROOF_NOT_VERIFIED",
        });
      }
    }

    // Case 5: Replay of valid X-MM-Proof + valid X-MM-Delegation (different raw bytes) -> downgraded to
    // `unverified_external` + `proof_replay` AND `owner_delegation_verified: false` (`PROOF_TIER_NOT_VERIFIED`)!
    {
      const rcpt = "inbox-neg-replay@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F5",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const opts = {
        didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
        trustedServices: {
          trustedServiceDids: new Set([fx.service.did]),
          trustedDelegationRoots: new Set([fx.agent.did]),
          trustedOwnerRoots: new Set([owner.did]),
        },
        nowMs,
      };
      const first = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
            messageId: "<first-delivery@agents.multimail.dev>",
          }),
        }),
        makeIngressEnv(queue),
        opts,
      );
      expect(first.kind).toBe("stored");
      if (first.kind === "stored" && first.stored.envelope !== undefined) {
        expect(first.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(first.stored.envelope.auth.owner_delegation?.owner_delegation_verified).toBe(true);
      }

      // Replay with different Message-ID (different raw_sha256, same proof_id)
      const second = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
            messageId: "<replayed-delivery@agents.multimail.dev>",
          }),
        }),
        makeIngressEnv(queue),
        opts,
      );
      expect(second.kind).toBe("stored");
      if (second.kind === "stored" && second.stored.envelope !== undefined) {
        expect(second.stored.outcome).toBe("replay");
        expect(second.stored.envelope.trust_tier).toBe("unverified_external");
        expect(second.stored.envelope.taint_flags).toContain("proof_replay");
        expect(validateUntrustedEmailEnvelope(second.stored.envelope).ok).toBe(true);
        expect(second.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "PROOF_TIER_NOT_VERIFIED",
        });
      }
    }

    // Case 6: Valid X-MM-Delegation + tampered X-MM-Approval (`ACTION_DIGEST_MISMATCH`)
    {
      const rcpt = "inbox-neg-app-digest@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F6",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: true }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const leafDigest = await computeDelegationDigestV1(dlg.value);
      const badApp = await signApprovalV1(
        {
          version: APPROVAL_V1_VERSION,
          id: "01JQX7Y8A1B2C3D4E5F6G7H8F6",
          owner_did: owner.did,
          agent_did: fx.agent.did,
          delegation_digest: leafDigest,
          action_kind: EMAIL_SEND_ACTION_KIND_V1,
          action_digest: "f".repeat(64), // wrong action_digest!
          issued_at: nowUnixSecs - 10,
          expires_at: nowUnixSecs + 600,
          nonce: "bad_digest_inbound_nonce_1234",
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(badApp.ok).toBe(true);
      if (!badApp.ok) return;
      const encDlg = await encodeOwnerDelegationHeadersV1(dlg.value);
      const encApp = await encodeOwnerApprovalHeadersV1(badApp.value);
      expect(encDlg.ok && encApp.ok).toBe(true);
      if (!encDlg.ok || !encApp.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...encDlg.value.headers, ...encApp.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        const od = out.stored.envelope.auth.owner_delegation;
        expect(od?.owner_delegation_verified).toBe(true);
        if (od?.owner_delegation_verified === true) {
          expect(od.approval_verified).toBe(false);
          expect(od.approval).toMatchObject({
            status: "invalid",
            reason_code: "ACTION_DIGEST_MISMATCH",
          });
        }
      }
    }

    // Case 7: Malformed/hash-tampered X-MM-Delegation -> BUNDLE_HASH_MISMATCH, valid X-MM-Proof stays verified
    {
      const rcpt = "inbox-neg-tampered-hdr@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const dlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F7",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:sender@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(dlg.ok).toBe(true);
      if (!dlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(dlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;
      const tampered = enc.value.headers.map((h) =>
        h.name === "X-MM-Delegation-1"
          ? { name: h.name, value: (h.value.startsWith("A") ? "B" : "A") + h.value.slice(1) }
          : h,
      );

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...tampered],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "BUNDLE_HASH_MISMATCH",
        });
      }
    }

    // Case 8: X-MM-Approval without X-MM-Delegation -> MISSING_DELEGATION, valid X-MM-Proof stays verified
    {
      const rcpt = "inbox-neg-app-only@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const appOnly = await signApprovalV1(
        {
          version: APPROVAL_V1_VERSION,
          id: "01JQX7Y8A1B2C3D4E5F6G7H8F8",
          owner_did: owner.did,
          agent_did: fx.agent.did,
          delegation_digest: "e".repeat(64),
          action_kind: EMAIL_SEND_ACTION_KIND_V1,
          action_digest: "d".repeat(64),
          issued_at: nowUnixSecs - 10,
          expires_at: nowUnixSecs + 600,
          nonce: "app_only_inbound_nonce_123456",
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(appOnly.ok).toBe(true);
      if (!appOnly.ok) return;
      const encApp = await encodeOwnerApprovalHeadersV1(appOnly.value);
      expect(encApp.ok).toBe(true);
      if (!encApp.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...encApp.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "MISSING_DELEGATION",
        });
      }
    }

    // Case 9: Scope for wrong sender mailbox -> SCOPE_NOT_AUTHORIZED, valid X-MM-Proof stays verified
    {
      const rcpt = "inbox-neg-wrong-scope@agents.multimail.dev";
      const fx = await makeFixture(rcpt);
      const wrongScopeDlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8T9F9",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:different@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(wrongScopeDlg.ok).toBe(true);
      if (!wrongScopeDlg.ok) return;
      const enc = await encodeOwnerDelegationHeadersV1(wrongScopeDlg.value);
      expect(enc.ok).toBe(true);
      if (!enc.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...enc.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]),
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "SCOPE_NOT_AUTHORIZED",
        });
      }
    }
  });

  it("P0-1: splits TRUSTED_OWNER_ROOTS from TRUSTED_DELEGATION_ROOTS, fails closed when empty, and rejects self-delegation (rootOwnerDid === agentDid)", async () => {
    const owner = await buildWebvhIdentity("owner.example.com:p0-split");
    const bodyText = "P0-1 owner-root isolation test.";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    // (a) Agent in TRUSTED_DELEGATION_ROOTS (not in TRUSTED_OWNER_ROOTS) self-signs X-MM-Delegation + X-MM-Approval -> MUST fail UNTRUSTED_ROOT!
    {
      const rcpt = "inbox-p0-agent-forged@agents.multimail.dev";
      const fx = await buildValidV4Fixture({
        from: "rogue-agent@agents.multimail.dev",
        to: [rcpt],
        cc: [],
        subject: "Self-Forged Owner",
        leaves: [
          { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
        ],
        includePk: false,
      });

      const selfDlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8P0A1",
          issuer: fx.agent.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:rogue-agent@agents.multimail.dev", requires_approval: true }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        fx.agent.mldsaKeyPair.privateKey,
      );
      expect(selfDlg.ok).toBe(true);
      if (!selfDlg.ok) return;
      const selfDigest = await computeDelegationDigestV1(selfDlg.value);
      const actionDigestRes = await computeEmailSendActionDigestV1({
        from: fx.email.from,
        to: fx.email.to,
        cc: fx.email.cc,
        subject: fx.email.subject,
        bodySha256Hex: hexEncodeLower(bodyHashRes.value),
      });
      expect(actionDigestRes.ok).toBe(true);
      if (!actionDigestRes.ok) return;

      const selfApp = await signApprovalV1(
        {
          version: APPROVAL_V1_VERSION,
          id: "01JQX7Y8A1B2C3D4E5F6G7P0A1",
          owner_did: fx.agent.did,
          agent_did: fx.agent.did,
          delegation_digest: selfDigest,
          action_kind: EMAIL_SEND_ACTION_KIND_V1,
          action_digest: actionDigestRes.value,
          issued_at: nowUnixSecs - 10,
          expires_at: nowUnixSecs + 600,
          nonce: "self_forged_approval_nonce_1234",
        },
        fx.agent.mldsaKeyPair.privateKey,
      );
      expect(selfApp.ok).toBe(true);
      if (!selfApp.ok) return;

      const encDlg = await encodeOwnerDelegationHeadersV1(selfDlg.value);
      const encApp = await encodeOwnerApprovalHeadersV1(selfApp.value);
      expect(encDlg.ok && encApp.ok).toBe(true);
      if (!encDlg.ok || !encApp.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...encDlg.value.headers, ...encApp.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did]),
            trustedOwnerRoots: new Set([owner.did]), // agent is NOT in trustedOwnerRoots
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "UNTRUSTED_ROOT",
        });
      }

      // (b) Even if agent DID is accidentally listed in BOTH TRUSTED_DELEGATION_ROOTS & TRUSTED_OWNER_ROOTS,
      // defense-in-depth rejects self-delegation (rootOwnerDid === agentDid) with SELF_DELEGATION_FORBIDDEN!
      const rcptSelf = "inbox-p0-self-in-both@agents.multimail.dev";
      const fxSelf = await buildValidV4Fixture({
        from: "rogue-agent@agents.multimail.dev",
        to: [rcptSelf],
        cc: [],
        subject: "Self-Delegation In Both",
        leaves: [
          { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
        ],
        includePk: false,
      });
      const selfDlg2 = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8P0A2",
          issuer: fxSelf.agent.did,
          subject: fxSelf.agent.did,
          scopes: [{ capability: "email:send:rogue-agent@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        fxSelf.agent.mldsaKeyPair.privateKey,
      );
      expect(selfDlg2.ok).toBe(true);
      if (!selfDlg2.ok) return;
      const encDlg2 = await encodeOwnerDelegationHeadersV1(selfDlg2.value);
      expect(encDlg2.ok).toBe(true);
      if (!encDlg2.ok) return;

      const { queue: queue2 } = makeFakeQueue();
      const outSelf = await processInboundEmail(
        makeEmailInput({
          from: fxSelf.email.from,
          to: rcptSelf,
          rawBytes: buildRawEml({
            from: fxSelf.email.from,
            to: fxSelf.email.to,
            subject: fxSelf.email.subject,
            headers: [...fxSelf.allHeaders, ...encDlg2.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue2),
        {
          didResolver: makeResolverFromIdentities([fxSelf.service, fxSelf.agent]),
          trustedServices: {
            trustedServiceDids: new Set([fxSelf.service.did]),
            trustedDelegationRoots: new Set([fxSelf.agent.did]),
            trustedOwnerRoots: new Set([fxSelf.agent.did]), // misconfigured: agent listed as owner!
          },
          nowMs,
        },
      );
      expect(outSelf.kind).toBe("stored");
      if (outSelf.kind === "stored" && outSelf.stored.envelope !== undefined) {
        expect(outSelf.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(outSelf.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "SELF_DELEGATION_FORBIDDEN",
        });
      }
    }

    // (c) Empty/omitted TRUSTED_OWNER_ROOTS fails closed even when owner.did is in TRUSTED_DELEGATION_ROOTS!
    {
      const rcpt = "inbox-p0-empty-owner-roots@agents.multimail.dev";
      const fx = await buildValidV4Fixture({
        from: "agent-c@agents.multimail.dev",
        to: [rcpt],
        cc: [],
        subject: "Empty Owner Roots",
        leaves: [
          { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
        ],
        includePk: false,
      });
      const validDlg = await signDelegationV1(
        {
          version: DELEGATION_V1_VERSION,
          id: "01JQX7W3K9M2N4P5Q6R7S8P0A3",
          issuer: owner.did,
          subject: fx.agent.did,
          scopes: [{ capability: "email:send:agent-c@agents.multimail.dev", requires_approval: false }],
          not_before: nowUnixSecs - 60,
          expires_at: nowUnixSecs + 3600,
        },
        owner.mldsaKeyPair.privateKey,
      );
      expect(validDlg.ok).toBe(true);
      if (!validDlg.ok) return;
      const encDlg = await encodeOwnerDelegationHeadersV1(validDlg.value);
      expect(encDlg.ok).toBe(true);
      if (!encDlg.ok) return;

      const { queue } = makeFakeQueue();
      const out = await processInboundEmail(
        makeEmailInput({
          from: fx.email.from,
          to: rcpt,
          rawBytes: buildRawEml({
            from: fx.email.from,
            to: fx.email.to,
            subject: fx.email.subject,
            headers: [...fx.allHeaders, ...encDlg.value.headers],
            bodyText,
          }),
        }),
        makeIngressEnv(queue),
        {
          didResolver: makeResolverFromIdentities([fx.service, fx.agent, owner]),
          trustedServices: {
            trustedServiceDids: new Set([fx.service.did]),
            trustedDelegationRoots: new Set([fx.agent.did, owner.did]),
            // trustedOwnerRoots omitted -> defaults to empty set (fail-closed!)
          },
          nowMs,
        },
      );
      expect(out.kind).toBe("stored");
      if (out.kind === "stored" && out.stored.envelope !== undefined) {
        expect(out.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
        expect(out.stored.envelope.auth.owner_delegation).toMatchObject({
          owner_delegation_verified: false,
          approval_verified: false,
          reason_code: "UNTRUSTED_ROOT",
        });
      }
    }
  });

  it("P1-1: MailboxDO persists inbound (owner_did, nonce), preserves idempotent redelivery, and downgrades transplanted approval replay to REPLAYED_NONCE", async () => {
    const owner = await buildWebvhIdentity("owner.example.com:p1-nonce");
    const rcpt = "inbox-p1-nonce-replay@agents.multimail.dev";
    const sender = "bot-p1@agents.multimail.dev";
    const subject = "Single-Use Wire Transfer Approval";
    const bodyText = "Approve transfer #42.";
    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    // Build Email #1 with fresh X-MM-Proof v4.
    const fx1 = await buildValidV4Fixture({
      from: sender,
      to: [rcpt],
      cc: [],
      subject,
      leaves: [
        { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(bodyText) },
      ],
      includePk: false,
    });

    const dlg = await signDelegationV1(
      {
        version: DELEGATION_V1_VERSION,
        id: "01JQX7W3K9M2N4P5Q6R7S8P101",
        issuer: owner.did,
        subject: fx1.agent.did,
        scopes: [{ capability: `email:send:${sender}`, requires_approval: true }],
        not_before: nowUnixSecs - 60,
        expires_at: nowUnixSecs + 3600,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(dlg.ok).toBe(true);
    if (!dlg.ok) return;
    const leafDigest = await computeDelegationDigestV1(dlg.value);

    const actionDigestRes = await computeEmailSendActionDigestV1({
      from: sender,
      to: [rcpt],
      cc: [],
      subject,
      bodySha256Hex: hexEncodeLower(bodyHashRes.value),
    });
    expect(actionDigestRes.ok).toBe(true);
    if (!actionDigestRes.ok) return;

    const sharedNonce = "single_use_inbound_nonce_99887766";
    const approval = await signApprovalV1(
      {
        version: APPROVAL_V1_VERSION,
        id: "01JQX7Y8A1B2C3D4E5F6G7P101",
        owner_did: owner.did,
        agent_did: fx1.agent.did,
        delegation_digest: leafDigest,
        action_kind: EMAIL_SEND_ACTION_KIND_V1,
        action_digest: actionDigestRes.value,
        issued_at: nowUnixSecs - 10,
        expires_at: nowUnixSecs + 600,
        nonce: sharedNonce,
      },
      owner.mldsaKeyPair.privateKey,
      owner.mldsaKeyPair.rawPublicKey,
    );
    expect(approval.ok).toBe(true);
    if (!approval.ok) return;

    const encDlg = await encodeOwnerDelegationHeadersV1(dlg.value);
    const encApp = await encodeOwnerApprovalHeadersV1(approval.value);
    expect(encDlg.ok && encApp.ok).toBe(true);
    if (!encDlg.ok || !encApp.ok) return;

    const rawBytes1 = buildRawEml({
      from: sender,
      to: [rcpt],
      subject,
      headers: [...fx1.allHeaders, ...encDlg.value.headers, ...encApp.value.headers],
      bodyText,
      messageId: "<p1-email-1@agents.multimail.dev>",
    });

    const { queue } = makeFakeQueue();
    const resolver1 = makeResolverFromIdentities([fx1.service, fx1.agent, owner]);
    const opts1 = {
      didResolver: resolver1,
      trustedServices: {
        trustedServiceDids: new Set([fx1.service.did]),
        trustedDelegationRoots: new Set([fx1.agent.did]),
        trustedOwnerRoots: new Set([owner.did]),
      },
      nowMs,
    };

    // 1. First delivery of Email #1 -> approval_verified: true!
    const res1 = await processInboundEmail(
      makeEmailInput({ from: sender, to: rcpt, rawBytes: rawBytes1 }),
      makeIngressEnv(queue),
      opts1,
    );
    expect(res1.kind).toBe("stored");
    if (res1.kind !== "stored" || res1.stored.envelope === undefined) return;
    expect(res1.stored.outcome).toBe("stored");
    expect(res1.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
    expect(res1.stored.envelope.auth.owner_delegation).toMatchObject({
      owner_delegation_verified: true,
      approval_verified: true,
      approval: { status: "verified", nonce: sharedNonce },
    });
    const email1Id = res1.stored.messageId;

    // 2. Idempotent SMTP redelivery of identical raw Email #1 -> outcome: redelivery, original stays approval_verified: true!
    const redelivery = await processInboundEmail(
      makeEmailInput({ from: sender, to: rcpt, rawBytes: rawBytes1 }),
      makeIngressEnv(queue),
      opts1,
    );
    expect(redelivery.kind).toBe("stored");
    if (redelivery.kind === "stored") {
      expect(redelivery.stored.outcome).toBe("redelivery");
      expect(redelivery.stored.messageId).toBe(email1Id);
    }

    // 3. Email #2: distinct message with fresh X-MM-Msg-Id & iat (fresh valid X-MM-Proof v4 from SAME agent/service)
    // carrying transplanted X-MM-Approval(nonce = sharedNonce) -> downgraded to REPLAYED_NONCE!
    // Re-sign a fresh service claim with a different iat (+5s) and fresh X-MM-Msg-Id for the same agent!
    const { computeMessageHashV4 } = await import("../../src/proof/canon.ts");
    const { computeSha256Multihash } = await import("../../src/proof/kid.ts");
    const { encodeMmProofHeadersV4, signServiceClaimMlDsa65 } = await import("../../src/proof/mm-proof.ts");
    const freshMsgId2 = "01JFMV2P1EM200000000000002@agents.multimail.dev";
    const freshIat2 = nowUnixSecs + 5;
    const msgHash2 = await computeMessageHashV4({
      mmMsgId: freshMsgId2,
      from: sender,
      to: [rcpt],
      cc: [],
      subject,
      iat: freshIat2,
      bodySha256: bodyHashRes.value,
    });
    expect(msgHash2.ok).toBe(true);
    if (!msgHash2.ok) return;
    const svcCose2 = await signServiceClaimMlDsa65(
      {
        iss: fx1.service.did,
        agent: fx1.agent.did,
        from: sender,
        msg: msgHash2.value,
        dlgHash: await computeSha256Multihash(fx1.delegationCose),
        iat: freshIat2,
        exp: freshIat2 + 3600,
      },
      fx1.service.mldsaKeyPair.privateKey,
      fx1.service.mldsaKeyPair.rawPublicKey,
    );
    expect(svcCose2.ok).toBe(true);
    if (!svcCose2.ok) return;
    const encProof2 = await encodeMmProofHeadersV4(
      fx1.service.did,
      fx1.agent.did,
      svcCose2.value,
      fx1.delegationCose,
      undefined,
      0,
    );
    expect(encProof2.ok).toBe(true);
    if (!encProof2.ok) return;

    const rawBytes2 = buildRawEml({
      from: sender,
      to: [rcpt],
      subject,
      headers: [
        { name: "X-MM-Msg-Id", value: freshMsgId2 },
        ...encProof2.value.headers,
        ...encDlg.value.headers,
        ...encApp.value.headers,
      ],
      bodyText,
      messageId: "<p1-email-2@agents.multimail.dev>",
    });

    const res2 = await processInboundEmail(
      makeEmailInput({ from: sender, to: rcpt, rawBytes: rawBytes2 }),
      makeIngressEnv(queue),
      { ...opts1, nowMs: freshIat2 * 1000 },
    );
    expect(res2.kind).toBe("stored");
    if (res2.kind !== "stored" || res2.stored.envelope === undefined) return;
    expect(res2.stored.outcome).toBe("stored");
    expect(validateUntrustedEmailEnvelope(res2.stored.envelope).ok).toBe(true);
    expect(res2.stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
    expect(res2.stored.envelope.auth.owner_delegation).toMatchObject({
      owner_delegation_verified: true,
      approval_verified: false,
      approval: {
        status: "invalid",
        reason_code: "REPLAYED_NONCE",
      },
    });

    // Verify MailboxDO hash-chained audit log recorded `owner_approval_nonce_replay` and chain verifies!
    const mailboxStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(rcpt));
    const auditEntries = await mailboxStub.getAuditEntries();
    expect(auditEntries.some((e) => e.kind === "owner_approval_nonce_replay")).toBe(true);
    const auditVerify = await mailboxStub.verifyAuditChain();
    expect(auditVerify.ok).toBe(true);
  });
});
