/**
 * End-to-end `workerd` integration & security tests for `mmv2-core`:
 * - Real SQLite `AgentDO` (atomic replay nonce store + multi-session sticky server-side taint)
 * - Real D1 `CONFIG_DB` (`migrations/d1/0001_config.sql`)
 * - RFC 9421 ML-DSA-65 Read API (`GET /v2/mailboxes/:addr/messages`, `.../:id`)
 * - P1-1: Exact `t = expires + 300` replay rejected (`401 REPLAY_DETECTED`)
 * - P1-2: Scoped read taints BOTH `session:<id>` AND `__did_coarse__`; unscoped read taints
 *         BOTH `__did_coarse__` AND EVERY scoped session (`__did_unscoped__`)
 * - P2-1: Pre-fetch D1 binding check blocks outbound DID fetches for unbound/unknown DIDs
 * - P2-2: 300s DID cache TTL matches RFC 9421 clock skew bound
 * - P3: Cross-mailbox envelope check in `DurableObjectMailboxReader`, generic error text,
 *       fail-closed 503 on D1 policy lookup failure, cursor length cap (<= 256 chars)
 */

import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { createDurableObjectAgentClient, type AgentDoClient } from "../../src/core/env.ts";
import { DurableObjectMailboxReader } from "../../src/core/mailbox-client.ts";
import { createCoreHandler, DID_CACHE_TTL_SECS } from "../../src/core/worker.ts";
import { COARSE_DID_SESSION_KEY, formatAgentSessionKey } from "../../src/do/agent.ts";
import type { DidResolver } from "../../src/proof/webvh.ts";
import { parseMailboxAddr, parseUlid } from "../../src/shared/brand.ts";
import { buildWebvhIdentity, makeInMemoryResolver } from "../proof/helpers.ts";
import {
  InMemoryMailboxReader,
  makeSampleEnvelope,
  seedMailboxAndBinding,
  signHttpRequestMlDsa65,
} from "./helpers.ts";

describe("mmv2-core Worker, real SQLite AgentDO, D1 bindings & Read API (workerd)", () => {
  const baseTime = 1_796_740_800; // 2026-12-08T16:00:00Z
  const ownerDid = "did:webvh:owner:multimail.dev";
  const mailboxA = "nate@agents.multimail.dev";
  const mailboxB = "syzy@agents.multimail.dev";
  const msgId1 = "01JFMV2MSG0000000000000001";
  const msgId2 = "01JFMV2MSG0000000000000002";

  beforeEach(async () => {
    await applyD1Migrations(env.CONFIG_DB, [...env.TEST_MIGRATIONS]);
  });

  it("read_taints: successful envelope read persists sticky server-side taint in AgentDO", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:read-taints");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    const env1 = makeSampleEnvelope(mailboxA, msgId1, "Hello Nate", "Inbound mail body 1");
    reader.seed(env1);

    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    const sessionId = "01JFMV2SESS000000000000001";
    const sessionKey = formatAgentSessionKey(sessionId);
    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));

    const before = await stub.getTaintStatus(sessionKey, baseTime);
    expect(before.tainted).toBe(false);

    const signed = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId1}`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 300,
      nonce: "nonce_read_taint_1",
      sessionId,
      agentDidHeader: agent.did,
    });

    const resp = await app.fetch(signed.request, env);
    expect(resp.status).toBe(200);
    const payload: unknown = await resp.json();
    expect(payload).toMatchObject({
      mailbox: mailboxA,
      session_tainted: true,
      envelope: { id: msgId1, text_body: "Inbound mail body 1" },
    });

    const after = await stub.getTaintStatus(sessionKey, baseTime);
    expect(after.tainted).toBe(true);
    expect(after.sessionTainted).toBe(true);
    expect(after.coarseTainted).toBe(true);
    expect(after.taintedAt).toBe(baseTime);
    expect(after.expiresAt).toBe(baseTime + 86_400);
  });

  it("scoped_read_taints_coarse: read with layr0-session taints both session and coarse DID status", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:scoped-coarse");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1));
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    const sessA = "01JFMV2SESSA00000000000001";
    const sessB = "01JFMV2SESSB00000000000002";

    const reqA = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId1}`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_scoped_crs1",
      sessionId: sessA,
      agentDidHeader: agent.did,
    });
    expect((await app.fetch(reqA.request, env)).status).toBe(200);

    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));

    // P1-2(a): Scoped read with layr0-session A taints BOTH session:A AND coarse DID status!
    const statusA = await stub.getTaintStatus(formatAgentSessionKey(sessA), baseTime);
    expect(statusA.tainted).toBe(true);

    const statusCoarse = await stub.getTaintStatus(COARSE_DID_SESSION_KEY, baseTime);
    expect(statusCoarse.tainted).toBe(true);
    expect(statusCoarse.coarseTainted).toBe(true);

    // Distinct scoped session B remains untainted (scoped reads do not taint other scoped sessions).
    const statusB = await stub.getTaintStatus(formatAgentSessionKey(sessB), baseTime);
    expect(statusB.tainted).toBe(false);
  });

  it("unscoped_read_taints_any_session: read without layr0-session taints coarse status and every session", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:unscoped-all");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1));
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    // Omit `layr0-session` completely -> unscoped read taints BOTH __did_coarse__ AND __did_unscoped__.
    const unscopedReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_unscoped_01",
      agentDidHeader: agent.did,
    });
    expect((await app.fetch(unscopedReq.request, env)).status).toBe(200);

    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));

    const coarseStatus = await stub.getTaintStatus(COARSE_DID_SESSION_KEY, baseTime);
    expect(coarseStatus.tainted).toBe(true);
    expect(coarseStatus.coarseTainted).toBe(true);
    expect(coarseStatus.unscopedTainted).toBe(true);

    // P1-2(b): Any scoped session B is tainted when an unscoped read occurred.
    const sessBStatus = await stub.getTaintStatus(
      formatAgentSessionKey("01JFMV2SESSB00000000000099"),
      baseTime,
    );
    expect(sessBStatus.tainted).toBe(true);
    expect(sessBStatus.unscopedTainted).toBe(true);
  });

  it("delivered_implies_tainted: every delivered envelope response leaves the session tainted", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:list-taint");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1, "Msg 1", "Body 1"));
    reader.seed(makeSampleEnvelope(mailboxA, msgId2, "Msg 2", "Body 2"));

    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    const sessionId = "01JFMV2SESS000000000000002";
    const signed = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages?limit=10`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 300,
      nonce: "nonce_list_taint_1",
      sessionId,
      agentDidHeader: agent.did,
    });

    const resp = await app.fetch(signed.request, env);
    expect(resp.status).toBe(200);
    const body: unknown = await resp.json();
    expect(body).toMatchObject({
      mailbox: mailboxA,
      session_tainted: true,
    });

    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    expect((await stub.getTaintStatus(formatAgentSessionKey(sessionId), baseTime)).tainted).toBe(true);
    expect((await stub.getTaintStatus(COARSE_DID_SESSION_KEY, baseTime)).tainted).toBe(true);
  });

  it("taint_write_failure_blocks_read: fault-injected AgentDO.markTainted failure returns 503 with zero envelope data", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:fault-inject");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const secretMarker = "TOP_SECRET_INBOUND_BODY_MUST_NEVER_LEAK";
    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1, "Secret Subject", secretMarker));

    const realAgentClient = createDurableObjectAgentClient(env.AGENT_DO);
    const failingAgentClient: AgentDoClient = {
      consumeNonce: (did, kid, nonce, exp, now) =>
        realAgentClient.consumeNonce(did, kid, nonce, exp, now),
      markTainted() {
        return Promise.reject(new Error("injected SQLite DO write failure"));
      },
      getTaintStatus: (did, sess, now) => realAgentClient.getTaintStatus(did, sess, now),
      checkAndReserve: (did, sess, now, digest, limits) =>
        realAgentClient.checkAndReserve(did, sess, now, digest, limits),
      claimQueuedRetry: (did, digest, nowMs) =>
        realAgentClient.claimQueuedRetry(did, digest, nowMs),
      getSendStatus: (did, digest) => realAgentClient.getSendStatus(did, digest),
      recordSubmitted: (did, digest, mb, msgId, status, now, providerId, leaseUntilMs) =>
        realAgentClient.recordSubmitted(did, digest, mb, msgId, status, now, providerId, leaseUntilMs),
    };

    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      agentDo: failingAgentClient,
      nowUnixSecs: () => baseTime,
    });

    const signedGet = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId1}`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_fault_get_01",
      sessionId: "01JFMV2SESS000000000000003",
      agentDidHeader: agent.did,
    });
    const respGet = await app.fetch(signedGet.request, env);
    expect(respGet.status).toBe(503);
    const textGet = await respGet.text();
    expect(textGet).not.toContain(secretMarker);
    expect(textGet).not.toContain("Secret Subject");
    expect(textGet).not.toContain("SQLite");
    expect(textGet).toContain("TAINT_PERSISTENCE_FAILED");
    expect(reader.getCalls).toBe(0);

    const signedList = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_fault_list_1",
      sessionId: "01JFMV2SESS000000000000003",
      agentDidHeader: agent.did,
    });
    const respList = await app.fetch(signedList.request, env);
    expect(respList.status).toBe(503);
    const textList = await respList.text();
    expect(textList).not.toContain(secretMarker);
    expect(textList).not.toContain("SQLite");
    expect(textList).toContain("TAINT_PERSISTENCE_FAILED");
    expect(reader.listCalls).toBe(0);
  });

  it("rejects replayed nonce at exact t = expires + 300 boundary as well as after 121s (P1-1) (401)", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:replay-win");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1));
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));

    let currentNow = baseTime;
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => currentNow,
    });

    // created = T, expires = T + 300 => valid through exact now = T + 600 (expires + 300 skew).
    const signed = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 300,
      nonce: "nonce_replay_hardened_1",
      sessionId: "01JFMV2SESS000000000000004",
      agentDidHeader: agent.did,
    });

    // Initial request at t = T succeeds (200).
    const first = await app.fetch(signed.request.clone(), env);
    expect(first.status).toBe(200);

    // Immediate replay at t = T -> 401 REPLAY_DETECTED.
    const immediateReplay = await app.fetch(signed.request.clone(), env);
    expect(immediateReplay.status).toBe(401);
    expect(await immediateReplay.json()).toMatchObject({
      error: "REPLAY_DETECTED",
      message: "authentication failed",
    });

    // Replay at t = T + 150 (> 121s while expires still active) -> 401 REPLAY_DETECTED.
    currentNow = baseTime + 150;
    const delayedReplay = await app.fetch(signed.request.clone(), env);
    expect(delayedReplay.status).toBe(401);
    expect(await delayedReplay.json()).toMatchObject({ error: "REPLAY_DETECTED" });

    // P1-1 exact boundary regression: replay at exact t = expires + 300 (T + 600) MUST still be 401!
    currentNow = baseTime + 600;
    const exactBoundaryReplay = await app.fetch(signed.request.clone(), env);
    expect(exactBoundaryReplay.status).toBe(401);
    expect(await exactBoundaryReplay.json()).toMatchObject({ error: "REPLAY_DETECTED" });
  });

  it("blocks cross-mailbox & unbound DIDs BEFORE any outbound DID fetch (P2-1) (403)", async () => {
    const agentA = await buildWebvhIdentity("directory.layr0.dev:agents:bound-a");
    const unboundAgent = await buildWebvhIdentity("directory.layr0.dev:agents:unbound");

    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agentA.did,
      nowUnixSecs: baseTime,
    });
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxB,
      ownerDid,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxB, msgId2, "Syzy Private", "Secret for Syzy"));

    const backingResolver = makeInMemoryResolver(
      new Map([
        [agentA.did, agentA.didJsonl],
        [unboundAgent.did, unboundAgent.didJsonl],
      ]),
    );
    let resolveCalls = 0;
    const spyingResolver: DidResolver = {
      resolve(did, nowSecs) {
        resolveCalls += 1;
        return backingResolver.resolve(did, nowSecs);
      },
    };

    const app = createCoreHandler({
      didResolver: spyingResolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    // 1. Agent A bound to mailbox A attempts mailbox B -> 403 AND ZERO DID resolver calls!
    const crossReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxB}/messages`,
      keyPair: agentA.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cross_mb_01",
      sessionId: "01JFMV2SESS000000000000005",
      agentDidHeader: agentA.did,
    });
    const crossResp = await app.fetch(crossReq.request, env);
    expect(crossResp.status).toBe(403);
    expect(await crossResp.json()).toMatchObject({
      error: "MAILBOX_NOT_BOUND",
      message: "access denied",
    });
    expect(resolveCalls).toBe(0);
    expect(reader.listCalls).toBe(0);

    // 2. Unbound attacker DID attempts mailbox A -> 403 AND ZERO outbound DID fetches!
    const unboundReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: unboundAgent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_unbound_001",
      sessionId: "01JFMV2SESS000000000000006",
      agentDidHeader: unboundAgent.did,
    });
    const unboundResp = await app.fetch(unboundReq.request, env);
    expect(unboundResp.status).toBe(403);
    expect(await unboundResp.json()).toMatchObject({
      error: "MAILBOX_NOT_BOUND",
      message: "access denied",
    });
    expect(resolveCalls).toBe(0);
  });

  it("taint_monotone: taint persists across subsequent reads and agent actions", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:sticky");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1));
    reader.seed(makeSampleEnvelope(mailboxA, msgId2));

    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    let currentNow = baseTime;
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => currentNow,
    });

    const sessionId = "01JFMV2SESS000000000000007";
    const sessionKey = formatAgentSessionKey(sessionId);

    const r1 = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId1}`,
      keyPair: agent.mldsaKeyPair,
      created: currentNow,
      expires: currentNow + 120,
      nonce: "nonce_sticky_0001",
      sessionId,
      agentDidHeader: agent.did,
    });
    expect((await app.fetch(r1.request, env)).status).toBe(200);

    currentNow = baseTime + 1000;
    const r2 = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId2}`,
      keyPair: agent.mldsaKeyPair,
      created: currentNow,
      expires: currentNow + 120,
      nonce: "nonce_sticky_0002",
      sessionId,
      agentDidHeader: agent.did,
    });
    expect((await app.fetch(r2.request, env)).status).toBe(200);

    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    const status = await stub.getTaintStatus(sessionKey, currentNow);
    expect(status.tainted).toBe(true);
    expect(status.taintedAt).toBe(baseTime);
    expect(status.expiresAt).toBe(baseTime + 1000 + 86_400);

    const otherStatus = await stub.getTaintStatus(
      formatAgentSessionKey("01JFMV2SESS000000000000099"),
      currentNow,
    );
    expect(otherStatus.tainted).toBe(false);
  });

  it("only_owner_clears: only ownerClearTaint or session expiry clears taint; agent has no clear route", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:owner-clear");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      taintTtlSecs: 3600,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1));
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    const sessionId = "01JFMV2SESS000000000000008";
    const sessionKey = formatAgentSessionKey(sessionId);

    const readReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_clear_test_1",
      sessionId,
      agentDidHeader: agent.did,
    });
    expect((await app.fetch(readReq.request, env)).status).toBe(200);

    const clearAttempt = await app.fetch(
      new Request(`https://api.agents.multimail.dev/v2/sessions/${sessionId}/clear`, {
        method: "POST",
      }),
      env,
    );
    expect(clearAttempt.status).toBe(404);

    const bindAttempt = await app.fetch(
      new Request(`https://api.agents.multimail.dev/v2/agent_bindings`, {
        method: "POST",
        body: JSON.stringify({ did: agent.did, mailbox: mailboxB }),
      }),
      env,
    );
    expect(bindAttempt.status).toBe(404);

    const deleteAttempt = await app.fetch(
      new Request(`https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`, {
        method: "DELETE",
      }),
      env,
    );
    expect(deleteAttempt.status).toBe(405);

    const stub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    expect((await stub.getTaintStatus(sessionKey, baseTime + 60)).tainted).toBe(true);

    // Explicit owner clear on scoped session clears sessionKey.
    const cleared = await stub.ownerClearTaint(sessionKey, ownerDid, baseTime + 120);
    expect(cleared.cleared).toBe(true);
    expect((await stub.getTaintStatus(sessionKey, baseTime + 121)).tainted).toBe(false);

    // Re-taint a second session and verify clean expiry when now >= expires_at.
    const expSessionKey = formatAgentSessionKey("01JFMV2SESS000000000000009");
    await stub.markTainted(expSessionKey, baseTime, 3600);
    expect((await stub.getTaintStatus(expSessionKey, baseTime + 3599)).tainted).toBe(true);
    expect((await stub.getTaintStatus(expSessionKey, baseTime + 3600)).tainted).toBe(false);
  });

  it("enforces P3 hardening: cursor length cap, D1 policy fail-closed 503, cross-mailbox envelope guard, and 300s DID cache TTL", async () => {
    expect(DID_CACHE_TTL_SECS).toBe(300);

    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:p3-checks");
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: agent.did,
      nowUnixSecs: baseTime,
    });

    const reader = new InMemoryMailboxReader();
    reader.seed(makeSampleEnvelope(mailboxA, msgId1, "P3 Secret", "P3_MUST_NOT_LEAK"));
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: reader,
      nowUnixSecs: () => baseTime,
    });

    // 1. Cursor > 256 chars -> 400 INVALID_QUERY.
    const longCursor = "c".repeat(257);
    const cursorResp = await app.fetch(
      new Request(
        `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages?cursor=${longCursor}`,
      ),
      env,
    );
    expect(cursorResp.status).toBe(400);
    expect(await cursorResp.json()).toMatchObject({ error: "INVALID_QUERY" });

    // 2. Real D1 policy lookup failure fails closed with 503 and ZERO envelope data.
    await env.CONFIG_DB.prepare("DROP TABLE policies").run();

    const signed = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages/${msgId1}`,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_pol_fail_1",
      sessionId: "01JFMV2SESS000000000000020",
      agentDidHeader: agent.did,
    });

    const policyFailResp = await app.fetch(signed.request, env);
    expect(policyFailResp.status).toBe(503);
    const policyFailText = await policyFailResp.text();
    expect(policyFailText).toContain("POLICY_LOOKUP_FAILED");
    expect(policyFailText).not.toContain("P3_MUST_NOT_LEAK");
    expect(policyFailText).not.toContain("no such table");
    expect(reader.getCalls).toBe(0);

    // 3. DurableObjectMailboxReader rejects envelopes belonging to a different mailbox!
    const mbA = parseMailboxAddr(mailboxA);
    const badId = parseUlid("01JFMV2BADMB00000000000001");
    expect(mbA.ok && badId.ok).toBe(true);
    if (!mbA.ok || !badId.ok) return;

    const doReader = new DurableObjectMailboxReader(env.MAILBOX_DO);
    const badList = await doReader.listEnvelopes(mbA.value, { cursor: "cross_mailbox_bug" });
    expect(badList.ok).toBe(false);
    if (!badList.ok) expect(badList.error.code).toBe("INVALID_MAILBOX_RESPONSE");

    const badGet = await doReader.getEnvelope(mbA.value, badId.value);
    expect(badGet.ok).toBe(false);
    if (!badGet.ok) expect(badGet.error.code).toBe("INVALID_MAILBOX_RESPONSE");
  });

  it("integrates DurableObjectMailboxReader cleanly against MAILBOX_DO binding and enforces cmd_scope/active flags", async () => {
    const reader = new DurableObjectMailboxReader(env.MAILBOX_DO);
    const mb = parseMailboxAddr(mailboxA);
    expect(mb.ok).toBe(true);
    if (!mb.ok) return;

    const listRes = await reader.listEnvelopes(mb.value, { limit: 10 });
    expect(listRes.ok).toBe(true);
    if (!listRes.ok) return;
    expect(listRes.value.envelopes).toEqual([]);
    expect(listRes.value.nextCursor).toBeNull();

    const sendOnlyAgent = await buildWebvhIdentity("directory.layr0.dev:agents:send-only");
    const inactiveAgent = await buildWebvhIdentity("directory.layr0.dev:agents:inactive-mb");

    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxA,
      ownerDid,
      agentDid: sendOnlyAgent.did,
      cmdScope: "/email/send",
      nowUnixSecs: baseTime,
    });
    await seedMailboxAndBinding(env.CONFIG_DB, {
      mailbox: mailboxB,
      ownerDid,
      agentDid: inactiveAgent.did,
      active: 0,
      nowUnixSecs: baseTime,
    });

    const resolver = makeInMemoryResolver(
      new Map([
        [sendOnlyAgent.did, sendOnlyAgent.didJsonl],
        [inactiveAgent.did, inactiveAgent.didJsonl],
      ]),
    );
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      nowUnixSecs: () => baseTime,
    });

    const unauthResp = await app.fetch(
      new Request(`https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`),
      env,
    );
    expect(unauthResp.status).toBe(401);
    expect(await unauthResp.json()).toMatchObject({ message: "authentication failed" });

    const sendOnlyReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxA}/messages`,
      keyPair: sendOnlyAgent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_scope_0001",
      sessionId: "01JFMV2SESS000000000000011",
      agentDidHeader: sendOnlyAgent.did,
    });
    const scopeResp = await app.fetch(sendOnlyReq.request, env);
    expect(scopeResp.status).toBe(403);
    expect(await scopeResp.json()).toMatchObject({
      error: "INSUFFICIENT_CMD_SCOPE",
      message: "access denied",
    });

    const inactiveReq = await signHttpRequestMlDsa65({
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailboxB}/messages`,
      keyPair: inactiveAgent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_inactive_1",
      sessionId: "01JFMV2SESS000000000000012",
      agentDidHeader: inactiveAgent.did,
    });
    const inactiveResp = await app.fetch(inactiveReq.request, env);
    expect(inactiveResp.status).toBe(403);
    expect(await inactiveResp.json()).toMatchObject({
      error: "MAILBOX_NOT_BOUND",
      message: "access denied",
    });
  });
});
