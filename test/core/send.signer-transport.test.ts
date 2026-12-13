/**
 * Service Signer Header-Budget Fallback (`pk=1 -> pk=0 -> 500`), Fail-Closed
 * Missing Secret (`503`), Cloudflare Email Service Structured `send()` Transport
 * Error Handling, P1-2 In-Flight `409` Idempotency, and P1-3 `SEND_RETRY_QUEUE`
 * `queue()` Consumer Tests (`workerd`).
 */

import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import type { SignedMessage } from "../../src/core/signer.ts";
import { createCoreHandler } from "../../src/core/worker.ts";
import { readAuthStage } from "../../src/ingress/auth-results.ts";
import { checkProofStage } from "../../src/ingress/proof-stage.ts";
import { readRawBytesStage } from "../../src/ingress/stream.ts";
import { computeTierStage } from "../../src/ingress/tier.ts";
import { MAX_HEADER_LINE_OCTETS, parseHeadersStage } from "../../src/mime/headers.ts";
import { parseMimeStage } from "../../src/mime/tree.ts";
import {
  base64UrlEncodeNoPad,
  hexEncodeLower,
  utf8ByteLength,
  utf8Encode,
} from "../../src/proof/bytes.ts";
import { computeMmBodyV1Hash } from "../../src/proof/canon.ts";
import {
  issueDelegationMlDsa65,
  type DelegationV2Payload,
} from "../../src/proof/delegation.ts";
import {
  CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
  verifyMmProof,
} from "../../src/proof/mm-proof.ts";
import { parseMailboxAddr } from "../../src/shared/brand.ts";
import { ok } from "../../src/shared/result.ts";
import {
  CloudflareEmailTransport,
  DEFAULT_DAILY_LIMIT_RETRY_DELAY_SECS,
  DEFAULT_RATE_LIMIT_RETRY_DELAY_SECS,
  type RetryQueueProducer,
  type TransportAlertEvent,
} from "../../src/transport/cf-email.ts";
import type {
  OutboundTransport,
  SendRetryQueueMessage,
  SubmitAccepted,
} from "../../src/transport/types.ts";
import { buildWebvhIdentity, makeInMemoryResolver } from "../proof/helpers.ts";
import {
  buildWebvhIdentityFromSeed,
  InMemoryMailboxReader,
  seedSendConfig,
  signHttpRequestMlDsa65,
} from "./helpers.ts";

const TEST_HMAC_SECRET = "mmv2-test-approval-hmac-secret-32bytes-minimum-key!";

class CaptureTransport implements OutboundTransport {
  public readonly sent: SignedMessage[] = [];
  public submit(signed: SignedMessage): Promise<{ ok: true; value: SubmitAccepted }> {
    this.sent.push(signed);
    return Promise.resolve(ok({ providerMessageId: "cf-cap-1", acceptedAt: signed.iat }));
  }
}

async function parseJsonObject(resp: Response): Promise<Record<string, unknown>> {
  const raw: unknown = await resp.json();
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Expected JSON object response");
  }
  return Object.fromEntries(Object.entries(raw));
}

async function makeDelegation(
  agentDid: string,
  serviceDid: string,
  mailbox: string,
  keyPair: { readonly privateKey: CryptoKey; readonly rawPublicKey: Uint8Array },
  now: number,
  meta?: Readonly<Record<string, string>>,
): Promise<string> {
  const payload: DelegationV2Payload = {
    iss: agentDid,
    aud: serviceDid,
    sub: agentDid,
    cmd: "/email/send",
    pol: [["==", ".from", mailbox]],
    nonce: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8),
    nbf: now - 30,
    exp: now + 3600,
    prf: [],
    ...(meta !== undefined ? { meta } : {}),
  };
  const res = await issueDelegationMlDsa65(payload, keyPair.privateKey, keyPair.rawPublicKey);
  if (!res.ok) throw new Error(res.error.message);
  return base64UrlEncodeNoPad(res.value);
}

interface MockQueueMessage {
  readonly id: string;
  readonly timestamp: Date;
  readonly body: unknown;
  readonly attempts: number;
  acked: boolean;
  retried: number;
  lastRetryDelay?: number | undefined;
  ack(): void;
  retry(options?: QueueRetryOptions): void;
}

function makeMockBatch(
  bodies: readonly unknown[],
  attempts = 1,
): {
  readonly batch: MessageBatch;
  readonly messages: readonly MockQueueMessage[];
} {
  const messages: MockQueueMessage[] = bodies.map((body, idx) => {
    const entry: MockQueueMessage = {
      id: `qmsg-${idx + 1}`,
      timestamp: new Date(1_796_740_800_000),
      body,
      attempts,
      acked: false,
      retried: 0,
      ack() {
        entry.acked = true;
      },
      retry(options?: QueueRetryOptions) {
        entry.retried += 1;
        entry.lastRetryDelay = options?.delaySeconds;
      },
    };
    return entry;
  });

  const batch: MessageBatch = {
    queue: "mmv2-send-retry",
    messages,
    metadata: {
      metrics: {
        backlogCount: messages.length,
        backlogBytes: 0,
      },
    },
    ackAll() {
      for (const m of messages) m.ack();
    },
    retryAll(options?: QueueRetryOptions) {
      for (const m of messages) m.retry(options);
    },
  };
  return { batch, messages };
}

describe("Service Signer Budget, Fail-Closed Seed, Cloudflare Structured Send, P1-2 In-Flight & P1-3 Queue Consumer", () => {
  const baseTime = 1_796_740_800;
  const ownerDid = "did:webvh:owner:agents.multimail.dev";
  const ownerEmail = "owner@trusted.example";
  const mailbox = "nate@agents.multimail.dev";

  beforeEach(async () => {
    await applyD1Migrations(env.CONFIG_DB, [...env.TEST_MIGRATIONS]);
  });

  it("auto-drops pk=1 -> pk=0 when allowlisted In-Reply-To + References push total over 16,384 B and verifies cleanly; forced overflow at pk=0 returns 422 before any send or rate-token spend", async () => {
    const seedBytes = new Uint8Array(32).fill(0x51);
    const seedHex = hexEncodeLower(seedBytes);
    const service = await buildWebvhIdentityFromSeed("agents.multimail.dev:service", seedBytes);
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-budget");

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: ownerEmail, kind: "address" }],
      nowUnixSecs: baseTime,
    });

    const capture = new CaptureTransport();
    const resolver = makeInMemoryResolver(
      new Map([
        [service.did, service.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: capture,
      serviceDid: service.did,
      v2MailDomain: "agents.multimail.dev",
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });

    const dlgB64 = await makeDelegation(agent.did, service.did, mailbox, agent.mldsaKeyPair, baseTime);

    // 1. Legitimate allowlisted threading headers (~4,040 B total):
    //    pk=1 bundle (~12.4 KB headers) + 4.04 KB > 16,384 B
    //    pk=0 bundle (~9.8 KB headers) + 4.04 KB <= 16,384 B -> MUST auto-drop pk and succeed!
    const inReplyToVal = `<${"a".repeat(1980)}@thread.example>`;
    const refsVal = `<${"b".repeat(1980)}@thread.example>`;
    const reqDropPk = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Budget pk drop",
          text: "Testing pk=1 to pk=0 fallback",
          in_reply_to: inReplyToVal,
          references: [refsVal],
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_budget_drop_pk",
      agentDidHeader: agent.did,
    });
    const respDropPk = await app.fetch(reqDropPk.request, env);
    expect(respDropPk.status).toBe(202);
    const dropJson = await parseJsonObject(respDropPk);
    expect(dropJson["status"]).toBe("accepted");
    expect(dropJson["proof_includes_pk"]).toBe(false);
    expect(capture.sent).toHaveLength(1);

    const sent = capture.sent[0];
    expect(sent).toBeDefined();
    if (sent === undefined) return;
    expect(sent.includesPk).toBe(false);
    expect(sent.totalCustomHeadersBytes).toBeLessThanOrEqual(CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);

    const bodyHashRes = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: utf8Encode(sent.text) },
    ]);
    expect(bodyHashRes.ok).toBe(true);
    if (!bodyHashRes.ok) return;

    const verified = await verifyMmProof(
      sent.customHeaders,
      {
        mmMsgId: sent.mmMsgId,
        from: sent.from,
        to: sent.to,
        cc: sent.cc,
        subject: sent.subject,
        iat: sent.iat,
        bodySha256: bodyHashRes.value,
      },
      {
        trustedServiceDids: new Set([service.did]),
        trustedDelegationRoots: new Set([agent.did]),
      },
      resolver,
      baseTime,
    );
    expect(verified.ok).toBe(true);

    // 2. Forced overflow even at pk=0: valid delegation with ~5.5 KiB meta + allowlisted threading headers
    //    pushes even pk=0 over 16,384 B -> the pre-send preflight rejects it with HTTP 422
    //    (deterministic caller error) before the AgentDO rate token, with ZERO transport calls!
    const largeMetaDlgB64 = await makeDelegation(
      agent.did,
      service.did,
      mailbox,
      agent.mldsaKeyPair,
      baseTime,
      {
        pad1: "x".repeat(2500),
        pad2: "y".repeat(2500),
      },
    );
    const reqOverflow = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Budget overflow",
          text: "Must fail closed 422",
          in_reply_to: inReplyToVal,
          references: [refsVal],
          delegation: largeMetaDlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_budget_overflow",
      agentDidHeader: agent.did,
    });
    const respOverflow = await app.fetch(reqOverflow.request, env);
    expect(respOverflow.status).toBe(422);
    expect((await parseJsonObject(respOverflow))["error"]).toBe("HEADER_BUDGET_EXCEEDED");
    expect(capture.sent).toHaveLength(1);
  });

  it("fails closed with 503 and 0 sends when SERVICE_MLDSA_SEED is missing or invalid", async () => {
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-noseed");
    const serviceDid = "did:webvh:dummy:agents.multimail.dev:service";

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: ownerEmail, kind: "address" }],
      nowUnixSecs: baseTime,
    });

    const capture = new CaptureTransport();
    const resolver = makeInMemoryResolver(new Map([[agent.did, agent.didJsonl]]));

    for (const badSeed of [undefined, "", "not-valid-32-byte-seed"]) {
      const app = createCoreHandler({
        didResolver: resolver,
        mailboxReader: new InMemoryMailboxReader(),
        outboundTransport: capture,
        serviceDid,
        serviceSeedSecret: badSeed,
        approvalHmacSecret: TEST_HMAC_SECRET,
        nowUnixSecs: () => baseTime,
      });

      const dlgB64 = await makeDelegation(agent.did, serviceDid, mailbox, agent.mldsaKeyPair, baseTime);
      const req = await signHttpRequestMlDsa65({
        method: "POST",
        url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
        body: utf8Encode(
          JSON.stringify({
            to: [ownerEmail],
            subject: "No seed",
            text: "Must refuse 503",
            delegation: dlgB64,
          }),
        ),
        keyPair: agent.mldsaKeyPair,
        created: baseTime,
        expires: baseTime + 120,
        nonce: `nonce_noseed_${String(badSeed)}`,
        agentDidHeader: agent.did,
      });
      const resp = await app.fetch(req.request, env);
      expect(resp.status).toBe(503);
      expect((await parseJsonObject(resp))["error"]).toBe("SIGNER_UNAVAILABLE");
    }

    expect(capture.sent).toHaveLength(0);
  });

  it("CloudflareEmailTransport passes X-MM-* headers via structured send() without Message-ID/Date, classifies all CF errors, enforces P1-2 409 on queued_for_retry/submitted, and delivers retries via P1-3 queue() consumer", async () => {
    const seedBytes = new Uint8Array(32).fill(0x52);
    const seedHex = hexEncodeLower(seedBytes);
    const service = await buildWebvhIdentityFromSeed("agents.multimail.dev:service", seedBytes);
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-cf");

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: ownerEmail, kind: "address" }],
      maxSendsPerHour: 20,
      maxSendsPerDay: 100,
      nowUnixSecs: baseTime,
    });

    const resolver = makeInMemoryResolver(
      new Map([
        [service.did, service.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const dlgB64 = await makeDelegation(agent.did, service.did, mailbox, agent.mldsaKeyPair, baseTime);

    // 1. Happy path: verify structured EmailMessageBuilder payload shape
    const receivedBuilders: EmailMessageBuilder[] = [];
    const okSendEmail: SendEmail = {
      send(arg: EmailMessage | EmailMessageBuilder) {
        if ("subject" in arg) {
          receivedBuilders.push(arg);
        }
        return Promise.resolve({ messageId: "<cf-ok-1@agents.multimail.dev>" });
      },
    };
    const appOk = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: okSendEmail,
        nowUnixSecs: () => baseTime,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });

    const reqOk = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Structured Send Check",
          text: "Hello structured send!",
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_ok",
      agentDidHeader: agent.did,
    });
    expect((await appOk.fetch(reqOk.request, env)).status).toBe(202);
    expect(receivedBuilders).toHaveLength(1);
    const builder = receivedBuilders[0];
    expect(builder).toBeDefined();
    if (builder === undefined) return;
    expect(builder.headers?.["X-MM-Msg-Id"]).toBeTruthy();
    expect(builder.headers?.["X-MM-Proof"]).toContain("v=4;");
    expect(builder.headers?.["X-MM-Proof-1"]).toBeTruthy();
    const headerKeysLower = Object.keys(builder.headers ?? {}).map((k) => k.toLowerCase());
    expect(headerKeysLower).not.toContain("message-id");
    expect(headerKeysLower).not.toContain("date");
    expect(headerKeysLower).not.toContain("dkim-signature");

    // 2. Simulated E_HEADER_VALUE_TOO_LONG -> 500 TransportFailed, alert emitted, 0 retries!
    const alerts: TransportAlertEvent[] = [];
    const queued: { readonly msg: SendRetryQueueMessage; readonly delay?: number | undefined }[] = [];
    const retryQueue: RetryQueueProducer = {
      send(msg, options) {
        queued.push({ msg, delay: options?.delaySeconds });
        return Promise.resolve();
      },
    };
    const headerTooLongEmail: SendEmail = {
      send() {
        return Promise.reject(new Error("E_HEADER_VALUE_TOO_LONG: custom header exceeded 2048 B"));
      },
    };
    const appHeaderErr = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: headerTooLongEmail,
        retryQueue,
        onAlert: (ev) => {
          alerts.push(ev);
        },
        nowUnixSecs: () => baseTime,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });
    const reqHeaderErr = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Header Err",
          text: "Trigger E_HEADER_VALUE_TOO_LONG",
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_header_err",
      agentDidHeader: agent.did,
    });
    const respHeaderErr = await appHeaderErr.fetch(reqHeaderErr.request, env);
    expect(respHeaderErr.status).toBe(500);
    const headerErrJson = await parseJsonObject(respHeaderErr);
    expect(headerErrJson["status"]).toBe("transport_failed");
    expect(headerErrJson["error"]).toBe("E_HEADER_VALUE_TOO_LONG");
    expect(headerErrJson["queued_for_retry"]).toBe(false);
    expect(headerErrJson["alert_required"]).toBe(true);
    expect(alerts).toHaveLength(1);
    expect(queued).toHaveLength(0);

    // 3. Simulated E_DAILY_LIMIT_EXCEEDED -> queued onto SEND_RETRY_QUEUE with 3600s backoff AND AgentDO status = 'queued_for_retry'!
    const dailyLimitEmail: SendEmail = {
      send() {
        return Promise.reject(new Error("E_DAILY_LIMIT_EXCEEDED: daily quota exhausted"));
      },
    };
    const appDailyErr = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: dailyLimitEmail,
        retryQueue,
        nowUnixSecs: () => baseTime,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });
    const dailyPayload = utf8Encode(
      JSON.stringify({
        to: [ownerEmail],
        subject: "Daily Limit",
        text: "Trigger E_DAILY_LIMIT_EXCEEDED",
        delegation: dlgB64,
      }),
    );
    const reqDailyErr = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: dailyPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_daily_err",
      agentDidHeader: agent.did,
    });
    const respDailyErr = await appDailyErr.fetch(reqDailyErr.request, env);
    expect(respDailyErr.status).toBe(503);
    const dailyErrJson = await parseJsonObject(respDailyErr);
    expect(dailyErrJson["error"]).toBe("E_DAILY_LIMIT_EXCEEDED");
    expect(dailyErrJson["retryable"]).toBe(true);
    expect(dailyErrJson["queued_for_retry"]).toBe(true);
    expect(queued).toHaveLength(1);
    expect(queued[0]?.delay).toBe(DEFAULT_DAILY_LIMIT_RETRY_DELAY_SECS);
    expect(queued[0]?.msg.reason).toBe("E_DAILY_LIMIT_EXCEEDED");
    expect(queued[0]?.msg.agentDid).toBe(agent.did);

    // P1-2: Client retrying the SAME message while `'queued_for_retry'` MUST receive 409 Conflict (0 extra sends, 0 tokens burned)!
    const reqDailyClientRetry = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: dailyPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_daily_client_retry",
      agentDidHeader: agent.did,
    });
    const respDailyClientRetry = await appDailyErr.fetch(reqDailyClientRetry.request, env);
    expect(respDailyClientRetry.status).toBe(409);
    expect((await parseJsonObject(respDailyClientRetry))["error"]).toBe("SEND_IN_FLIGHT");
    expect(queued).toHaveLength(1);

    // P1-3: Invoke `queue()` consumer on the queued retry message!
    // First attempt: transient rate limit -> calls msg.retry() (keeps DO status 'queued_for_retry')
    let queueSendAttempts = 0;
    const queueSendEmail: SendEmail = {
      send() {
        queueSendAttempts += 1;
        if (queueSendAttempts === 1) {
          return Promise.reject(new Error("E_RATE_LIMIT_EXCEEDED: try again"));
        }
        return Promise.resolve({ messageId: "<cf-retried-ok-1@agents.multimail.dev>" });
      },
    };
    const appQueueConsumer = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: queueSendEmail,
        nowUnixSecs: () => baseTime + 3600,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime + 3600,
    });

    const firstQueueBatch = makeMockBatch([queued[0]?.msg]);
    await appQueueConsumer.queue(firstQueueBatch.batch, env);
    expect(firstQueueBatch.messages[0]?.retried).toBe(1);
    expect(firstQueueBatch.messages[0]?.acked).toBe(false);

    // Second attempt: succeeds -> delivers ONCE, updates DO status to `'accepted'`, calls msg.ack()!
    const secondQueueBatch = makeMockBatch([queued[0]?.msg]);
    await appQueueConsumer.queue(secondQueueBatch.batch, env);
    expect(secondQueueBatch.messages[0]?.acked).toBe(true);
    expect(secondQueueBatch.messages[0]?.retried).toBe(0);
    expect(queueSendAttempts).toBe(2);

    // Third attempt (duplicate queue redelivery after already accepted) -> skips with 0 sends & acks!
    const dupQueueBatch = makeMockBatch([queued[0]?.msg]);
    await appQueueConsumer.queue(dupQueueBatch.batch, env);
    expect(dupQueueBatch.messages[0]?.acked).toBe(true);
    expect(queueSendAttempts).toBe(2);

    // Now client retrying the SAME digest sees `'accepted'` -> 202 idempotent: true with provider_message_id!
    const reqAfterQueueAccept = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: dailyPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_after_queue_accept",
      agentDidHeader: agent.did,
    });
    const respAfterQueueAccept = await appDailyErr.fetch(reqAfterQueueAccept.request, env);
    expect(respAfterQueueAccept.status).toBe(202);
    const afterAcceptJson = await parseJsonObject(respAfterQueueAccept);
    expect(afterAcceptJson["idempotent"]).toBe(true);
    expect(afterAcceptJson["provider_message_id"]).toBe("<cf-retried-ok-1@agents.multimail.dev>");

    // 4. Simulated E_RATE_LIMIT_EXCEEDED -> queued with 60s backoff
    const rateLimitEmail: SendEmail = {
      send() {
        return Promise.reject(new Error("E_RATE_LIMIT_EXCEEDED: per-second burst exceeded"));
      },
    };
    const appRateErr = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: rateLimitEmail,
        retryQueue,
        nowUnixSecs: () => baseTime,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });
    const reqRateErr = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Rate Limit",
          text: "Trigger E_RATE_LIMIT_EXCEEDED",
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_rate_err",
      agentDidHeader: agent.did,
    });
    const respRateErr = await appRateErr.fetch(reqRateErr.request, env);
    expect(respRateErr.status).toBe(503);
    expect(queued).toHaveLength(2);
    expect(queued[1]?.delay).toBe(DEFAULT_RATE_LIMIT_RETRY_DELAY_SECS);

    // P1-3 permanent error in queue consumer -> marks `'failed'` and calls `msg.ack()` (no infinite retry)
    const permErrConsumer = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: {
          send() {
            return Promise.reject(new Error("E_RECIPIENT_SUPPRESSED: permanently suppressed"));
          },
        },
        nowUnixSecs: () => baseTime + 120,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime + 120,
    });
    const permBatch = makeMockBatch([queued[1]?.msg]);
    await permErrConsumer.queue(permBatch.batch, env);
    expect(permBatch.messages[0]?.acked).toBe(true);
    expect(permBatch.messages[0]?.retried).toBe(0);

    // Verify DO status is now `'failed'` (not stuck in `'queued_for_retry'`)
    const agentStub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    const rateStatus = await agentStub.getSendStatus(queued[1]?.msg.preparedDigest ?? "");
    expect(rateStatus?.status).toBe("failed");

    // 5. Simulated E_RECIPIENT_SUPPRESSED -> 422 surfaced to caller, 0 retries!
    const suppressedEmail: SendEmail = {
      send() {
        return Promise.reject(new Error("E_RECIPIENT_SUPPRESSED: recipient on suppression list"));
      },
    };
    const appSuppErr = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: suppressedEmail,
        retryQueue,
        nowUnixSecs: () => baseTime,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });
    const reqSuppErr = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [ownerEmail],
          subject: "Suppressed",
          text: "Trigger E_RECIPIENT_SUPPRESSED",
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cf_supp_err",
      agentDidHeader: agent.did,
    });
    const respSuppErr = await appSuppErr.fetch(reqSuppErr.request, env);
    expect(respSuppErr.status).toBe(422);
    const suppJson = await parseJsonObject(respSuppErr);
    expect(suppJson["error"]).toBe("E_RECIPIENT_SUPPRESSED");
    expect(suppJson["queued_for_retry"]).toBe(false);
    expect(queued).toHaveLength(2);
  });

  it("P1-2: rejects in-flight `'reserved'` and `'submitted'` digests with 409 Conflict without bypassing rate limits or double-sending", async () => {
    const seedBytes = new Uint8Array(32).fill(0x53);
    const seedHex = hexEncodeLower(seedBytes);
    const service = await buildWebvhIdentityFromSeed("agents.multimail.dev:service", seedBytes);
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-inflight");

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: ownerEmail, kind: "address" }],
      maxSendsPerHour: 2,
      maxSendsPerDay: 10,
      nowUnixSecs: baseTime,
    });

    const resolver = makeInMemoryResolver(
      new Map([
        [service.did, service.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const dlgB64 = await makeDelegation(agent.did, service.did, mailbox, agent.mldsaKeyPair, baseTime);

    // Hold the first send in-flight (`submitted`) using a deferred transport promise!
    let releaseFirstSend: (() => void) | undefined;
    let transportCalls = 0;
    const blockingTransport: OutboundTransport = {
      submit(signed) {
        transportCalls += 1;
        return new Promise((resolve) => {
          releaseFirstSend = () => {
            resolve(ok({ providerMessageId: "cf-inflight-1", acceptedAt: signed.iat }));
          };
        });
      },
    };

    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: blockingTransport,
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });

    const payload = utf8Encode(
      JSON.stringify({
        to: [ownerEmail],
        subject: "Concurrent send",
        text: "Only send once!",
        delegation: dlgB64,
      }),
    );

    const req1 = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: payload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_inflight_1",
      agentDidHeader: agent.did,
    });
    const req2 = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: payload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_inflight_2",
      agentDidHeader: agent.did,
    });

    const p1 = app.fetch(req1.request, env);
    // Allow req1 to reach AgentDO.checkAndReserve + transport.submit
    await new Promise((r) => setTimeout(r, 40));

    // Concurrent second request with same digest MUST fail 409 SEND_IN_FLIGHT without burning rate tokens!
    const resp2 = await app.fetch(req2.request, env);
    expect(resp2.status).toBe(409);
    expect((await parseJsonObject(resp2))["error"]).toBe("SEND_IN_FLIGHT");
    expect(transportCalls).toBe(1);

    // Rate bucket should have spent ONLY 1 token (leaving 1 token out of 2/hour!)
    const agentStub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    const hourBucket = await agentStub.getRateBucket(`send:hour:${mailbox}`);
    expect(hourBucket?.tokens).toBe(1);

    // Release first send and confirm it completes cleanly
    expect(releaseFirstSend).toBeDefined();
    releaseFirstSend?.();
    const resp1 = await p1;
    expect(resp1.status).toBe(202);
    expect(transportCalls).toBe(1);
  });

  it("Residual P1 & P2-1 & P2-2: exhausted retry attempts mark failed and unblock resend, claimQueuedRetry CAS prevents concurrent queue double-send, enqueue failure rolls back to failed, and expired reserved lease is reclaimable", async () => {
    const seedBytes = new Uint8Array(32).fill(0x54);
    const seedHex = hexEncodeLower(seedBytes);
    const service = await buildWebvhIdentityFromSeed("agents.multimail.dev:service", seedBytes);
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-round2");

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: ownerEmail, kind: "address" }],
      maxSendsPerHour: 20,
      maxSendsPerDay: 100,
      nowUnixSecs: baseTime,
    });

    const resolver = makeInMemoryResolver(
      new Map([
        [service.did, service.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const dlgB64 = await makeDelegation(agent.did, service.did, mailbox, agent.mldsaKeyPair, baseTime);

    // 1. Residual P1: Queue retry exhaustion (msg.attempts === 8) marks DO `'failed'` + acks and UNBLOCKS resend!
    const queued: SendRetryQueueMessage[] = [];
    const retryQueue: RetryQueueProducer = {
      send(msg) {
        queued.push(msg);
        return Promise.resolve();
      },
    };
    const dailyLimitTransport = new CloudflareEmailTransport({
      sendEmail: {
        send() {
          return Promise.reject(new Error("E_DAILY_LIMIT_EXCEEDED: daily quota hit"));
        },
      },
      retryQueue,
      nowUnixSecs: () => baseTime,
    });
    const appFail = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: dailyLimitTransport,
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });

    const exhaustPayload = utf8Encode(
      JSON.stringify({
        to: [ownerEmail],
        subject: "Exhaust retries",
        text: "Will exhaust 8 retries then succeed on fresh send",
        delegation: dlgB64,
      }),
    );
    const reqExhaust = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: exhaustPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_exhaust_1",
      agentDidHeader: agent.did,
    });
    const respExhaust = await appFail.fetch(reqExhaust.request, env);
    expect(respExhaust.status).toBe(503);
    expect((await parseJsonObject(respExhaust))["queued_for_retry"]).toBe(true);
    expect(queued).toHaveLength(1);

    // Deliver at attempts = 8 (MAX_SEND_RETRY_ATTEMPTS) while still hitting E_DAILY_LIMIT_EXCEEDED
    const exhaustedBatch = makeMockBatch([queued[0]], 8);
    await appFail.queue(exhaustedBatch.batch, env);
    expect(exhaustedBatch.messages[0]?.acked).toBe(true);
    expect(exhaustedBatch.messages[0]?.retried).toBe(0);

    // DO status MUST be `'failed'` (never permanently wedged at `'queued_for_retry'` / 409!)
    const agentStub = env.AGENT_DO.get(env.AGENT_DO.idFromName(agent.did));
    const statusAfterExhaust = await agentStub.getSendStatus(queued[0]?.preparedDigest ?? "");
    expect(statusAfterExhaust?.status).toBe("failed");

    // Subsequent fresh send of the EXACT same message MUST now succeed (unblocked)!
    let freshSendCount = 0;
    const appSucceed = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: new CloudflareEmailTransport({
        sendEmail: {
          send() {
            freshSendCount += 1;
            return Promise.resolve({ messageId: "<cf-unblocked-1@agents.multimail.dev>" });
          },
        },
        nowUnixSecs: () => baseTime + 60,
      }),
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime + 60,
    });
    const reqUnblocked = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: exhaustPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime + 60,
      expires: baseTime + 180,
      nonce: "nonce_exhaust_2",
      agentDidHeader: agent.did,
    });
    const respUnblocked = await appSucceed.fetch(reqUnblocked.request, env);
    expect(respUnblocked.status).toBe(202);
    expect(freshSendCount).toBe(1);

    // 2. P2-1: Concurrent duplicate queue deliveries -> atomic claimQueuedRetry CAS sends ONCE!
    const casPayload = utf8Encode(
      JSON.stringify({
        to: [ownerEmail],
        subject: "CAS queue dedupe",
        text: "Two concurrent queue deliveries must only send once",
        delegation: dlgB64,
      }),
    );
    const reqCas = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: casPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_cas_1",
      agentDidHeader: agent.did,
    });
    expect((await appFail.fetch(reqCas.request, env)).status).toBe(503);
    expect(queued).toHaveLength(2);

    let casSends = 0;
    let releaseCas: (() => void) | undefined;
    const slowQueueTransport = new CloudflareEmailTransport({
      sendEmail: {
        send() {
          casSends += 1;
          return new Promise((resolve) => {
            releaseCas = () => {
              resolve({ messageId: "<cf-cas-ok@agents.multimail.dev>" });
            };
          });
        },
      },
      nowUnixSecs: () => baseTime + 120,
    });
    const appSlowQueue = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: slowQueueTransport,
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime + 120,
    });
    const batchA = makeMockBatch([queued[1]], 1);
    const batchB = makeMockBatch([queued[1]], 1);
    const runA = appSlowQueue.queue(batchA.batch, env);
    await new Promise((r) => setTimeout(r, 20));
    // Second concurrent consumer MUST lose claimQueuedRetry CAS and ack without sending!
    await appSlowQueue.queue(batchB.batch, env);
    expect(batchB.messages[0]?.acked).toBe(true);
    expect(casSends).toBe(1);
    releaseCas?.();
    await runA;
    expect(batchA.messages[0]?.acked).toBe(true);
    expect(casSends).toBe(1);

    // 3. P2-1: Enqueue failure (`SEND_RETRY_QUEUE.send` throws) rolls back DO status to `'failed'`!
    const failingQueueTransport = new CloudflareEmailTransport({
      sendEmail: {
        send() {
          return Promise.reject(new Error("E_RATE_LIMIT_EXCEEDED: burst limit"));
        },
      },
      retryQueue: {
        send() {
          return Promise.reject(new Error("queue producer down"));
        },
      },
      nowUnixSecs: () => baseTime,
    });
    const appFailEnqueue = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: failingQueueTransport,
      serviceDid: service.did,
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });
    const enqFailPayload = utf8Encode(
      JSON.stringify({
        to: [ownerEmail],
        subject: "Enqueue failure rollback",
        text: "Must roll back to failed if queue.send throws",
        delegation: dlgB64,
      }),
    );
    const reqEnqFail = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: enqFailPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_enq_fail_1",
      agentDidHeader: agent.did,
    });
    const respEnqFail = await appFailEnqueue.fetch(reqEnqFail.request, env);
    expect(respEnqFail.status).toBe(503);
    expect((await parseJsonObject(respEnqFail))["queued_for_retry"]).toBe(false);

    // Verify immediately retryable (NOT stuck in 409!)
    const reqEnqRetry = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: enqFailPayload,
      keyPair: agent.mldsaKeyPair,
      created: baseTime + 60,
      expires: baseTime + 180,
      nonce: "nonce_enq_fail_2",
      agentDidHeader: agent.did,
    });
    expect((await appSucceed.fetch(reqEnqRetry.request, env)).status).toBe(202);

    // 4. P2-2: Expired `'reserved'` lease (`reserved_until_ms <= nowMs`) is reclaimable instead of wedging at 409!
    const crashDigest = "c".repeat(64);
    const firstReserve = await agentStub.checkAndReserve("session:lease-test", baseTime, crashDigest, {
      mailbox,
      maxSendsPerHour: 20,
      maxSendsPerDay: 100,
    });
    expect(firstReserve.reserved).toBe(true);
    expect(firstReserve.existingStatus).toBe("none");

    // While lease is active (baseTime + 60s < baseTime + 300s), duplicate returns `in_flight`
    const activeReserve = await agentStub.checkAndReserve("session:lease-test", baseTime + 60, crashDigest, {
      mailbox,
      maxSendsPerHour: 20,
      maxSendsPerDay: 100,
    });
    expect(activeReserve.existingStatus).toBe("in_flight");

    // Once lease expires (baseTime + 301s >= baseTime + 300s), digest is cleanly reclaimable!
    const reclaimedReserve = await agentStub.checkAndReserve(
      "session:lease-test",
      baseTime + 301,
      crashDigest,
      {
        mailbox,
        maxSendsPerHour: 20,
        maxSendsPerDay: 100,
      },
    );
    expect(reclaimedReserve.reserved).toBe(true);
    expect(reclaimedReserve.existingStatus).toBe("none");
  });

  it("emits RFC 5322 <= 998-octet unfolded X-MM-Proof headers that pass mmv2-ingress parseHeadersStage -> parseMimeStage -> verifyMmProof without HEADER_LINE_TOO_LONG", async () => {
    const seedBytes = new Uint8Array(32).fill(0x73);
    const seedHex = hexEncodeLower(seedBytes);
    const service = await buildWebvhIdentityFromSeed("agents.multimail.dev:service", seedBytes);
    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate-rfc5322-line");
    const rcptMailboxStr = "syzy@agents.multimail.dev";

    await seedSendConfig(env.CONFIG_DB, {
      mailbox,
      ownerDid,
      ownerEmail,
      agentDid: agent.did,
      allowlist: [{ pattern: rcptMailboxStr, kind: "address" }],
      nowUnixSecs: baseTime,
    });

    const capture = new CaptureTransport();
    const resolver = makeInMemoryResolver(
      new Map([
        [service.did, service.didJsonl],
        [agent.did, agent.didJsonl],
      ]),
    );
    const app = createCoreHandler({
      didResolver: resolver,
      mailboxReader: new InMemoryMailboxReader(),
      outboundTransport: capture,
      serviceDid: service.did,
      v2MailDomain: "agents.multimail.dev",
      serviceSeedSecret: seedHex,
      approvalHmacSecret: TEST_HMAC_SECRET,
      nowUnixSecs: () => baseTime,
    });

    const dlgB64 = await makeDelegation(agent.did, service.did, mailbox, agent.mldsaKeyPair, baseTime);
    const req = await signHttpRequestMlDsa65({
      method: "POST",
      url: `https://api.agents.multimail.dev/v2/mailboxes/${mailbox}/messages`,
      body: utf8Encode(
        JSON.stringify({
          to: [rcptMailboxStr],
          subject: "Live CF Email Service unfolded header line check",
          text: "Hello from nate@ to syzy@ with unfolded X-MM-Proof headers.",
          delegation: dlgB64,
        }),
      ),
      keyPair: agent.mldsaKeyPair,
      created: baseTime,
      expires: baseTime + 120,
      nonce: "nonce_rfc5322_line_cap",
      agentDidHeader: agent.did,
    });

    const resp = await app.fetch(req.request, env);
    expect(resp.status).toBe(202);
    expect(capture.sent).toHaveLength(1);
    const signed = capture.sent[0];
    expect(signed).toBeDefined();
    if (signed === undefined) return;
    expect(signed.includesPk).toBe(true);
    expect(signed.totalCustomHeadersBytes).toBeLessThanOrEqual(CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);

    // Every header emitted by signServiceClaim / encodeMmProofHeadersV4 must fit
    // within RFC 5322 §2.1.1's 998-octet physical line limit when unfolded:
    // `utf8ByteLength(name) + 2 (": ") + utf8ByteLength(value) <= 998`.
    for (const h of signed.customHeaders) {
      const physicalLineBytes = utf8ByteLength(h.name) + 2 + utf8ByteLength(h.value);
      expect(physicalLineBytes).toBeLessThanOrEqual(MAX_HEADER_LINE_OCTETS);
    }

    // Serialize the exact signed message as raw RFC 5322 `.eml` with UNFOLDED
    // `X-MM-Proof*` headers (matching Cloudflare Email Service structured `send()`).
    const rawLines = [
      `From: ${signed.from}`,
      `To: ${signed.to.join(", ")}`,
      `Subject: ${signed.subject}`,
      `Date: Tue, 08 Dec 2026 16:00:00 +0000`,
      `Message-ID: <${signed.mmMsgId}>`,
      `MIME-Version: 1.0`,
      `Content-Type: text/plain; charset=utf-8`,
      ...signed.customHeaders.map((h) => `${h.name}: ${h.value}`),
      "",
      signed.text,
    ];
    const rawEmlBytes = utf8Encode(rawLines.join("\r\n"));
    const rcptParsed = parseMailboxAddr(rcptMailboxStr);
    expect(rcptParsed.ok).toBe(true);
    if (!rcptParsed.ok) return;

    const rawStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(rawEmlBytes);
        controller.close();
      },
    });
    const rawRes = await readRawBytesStage({
      stream: rawStream,
      rcptTo: rcptParsed.value,
      envelopeFrom: signed.from,
      receivedAtMs: baseTime * 1000,
    });
    expect(rawRes.ok).toBe(true);
    if (!rawRes.ok) return;

    // Must pass mmv2-ingress parseHeadersStage with ZERO HEADER_LINE_TOO_LONG error!
    const headersRes = parseHeadersStage(rawRes.value);
    expect(headersRes.ok).toBe(true);
    if (!headersRes.ok) return;

    const mimeRes = await parseMimeStage(headersRes.value);
    expect(mimeRes.ok).toBe(true);
    if (!mimeRes.ok) return;

    const authRead = readAuthStage(mimeRes.value);
    const proofChecked = await checkProofStage(authRead, {
      trustedServices: {
        trustedServiceDids: new Set([service.did]),
        trustedDelegationRoots: new Set([agent.did]),
      },
      didResolver: resolver,
      nowUnixSecs: baseTime,
    });
    expect(proofChecked.proofStatus.kind).toBe("verified");
    if (proofChecked.proofStatus.kind !== "verified") return;
    expect(proofChecked.proofStatus.proof.manifest.agentDid).toBe(agent.did);
    expect(proofChecked.proofStatus.proof.manifest.svcDid).toBe(service.did);
    expect(proofChecked.proofStatus.proof.verifiedOfflinePk).toBe(true);
    const tiered = computeTierStage(proofChecked, { isReplay: false });
    expect(tiered.tier).toBe("verified_agent_mldsa65");
  });
});
