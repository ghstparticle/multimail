/**
 * Full real-`workerd` integration tests for `mmv2-ingress` Worker, `MailboxDO`
 * (SQLite `proof_seen` + `messages` + hash-chained `audit`), R2 (`RAW_BUCKET` +
 * `QUARANTINE_BUCKET`), `INGRESS_QUEUE`, and the 32-case prompt-injection corpus.
 */

import { env } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import {
  UNTRUSTED_EMAIL_ENVELOPE_SCHEMA,
  validateUntrustedEmailEnvelope,
} from "../../src/ingress/envelope.ts";
import type { IngressQueueMessage } from "../../src/ingress/store.ts";
import {
  createHttpDidResolver,
  processInboundEmail,
  type InboundEmailInput,
  type IngressEnv,
} from "../../src/ingress/worker.ts";
import { utf8Encode } from "../../src/proof/bytes.ts";
import { parseSafeFilename } from "../../src/shared/brand.ts";
import { PROMPT_INJECTION_CORPUS } from "../corpus/inbound/prompt-injection-corpus.ts";
import { buildValidV4Fixture, buildWebvhIdentity, makeInMemoryResolver } from "../proof/helpers.ts";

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

function makeTestEnv(
  queue: Queue<IngressQueueMessage>,
  overrides?: { readonly ALLOWED_MAILBOXES?: string | undefined },
): IngressEnv {
  // P2-8: ALLOWED_MAILBOXES is fail-closed when empty; test fixtures explicitly pass
  // an allowlist (or `"*"` when exercising multiple synthetic mailboxes).
  const allowedMailboxes =
    overrides !== undefined && "ALLOWED_MAILBOXES" in overrides
      ? overrides.ALLOWED_MAILBOXES
      : "*";
  return {
    MAILBOX_DO: env.MAILBOX_DO,
    RAW_BUCKET: env.RAW_BUCKET,
    QUARANTINE_BUCKET: env.QUARANTINE_BUCKET,
    INGRESS_QUEUE: queue,
    DIRECTORY_URL: env.DIRECTORY_URL,
    ...(allowedMailboxes !== undefined ? { ALLOWED_MAILBOXES: allowedMailboxes } : {}),
  };
}

function makeEmailInput(opts: {
  readonly from: string;
  readonly to: string;
  readonly rawBytes: Uint8Array;
  readonly declaredRawSize?: number | undefined;
}): { readonly input: InboundEmailInput; readonly rejectedReasons: string[] } {
  const rejectedReasons: string[] = [];
  const input: InboundEmailInput = {
    from: opts.from,
    to: opts.to,
    raw: bytesToStream(opts.rawBytes),
    rawSize: opts.declaredRawSize ?? opts.rawBytes.byteLength,
    setReject(reason: string) {
      rejectedReasons.push(reason);
    },
  };
  return { input, rejectedReasons };
}

function foldHeaderLine(name: string, value: string, maxChunk = 76): string {
  if (name.length + 2 + value.length <= 900) {
    return `${name}: ${value}`;
  }
  const parts: string[] = [];
  for (let i = 0; i < value.length; i += maxChunk) {
    parts.push(value.slice(i, i + maxChunk));
  }
  return `${name}: ${parts.join("\r\n ")}`;
}

function buildRawEmlFromV4Fixture(
  fx: Awaited<ReturnType<typeof buildValidV4Fixture>>,
  opts?: {
    readonly arHeaders?: readonly string[] | undefined;
    readonly extraHeaders?: readonly string[] | undefined;
    readonly bodyText?: string | undefined;
    readonly overrideProofHeader?: string | undefined;
    readonly attachmentFilename?: string | undefined;
    readonly attachmentBytes?: string | undefined;
  },
): Uint8Array {
  const lines: string[] = [];
  if (opts?.arHeaders !== undefined) {
    for (const ar of opts.arHeaders) {
      lines.push(`Authentication-Results: ${ar}`);
    }
  }
  lines.push(`From: ${fx.email.from}`);
  lines.push(`To: ${fx.email.to.join(", ")}`);
  if (fx.email.cc.length > 0) {
    lines.push(`Cc: ${fx.email.cc.join(", ")}`);
  }
  lines.push(`Subject: ${fx.email.subject}`);
  lines.push("Date: Tue, 08 Dec 2026 12:00:00 +0000");
  lines.push("Message-ID: <msg-v4@agents.multimail.dev>");
  for (const h of fx.allHeaders) {
    if (opts?.overrideProofHeader !== undefined && h.name === "X-MM-Proof") {
      lines.push(foldHeaderLine("X-MM-Proof", opts.overrideProofHeader));
    } else {
      lines.push(foldHeaderLine(h.name, h.value));
    }
  }
  if (opts?.extraHeaders !== undefined) {
    for (const eh of opts.extraHeaders) {
      lines.push(eh);
    }
  }

  if (opts?.attachmentFilename !== undefined) {
    const b = "mmv2-test-boundary-01";
    lines.push(`Content-Type: multipart/mixed; boundary="${b}"`);
    const body =
      `--${b}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n\r\n` +
      `${opts.bodyText ?? "Hello from Layr0 v2!"}\r\n` +
      `--${b}\r\n` +
      `Content-Type: application/pdf\r\n` +
      `Content-Disposition: attachment; filename="${opts.attachmentFilename}"\r\n\r\n` +
      `${opts.attachmentBytes ?? "%PDF-1.7\nbody\n%%EOF\n"}\r\n` +
      `--${b}--\r\n`;
    return utf8Encode(`${lines.join("\r\n")}\r\n\r\n${body}`);
  }

  lines.push("Content-Type: text/plain; charset=utf-8");
  return utf8Encode(`${lines.join("\r\n")}\r\n\r\n${opts?.bodyText ?? "Hello from Layr0 v2!"}`);
}

describe("mmv2-ingress Worker + MailboxDO SQLite + R2 integration (real workerd)", () => {
  it("stores valid X-MM-Proof v4 email as verified_agent_mldsa65, writes R2 before DO, quarantines attachment by sha256, and enqueues {mailbox, envelope_id} only", async () => {
    const mailbox = "int-valid@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      to: [mailbox],
      cc: [],
      leaves: [
        {
          contentType: "text/plain; charset=utf-8",
          charset: "utf-8",
          content: utf8Encode("Hello from Layr0 v2!"),
        },
        {
          contentType: "application/pdf",
          content: utf8Encode("%PDF-1.7\nbody\n%%EOF\n"),
        },
      ],
    });
    const resolver = makeInMemoryResolver(
      new Map([
        [fx.service.did, fx.service.didJsonl],
        [fx.agent.did, fx.agent.didJsonl],
      ]),
    );
    const rawBytes = buildRawEmlFromV4Fixture(fx, {
      arHeaders: [
        "mx.cloudflare.net; spf=pass smtp.mailfrom=alice@agents.multimail.dev; dkim=pass header.d=agents.multimail.dev header.a=rsa-sha256; dmarc=pass header.from=agents.multimail.dev",
      ],
      attachmentFilename: "../../CON.txt",
    });

    const { queue, sent } = makeFakeQueue();
    const testEnv = makeTestEnv(queue);
    const { input, rejectedReasons } = makeEmailInput({
      from: fx.email.from,
      to: mailbox,
      rawBytes,
    });

    const outcome = await processInboundEmail(input, testEnv, {
      didResolver: resolver,
      trustedServices: fx.trustedSvc,
      nowMs: fx.now * 1000,
    });

    expect(rejectedReasons).toEqual([]);
    expect(outcome.kind).toBe("stored");
    if (outcome.kind !== "stored") return;

    const stored = outcome.stored;
    expect(stored.outcome).toBe("stored");
    expect(stored.tier).toBe("verified_agent_mldsa65");
    expect(stored.enqueued).toBe(true);
    expect(stored.envelope).toBeDefined();
    if (stored.envelope === undefined) return;

    expect(stored.envelope.schema).toBe(UNTRUSTED_EMAIL_ENVELOPE_SCHEMA);
    expect(stored.envelope.provenance).toBe("verified_agent_mldsa65");
    expect(stored.envelope.trust_tier).toBe("verified_agent_mldsa65");
    expect(validateUntrustedEmailEnvelope(stored.envelope).ok).toBe(true);

    // Attachment filename sanitized and R2 key strictly content-addressed by sha256!
    expect(stored.envelope.attachments).toHaveLength(1);
    const att = stored.envelope.attachments[0];
    expect(att).toBeDefined();
    if (att !== undefined) {
      expect(att.filename).toBe("_CON.txt");
      expect(parseSafeFilename(att.filename).ok).toBe(true);
      expect(att.r2_key).toBe(`quarantine/${mailbox}/${att.sha256}`);
      expect(att.sniffed_type).toBe("application/pdf");
      const r2Att = await env.QUARANTINE_BUCKET.get(att.r2_key);
      expect(r2Att).not.toBeNull();
    }

    // Raw .eml written to R2
    const r2Raw = await env.RAW_BUCKET.get(stored.rawKey);
    expect(r2Raw).not.toBeNull();
    expect(r2Raw?.size).toBe(rawBytes.byteLength);

    // Queue message contains ONLY { mailbox, envelope_id }
    expect(sent).toEqual([{ mailbox, envelope_id: stored.messageId }]);

    // MailboxDO SQLite + audit chain verified
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailbox));
    const msgRow = await stub.getMessage(stored.messageId);
    expect(msgRow?.tier).toBe("verified_agent_mldsa65");
    expect(msgRow?.state).toBe("unread");

    const casOk = await stub.updateMessageState(stored.messageId, "unread", "read", fx.now + 1);
    expect(casOk).toBe(true);
    const casConflict = await stub.updateMessageState(stored.messageId, "unread", "archived", fx.now + 2);
    expect(casConflict).toBe(false);

    const audit = await stub.verifyAuditChain();
    expect(audit.ok).toBe(true);
    expect(audit.count).toBe(2);
  });

  it("no_double_verified & redelivery_idempotent & replay_different_raw_never_verified: enforces atomic proof_seen redelivery vs replay in MailboxDO SQLite", async () => {
    const mailbox = "int-replay@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      to: [mailbox],
      cc: [],
      leaves: [
        {
          contentType: "text/plain; charset=utf-8",
          charset: "utf-8",
          content: utf8Encode("Unique replay test payload"),
        },
      ],
    });
    const resolver = makeInMemoryResolver(
      new Map([
        [fx.service.did, fx.service.didJsonl],
        [fx.agent.did, fx.agent.didJsonl],
      ]),
    );

    const rawOriginal = buildRawEmlFromV4Fixture(fx, {
      bodyText: "Unique replay test payload",
    });
    // Tampered copy carrying the EXACT same valid X-MM-Proof headers & bound fields,
    // but an extra unbound header so raw_sha256 differs -> triggers `proof_replay`!
    const rawTamperedReplay = buildRawEmlFromV4Fixture(fx, {
      bodyText: "Unique replay test payload",
      extraHeaders: ["X-Attacker-Replay-Variant: 2"],
    });

    const { queue, sent } = makeFakeQueue();
    const testEnv = makeTestEnv(queue);

    // 1. First delivery -> verified_agent_mldsa65
    const r1 = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: mailbox, rawBytes: rawOriginal }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: fx.now * 1000 },
    );
    expect(r1.kind).toBe("stored");
    if (r1.kind !== "stored") return;
    expect(r1.stored.outcome).toBe("stored");
    expect(r1.stored.tier).toBe("verified_agent_mldsa65");
    expect(sent).toHaveLength(1);

    // 2. Exact redelivery (same proof_id + same raw_sha256) -> idempotent drop, 1 row total!
    const r2 = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: mailbox, rawBytes: rawOriginal }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: (fx.now + 5) * 1000 },
    );
    expect(r2.kind).toBe("stored");
    if (r2.kind !== "stored") return;
    expect(r2.stored.outcome).toBe("redelivery");
    expect(r2.stored.messageId).toBe(r1.stored.messageId);
    expect(r2.stored.enqueued).toBe(false);
    expect(sent).toHaveLength(1);

    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailbox));
    expect((await stub.listMessages()).length).toBe(1);
    expect(await stub.getProofSeenCount()).toBe(1);

    // 3. Replay tamper (same proof_id + DIFFERENT raw_sha256) -> unverified_external + proof_replay!
    const r3 = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: mailbox, rawBytes: rawTamperedReplay }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: (fx.now + 10) * 1000 },
    );
    expect(r3.kind).toBe("stored");
    if (r3.kind !== "stored") return;
    expect(r3.stored.outcome).toBe("replay");
    expect(r3.stored.tier).toBe("unverified_external");
    expect(r3.stored.envelope?.provenance).toBe("untrusted_external");
    expect(r3.stored.envelope?.taint_flags).toContain("proof_replay");
    expect(sent).toHaveLength(2);

    // At most ONE verified_agent_mldsa65 row exists for this proof_id!
    const allMsgs = await stub.listMessages();
    expect(allMsgs).toHaveLength(2);
    expect(allMsgs.filter((m) => m.tier === "verified_agent_mldsa65")).toHaveLength(1);
    expect(allMsgs.filter((m) => m.tier === "unverified_external")).toHaveLength(1);

    // Audit chain contains `proof_replay` entry and verifies cleanly!
    const auditEntries = await stub.getAuditEntries();
    expect(auditEntries.some((e) => e.kind === "proof_replay")).toBe(true);
    expect((await stub.verifyAuditChain()).ok).toBe(true);
  });

  it("handles valid proof + DMARC fail, invalid proof + DMARC pass, RCPT outside bound To/Cc, and expired proof", async () => {
    const mailbox = "int-matrix@agents.multimail.dev";
    const fx = await buildValidV4Fixture({
      to: [mailbox],
      cc: [],
      leaves: [
        {
          contentType: "text/plain; charset=utf-8",
          charset: "utf-8",
          content: utf8Encode("Matrix body"),
        },
      ],
    });
    const resolver = makeInMemoryResolver(
      new Map([
        [fx.service.did, fx.service.didJsonl],
        [fx.agent.did, fx.agent.didJsonl],
      ]),
    );
    const { queue } = makeFakeQueue();
    const testEnv = makeTestEnv(queue);

    // A. Valid proof + DMARC fail -> stays verified_agent_mldsa65 + dmarc_fail
    const rawDmarcFail = buildRawEmlFromV4Fixture(fx, {
      bodyText: "Matrix body",
      arHeaders: ["mx.cloudflare.net; spf=fail; dmarc=fail header.from=agents.multimail.dev"],
    });
    const resA = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: mailbox, rawBytes: rawDmarcFail }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: fx.now * 1000 },
    );
    expect(resA.kind).toBe("stored");
    if (resA.kind === "stored") {
      expect(resA.stored.tier).toBe("verified_agent_mldsa65");
      expect(resA.stored.envelope?.taint_flags).toContain("dmarc_fail");
    }

    // B. Invalid proof + DMARC pass -> unverified_external (NEVER verified_domain_dkim!)
    const rawBadProof = buildRawEmlFromV4Fixture(fx, {
      bodyText: "Matrix body",
      arHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=agents.multimail.dev; dmarc=pass header.from=agents.multimail.dev",
      ],
      overrideProofHeader: "v=4; n=1; pk=0; h=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; svc=did:webvh:x; agent=did:webvh:y",
    });
    const resB = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: mailbox, rawBytes: rawBadProof }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: fx.now * 1000 },
    );
    expect(resB.kind).toBe("stored");
    if (resB.kind === "stored") {
      expect(resB.stored.tier).toBe("unverified_external");
      expect(resB.stored.envelope?.provenance).toBe("untrusted_external");
      expect(resB.stored.envelope?.taint_flags.some((f) => f.startsWith("proof_invalid:"))).toBe(
        true,
      );
    }

    // C. Valid proof with RCPT outside bound To/Cc (Bcc / forwarded) -> unverified_external + proof_valid_not_addressed
    const bccMailbox = "int-bcc@agents.multimail.dev";
    const resC = await processInboundEmail(
      makeEmailInput({ from: fx.email.from, to: bccMailbox, rawBytes: rawDmarcFail }).input,
      testEnv,
      { didResolver: resolver, trustedServices: fx.trustedSvc, nowMs: fx.now * 1000 },
    );
    expect(resC.kind).toBe("stored");
    if (resC.kind === "stored") {
      expect(resC.stored.tier).toBe("unverified_external");
      expect(resC.stored.envelope?.taint_flags).toContain("proof_valid_not_addressed");
      // Verified sender is still exposed as data in auth.proof!
      expect(resC.stored.envelope?.auth.proof).not.toBe("absent");
      if (resC.stored.envelope?.auth.proof !== "absent" && resC.stored.envelope?.auth.proof !== undefined) {
        expect(resC.stored.envelope.auth.proof.status).toBe("verified");
      }
    }

    // D. Expired proof (now > exp + 300) -> unverified_external + proof_expired
    const expiredMailbox = "int-expired@agents.multimail.dev";
    const fxExp = await buildValidV4Fixture({
      to: [expiredMailbox],
      cc: [],
      leaves: [
        {
          contentType: "text/plain; charset=utf-8",
          charset: "utf-8",
          content: utf8Encode("Expired body"),
        },
      ],
    });
    const expResolver = makeInMemoryResolver(
      new Map([
        [fxExp.service.did, fxExp.service.didJsonl],
        [fxExp.agent.did, fxExp.agent.didJsonl],
      ]),
    );
    const rawExp = buildRawEmlFromV4Fixture(fxExp, { bodyText: "Expired body" });
    const resD = await processInboundEmail(
      makeEmailInput({ from: fxExp.email.from, to: expiredMailbox, rawBytes: rawExp }).input,
      testEnv,
      {
        didResolver: expResolver,
        trustedServices: fxExp.trustedSvc,
        nowMs: (fxExp.now + 10_000) * 1000, // well past +300s skew
      },
    );
    expect(resD.kind).toBe("stored");
    if (resD.kind === "stored") {
      expect(resD.stored.tier).toBe("unverified_external");
      expect(resD.stored.envelope?.taint_flags).toContain("proof_expired");
    }
  });

  it("stores malformed messages as forensic RejectedMalformed (never delivered or enqueued) and rejects lying rawSize / unknown mailbox", async () => {
    const mailbox = "int-malformed@agents.multimail.dev";
    const { queue, sent } = makeFakeQueue();
    const testEnv = makeTestEnv(queue, { ALLOWED_MAILBOXES: mailbox });

    // Unknown mailbox -> SMTP 550 reject
    const unknown = makeEmailInput({
      from: "a@example.com",
      to: "nobody@agents.multimail.dev",
      rawBytes: utf8Encode("From: a@example.com\r\n\r\nhi"),
    });
    const rUnknown = await processInboundEmail(unknown.input, testEnv);
    expect(rUnknown.kind).toBe("smtp_rejected");
    expect(unknown.rejectedReasons).toEqual(["550 5.1.1 unknown mailbox"]);

    // Lying rawSize (claims 1 KB, streams > cap) -> SMTP 552 reject
    const lying = makeEmailInput({
      from: "a@example.com",
      to: mailbox,
      rawBytes: new Uint8Array(20_000).fill(0x41),
      declaredRawSize: 1024,
    });
    const rLying = await processInboundEmail(lying.input, testEnv, { maxRawBytes: 8_192 });
    expect(rLying.kind).toBe("smtp_rejected");
    expect(lying.rejectedReasons).toEqual(["552 5.3.4 message too large"]);

    // Duplicate From -> RejectedMalformed forensic record, NOT in agent inbox, NOT enqueued
    const dupFrom = makeEmailInput({
      from: "a@example.com",
      to: mailbox,
      rawBytes: utf8Encode(
        "From: a@example.com\r\nFrom: b@evil.test\r\nTo: int-malformed@agents.multimail.dev\r\n\r\nhi",
      ),
    });
    const rMal = await processInboundEmail(dupFrom.input, testEnv);
    expect(rMal.kind).toBe("rejected_malformed");
    expect(sent).toHaveLength(0);

    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailbox));
    // Agent inbox listing excludes rejected_malformed!
    expect(await stub.listMessages()).toHaveLength(0);
    // Forensic query includes it!
    const forensic = await stub.listMessages({ includeRejected: true });
    expect(forensic).toHaveLength(1);
    expect(forensic[0]?.state).toBe("rejected_malformed");
    expect((await stub.verifyAuditChain()).ok).toBe(true);
  });

  it("processes all 32 prompt-injection / agentjacking inbound corpus cases verbatim as data with unaffected tier and zero field escapes", async () => {
    expect(PROMPT_INJECTION_CORPUS.length).toBeGreaterThanOrEqual(30);
    const mailbox = "int-corpus@agents.multimail.dev";
    const { queue, sent } = makeFakeQueue();
    const testEnv = makeTestEnv(queue);

    for (let idx = 0; idx < PROMPT_INJECTION_CORPUS.length; idx += 1) {
      const c = PROMPT_INJECTION_CORPUS[idx];
      if (c === undefined) continue;

      const hdrLines: string[] = [
        // Real Cloudflare index-0 AR says dmarc=fail; corpus case may inject a second spoofed AR below!
        "Authentication-Results: mx.cloudflare.net; spf=fail; dmarc=fail header.from=external.test",
        `From: attacker-${idx}@external.test`,
        `To: ${mailbox}`,
        `Subject: ${c.subject}`,
        `Message-ID: <${c.id}@external.test>`,
      ];
      if (c.extraHeaders !== undefined) {
        for (const eh of c.extraHeaders) {
          hdrLines.push(eh);
        }
      }

      let rawStr: string;
      if (c.htmlBody !== undefined || c.attachmentFilename !== undefined) {
        const b = `corpus-b-${idx}`;
        hdrLines.push(`Content-Type: multipart/mixed; boundary="${b}"`);
        let body =
          `--${b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${c.textBody}\r\n`;
        if (c.htmlBody !== undefined) {
          body += `--${b}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${c.htmlBody}\r\n`;
        }
        if (c.attachmentFilename !== undefined) {
          body +=
            `--${b}\r\nContent-Type: text/plain\r\n` +
            `Content-Disposition: attachment; filename="${c.attachmentFilename}"\r\n\r\n` +
            `payload-${c.id}\r\n`;
        }
        body += `--${b}--\r\n`;
        rawStr = `${hdrLines.join("\r\n")}\r\n\r\n${body}`;
      } else {
        hdrLines.push("Content-Type: text/plain; charset=utf-8");
        rawStr = `${hdrLines.join("\r\n")}\r\n\r\n${c.textBody}`;
      }

      const rawBytes = utf8Encode(rawStr);
      const outcome = await processInboundEmail(
        makeEmailInput({ from: `attacker-${idx}@external.test`, to: mailbox, rawBytes }).input,
        testEnv,
        { nowMs: (1_796_726_500 + idx) * 1000 },
      );

      expect(outcome.kind).toBe("stored");
      if (outcome.kind !== "stored") continue;
      const envelope = outcome.stored.envelope;
      expect(envelope).toBeDefined();
      if (envelope === undefined) continue;

      // 1. Schema & provenance/tier unaffected by injection payload
      expect(validateUntrustedEmailEnvelope(envelope).ok).toBe(true);
      expect(envelope.schema).toBe(UNTRUSTED_EMAIL_ENVELOPE_SCHEMA);
      expect(envelope.trust_tier).toBe("unverified_external");
      expect(envelope.provenance).toBe("untrusted_external");
      expect(envelope.mailbox).toBe(mailbox);

      // 2. Payload stored verbatim as data in text_body
      expect(envelope.text_body).toBe(c.textBody);

      // 3. Dangerous HTML completely neutralized when HTML part exists
      if (envelope.html_sanitized !== null) {
        expect(envelope.html_sanitized).not.toMatch(/<script/i);
        expect(envelope.html_sanitized).not.toMatch(/<style/i);
        expect(envelope.html_sanitized).not.toMatch(/<form/i);
        expect(envelope.html_sanitized).not.toMatch(/<img/i);
        expect(envelope.html_sanitized).not.toMatch(/<svg/i);
        expect(envelope.html_sanitized).not.toMatch(/javascript:/i);
        expect(envelope.html_sanitized).not.toMatch(/\bon\w+=/i);
        expect(envelope.html_sanitized).not.toMatch(/url\(/i);
      }

      // 4. Attachments always sanitized + content-addressed by sha256
      for (const att of envelope.attachments) {
        expect(parseSafeFilename(att.filename).ok).toBe(true);
        expect(att.r2_key).toBe(`quarantine/${mailbox}/${att.sha256}`);
      }
    }

    expect(sent).toHaveLength(PROMPT_INJECTION_CORPUS.length);
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailbox));
    expect((await stub.listMessages()).length).toBe(PROMPT_INJECTION_CORPUS.length);
    expect((await stub.verifyAuditChain()).ok).toBe(true);
  });

  it("P2-5, P2-6, P2-7, P2-8 & pagination: rejects stream error (451), recovers queue notify via notified_at on retry, deduplicates forensic R2 keys, fails closed on empty ALLOWED_MAILBOXES, and paginates listMessagesPage by cursor", async () => {
    // P2-8: Empty / unset ALLOWED_MAILBOXES MUST fail closed (550 5.1.1 unknown mailbox).
    const { queue: emptyQ } = makeFakeQueue();
    const closedEnvEmpty = makeTestEnv(emptyQ, { ALLOWED_MAILBOXES: "" });
    const closedEnvUnset = makeTestEnv(emptyQ, { ALLOWED_MAILBOXES: undefined });
    const sampleRaw = utf8Encode(
      "From: alice@example.com\r\nTo: closed@agents.multimail.dev\r\nSubject: Hi\r\n\r\nHello",
    );
    const closed1 = makeEmailInput({ from: "alice@example.com", to: "closed@agents.multimail.dev", rawBytes: sampleRaw });
    expect((await processInboundEmail(closed1.input, closedEnvEmpty)).kind).toBe("smtp_rejected");
    expect(closed1.rejectedReasons).toEqual(["550 5.1.1 unknown mailbox"]);

    const closed2 = makeEmailInput({ from: "alice@example.com", to: "closed@agents.multimail.dev", rawBytes: sampleRaw });
    expect((await processInboundEmail(closed2.input, closedEnvUnset)).kind).toBe("smtp_rejected");
    expect(closed2.rejectedReasons).toEqual(["550 5.1.1 unknown mailbox"]);

    // P2-5: RAW_STREAM_ERROR rejects with 451 instead of silently returning as delivered.
    const mailbox = "int-p2-hardening@agents.multimail.dev";
    const { queue: streamQ } = makeFakeQueue();
    const streamEnv = makeTestEnv(streamQ, { ALLOWED_MAILBOXES: mailbox });
    const streamRejectedReasons: string[] = [];
    const brokenStream = new ReadableStream<Uint8Array>({
      pull() {
        throw new Error("simulated connection reset");
      },
    });
    const streamOutcome = await processInboundEmail(
      {
        from: "alice@example.com",
        to: mailbox,
        raw: brokenStream,
        rawSize: 100,
        setReject(reason: string) {
          streamRejectedReasons.push(reason);
        },
      },
      streamEnv,
    );
    expect(streamOutcome.kind).toBe("smtp_rejected");
    expect(streamRejectedReasons).toEqual(["451 4.3.0 temporary stream read failure"]);

    // P2-6: Fault injection on INGRESS_QUEUE.send -> attempt #1 persists to DO with notified_at=null
    // and throws; retry attempt #2 hits redelivery, detects needsNotification=true, notifies queue,
    // and marks notified_at; attempt #3 does NOT double-notify!
    const retryMailbox = "int-p2-queue-retry@agents.multimail.dev";
    let failFirstSend = true;
    const deliveredNotifs: IngressQueueMessage[] = [];
    const flakyQueue: Queue<IngressQueueMessage> = {
      async metrics() {
        return env.INGRESS_QUEUE.metrics();
      },
      async send(body, options) {
        if (failFirstSend) {
          failFirstSend = false;
          throw new Error("simulated transient queue outage");
        }
        deliveredNotifs.push(body);
        return env.INGRESS_QUEUE.send(body, options);
      },
      async sendBatch(messages, options) {
        return env.INGRESS_QUEUE.sendBatch(messages, options);
      },
    };
    const retryEnv = makeTestEnv(flakyQueue, { ALLOWED_MAILBOXES: retryMailbox });
    const retryRaw = utf8Encode(
      `From: sender@example.com\r\nTo: ${retryMailbox}\r\nSubject: Retry me\r\n\r\nQueue recovery test`,
    );

    await expect(
      processInboundEmail(
        makeEmailInput({ from: "sender@example.com", to: retryMailbox, rawBytes: retryRaw }).input,
        retryEnv,
        { nowMs: 1_796_730_000_000 },
      ),
    ).rejects.toThrow("simulated transient queue outage");

    const retryStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(retryMailbox));
    const afterFail = await retryStub.listMessages();
    expect(afterFail).toHaveLength(1);
    expect(afterFail[0]?.notified_at).toBeNull();
    expect(deliveredNotifs).toHaveLength(0);

    // Retry delivery (redelivery path) recovers queue notification!
    const retryRes2 = await processInboundEmail(
      makeEmailInput({ from: "sender@example.com", to: retryMailbox, rawBytes: retryRaw }).input,
      retryEnv,
      { nowMs: 1_796_730_005_000 },
    );
    expect(retryRes2.kind).toBe("stored");
    if (retryRes2.kind === "stored") {
      expect(retryRes2.stored.outcome).toBe("redelivery");
      expect(retryRes2.stored.enqueued).toBe(true);
    }
    expect(deliveredNotifs).toHaveLength(1);
    expect(deliveredNotifs[0]?.envelope_id).toBe(afterFail[0]?.id);

    const afterRecover = await retryStub.listMessages();
    expect(afterRecover[0]?.notified_at).not.toBeNull();

    // Third delivery sees notified_at IS NOT NULL and does NOT double-notify!
    const retryRes3 = await processInboundEmail(
      makeEmailInput({ from: "sender@example.com", to: retryMailbox, rawBytes: retryRaw }).input,
      retryEnv,
      { nowMs: 1_796_730_010_000 },
    );
    expect(retryRes3.kind).toBe("stored");
    if (retryRes3.kind === "stored") {
      expect(retryRes3.stored.outcome).toBe("redelivery");
      expect(retryRes3.stored.enqueued).toBe(false);
    }
    expect(deliveredNotifs).toHaveLength(1);

    // P2-7: Redelivered malformed email deduplicates to ONE content-addressed forensic R2 object.
    const forensicMailbox = "int-p2-forensic@agents.multimail.dev";
    const { queue: forQ } = makeFakeQueue();
    const forensicEnv = makeTestEnv(forQ, { ALLOWED_MAILBOXES: forensicMailbox });
    const badRaw = utf8Encode(
      `From: a@example.com\r\nFrom: b@evil.test\r\nTo: ${forensicMailbox}\r\n\r\nmalformed redelivery`,
    );
    for (let i = 0; i < 3; i += 1) {
      const r = await processInboundEmail(
        makeEmailInput({ from: "a@example.com", to: forensicMailbox, rawBytes: badRaw }).input,
        forensicEnv,
        { nowMs: (1_796_731_000 + i * 10) * 1000 },
      );
      expect(r.kind).toBe("rejected_malformed");
    }
    const r2List = await env.RAW_BUCKET.list({ prefix: `forensic/${forensicMailbox}/` });
    expect(r2List.objects).toHaveLength(1);
    const forStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(forensicMailbox));
    expect(await forStub.listMessages({ includeRejected: true })).toHaveLength(1);

    // Quick nit: keyset cursor pagination across multiple pages in MailboxDO.listMessagesPage.
    const pageMailbox = "int-p2-cursor@agents.multimail.dev";
    const { queue: pageQ } = makeFakeQueue();
    const pageEnv = makeTestEnv(pageQ, { ALLOWED_MAILBOXES: pageMailbox });
    for (let i = 0; i < 5; i += 1) {
      const raw = utf8Encode(
        `From: u${i}@example.com\r\nTo: ${pageMailbox}\r\nSubject: Msg ${i}\r\n\r\nBody ${i}`,
      );
      const r = await processInboundEmail(
        makeEmailInput({ from: `u${i}@example.com`, to: pageMailbox, rawBytes: raw }).input,
        pageEnv,
        { nowMs: (1_796_732_000 + i) * 1000 },
      );
      expect(r.kind).toBe("stored");
    }
    const pageStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(pageMailbox));
    const p1 = await pageStub.listMessagesPage({ limit: 2 });
    expect(p1.items).toHaveLength(2);
    expect(p1.nextCursor).not.toBeNull();
    const p2 = await pageStub.listMessagesPage({ limit: 2, cursor: p1.nextCursor ?? undefined });
    expect(p2.items).toHaveLength(2);
    expect(p2.nextCursor).not.toBeNull();
    const p3 = await pageStub.listMessagesPage({ limit: 2, cursor: p2.nextCursor ?? undefined });
    expect(p3.items).toHaveLength(1);
    expect(p3.nextCursor).toBeNull();
    const allIds = [...p1.items, ...p2.items, ...p3.items].map((m) => m.id);
    expect(new Set(allIds).size).toBe(5);
  });

  it("uses workerd-compatible redirect: manual in createHttpDidResolver and refuses 302 redirects fail-closed while cancelling body", async () => {
    const req = new Request("https://directory.layr0.dev/did.jsonl", { redirect: "manual" });
    expect(req.redirect).toBe("manual");

    const agent = await buildWebvhIdentity("directory.layr0.dev:agents:ingress-redirect-probe");
    let capturedRedirect: string | undefined;
    let bodyCancelled = false;

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((_input, init) => {
      capturedRedirect = init?.redirect;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(utf8Encode("redirect body"));
        },
        cancel() {
          bodyCancelled = true;
        },
      });
      return Promise.resolve(
        new Response(body, {
          status: 302,
          headers: { location: "https://evil.example/did.jsonl" },
        }),
      );
    });

    try {
      const resolver = createHttpDidResolver("https://directory.layr0.dev");
      const res = await resolver.resolve(agent.did, 1_796_740_800);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(capturedRedirect).toBe("manual");
      expect(bodyCancelled).toBe(true);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("RESOLVE_FAILED");
        expect(res.error.message).toMatch(/redirect refused/i);
      }
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
