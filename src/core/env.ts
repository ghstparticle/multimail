/**
 * Strongly typed Cloudflare Worker bindings and injectable runtime seams for `mmv2-core`.
 */

import type {
  AgentDO,
  CheckAndReserveRateLimits,
  CheckAndReserveResult,
  ClaimQueuedRetryResult,
  IdempotentSendRecord,
  NonceConsumeResult,
  RecordSubmittedResult,
  SendIdempotencyStatus,
  TaintMarkResult,
  TaintStatusResult,
} from "../do/agent.ts";
import type { DidResolver } from "../proof/webvh.ts";
import type { Kid } from "../shared/brand.ts";
import type { OutboundTransport, SendRetryQueueMessage } from "../transport/types.ts";
import type { MailboxDoNamespaceView, MailboxReader } from "./mailbox-client.ts";

export interface CoreEnv {
  readonly AGENT_DO: DurableObjectNamespace<AgentDO>;
  readonly MAILBOX_DO: MailboxDoNamespaceView;
  readonly CONFIG_DB: D1Database;
  readonly RAW_BUCKET: R2Bucket;
  readonly QUARANTINE_BUCKET: R2Bucket;
  readonly SEND_EMAIL?: SendEmail | undefined;
  readonly SEND_RETRY_QUEUE?: Queue<SendRetryQueueMessage> | undefined;
  readonly SERVICE_DID?: string | undefined;
  readonly TRUSTED_DELEGATION_ROOTS?: string | undefined;
  readonly V2_MAIL_DOMAIN?: string | undefined;
  readonly APPROVAL_BASE_URL?: string | undefined;
  readonly SYSTEM_MAIL_FROM?: string | undefined;
  readonly OWNER_NOTIFICATION_EMAIL?: string | undefined;
  readonly SERVICE_MLDSA_SEED?: string | undefined;
  readonly APPROVAL_HMAC_SECRET?: string | undefined;
  readonly MTA_STS_MODE?: string | undefined;
  readonly MTA_STS_MAX_AGE?: string | undefined;
}

/**
 * Agent-facing DO client used by HTTP request handlers.
 *
 * Intentionally omits `ownerClearTaint` so agent-reachable routes have NO
 * capability handle to clear taint (R-T2).
 */
export interface AgentDoClient {
  consumeNonce(
    agentDid: string,
    keyid: Kid,
    nonce: string,
    expiresUnixSecs: number,
    nowUnixSecs: number,
  ): Promise<NonceConsumeResult>;

  markTainted(
    agentDid: string,
    sessionId: string,
    nowUnixSecs: number,
    ttlSecs?: number,
  ): Promise<TaintMarkResult>;

  getTaintStatus(
    agentDid: string,
    sessionId: string,
    nowUnixSecs: number,
  ): Promise<TaintStatusResult>;

  checkAndReserve(
    agentDid: string,
    sessionKey: string,
    nowUnixSecs: number,
    preparedDigest: string,
    rateLimits?: CheckAndReserveRateLimits,
  ): Promise<CheckAndReserveResult>;

  claimQueuedRetry(
    agentDid: string,
    preparedDigest: string,
    nowMs: number,
  ): Promise<ClaimQueuedRetryResult>;

  getSendStatus(agentDid: string, preparedDigest: string): Promise<IdempotentSendRecord | null>;

  recordSubmitted(
    agentDid: string,
    preparedDigest: string,
    mailbox: string,
    messageId: string,
    status: SendIdempotencyStatus,
    nowUnixSecs: number,
    providerMessageId?: string,
    leaseUntilMs?: number,
  ): Promise<RecordSubmittedResult>;
}

export function createDurableObjectAgentClient(
  namespace: DurableObjectNamespace<AgentDO>,
): AgentDoClient {
  return {
    async consumeNonce(agentDid, keyid, nonce, expiresUnixSecs, nowUnixSecs) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.consumeNonce(keyid, nonce, expiresUnixSecs, nowUnixSecs);
    },
    async markTainted(agentDid, sessionId, nowUnixSecs, ttlSecs) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.markTainted(sessionId, nowUnixSecs, ttlSecs);
    },
    async getTaintStatus(agentDid, sessionId, nowUnixSecs) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.getTaintStatus(sessionId, nowUnixSecs);
    },
    async checkAndReserve(agentDid, sessionKey, nowUnixSecs, preparedDigest, rateLimits) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.checkAndReserve(sessionKey, nowUnixSecs, preparedDigest, rateLimits);
    },
    async claimQueuedRetry(agentDid, preparedDigest, nowMs) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.claimQueuedRetry(preparedDigest, nowMs);
    },
    async getSendStatus(agentDid, preparedDigest) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.getSendStatus(preparedDigest);
    },
    async recordSubmitted(
      agentDid,
      preparedDigest,
      mailbox,
      messageId,
      status,
      nowUnixSecs,
      providerMessageId,
      leaseUntilMs,
    ) {
      const stub = namespace.get(namespace.idFromName(agentDid));
      return stub.recordSubmitted(
        preparedDigest,
        mailbox,
        messageId,
        status,
        nowUnixSecs,
        providerMessageId,
        leaseUntilMs,
      );
    },
  };
}

export interface CoreRuntimeDeps {
  readonly didResolver: DidResolver;
  readonly mailboxReader: MailboxReader;
  readonly agentDo: AgentDoClient;
  readonly configDb: D1Database;
  readonly nowUnixSecs: () => number;
  readonly outboundTransport?: OutboundTransport | undefined;
  readonly systemMailTransport?: OutboundTransport | undefined;
  readonly serviceDid: string;
  readonly trustedDelegationRoots: ReadonlySet<string>;
  readonly v2MailDomain: string;
  readonly approvalBaseUrl: string;
  readonly systemMailFrom: string;
  readonly ownerNotificationEmail?: string | undefined;
  readonly serviceSeedSecret?: string | undefined;
  readonly approvalHmacSecret?: string | undefined;
}
