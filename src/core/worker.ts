/**
 * `mmv2-core` Cloudflare Worker entrypoint (PR3a + PR3b + PR4b).
 *
 * Exposes strictly RFC 9421 ML-DSA-65 authenticated agent endpoints:
 * - `GET  /v2/mailboxes/:addr/messages`
 * - `GET  /v2/mailboxes/:addr/messages/:id`
 * - `POST /v2/mailboxes/:addr/messages`
 *
 * Action-bound HMAC-SHA-256 signed owner approval endpoints:
 * - `GET  /v2/approvals/:id`          (read-only preview, ZERO state change; HTML or JSON)
 * - `POST /v2/approvals/:id/confirm`  (single-use atomic approve & send)
 * - `POST /v2/approvals/:id/reject`   (single-use atomic reject)
 *
 * Strict hostname-isolated RFC 8461 MTA-STS policy endpoint (`mta-sts.*` only):
 * - `GET  /.well-known/mta-sts.txt`   (all other paths return 404; non-GET returns 405)
 *
 * And `SEND_RETRY_QUEUE` consumer:
 * - `queue(batch, env, ctx)`          (idempotent retry delivery for transient CF quota errors)
 *
 * Intentionally exposes ZERO agent-reachable routes to clear taint (`ownerClearTaint`)
 * or mutate `agent_bindings`.
 */

import { AgentDO } from "../do/agent.ts";
import { CachingDidWebvhResolver, type DidResolver } from "../proof/webvh.ts";
import { CloudflareEmailTransport } from "../transport/cf-email.ts";
import type { OutboundTransport } from "../transport/types.ts";
import {
  createDurableObjectAgentClient,
  type AgentDoClient,
  type CoreEnv,
  type CoreRuntimeDeps,
} from "./env.ts";
import { HttpDidLogFetcher } from "./identity.ts";
import { DurableObjectMailboxReader, type MailboxReader } from "./mailbox-client.ts";
import { handleGetMessage, handleListMessages, jsonResponse } from "./routes/read.ts";
import {
  handleConfirmApproval,
  handleGetApprovalPreview,
  handleRejectApproval,
  handleSendMessage,
  handleSendRetryBatch,
} from "./routes/send.ts";

export { AgentDO };

export interface CoreAppOverrides {
  readonly didResolver?: DidResolver;
  readonly mailboxReader?: MailboxReader;
  readonly agentDo?: AgentDoClient;
  readonly outboundTransport?: OutboundTransport;
  readonly systemMailTransport?: OutboundTransport;
  readonly serviceDid?: string;
  readonly trustedDelegationRoots?: ReadonlySet<string>;
  readonly v2MailDomain?: string;
  readonly approvalBaseUrl?: string;
  readonly systemMailFrom?: string;
  readonly ownerNotificationEmail?: string;
  readonly serviceSeedSecret?: string | undefined;
  readonly approvalHmacSecret?: string | undefined;
  readonly mtaStsMode?: string | undefined;
  readonly mtaStsMaxAge?: string | undefined;
  readonly nowUnixSecs?: () => number;
}

const MESSAGES_COLLECTION_RE = /^\/v2\/mailboxes\/([^/]+)\/messages$/;
const GET_MESSAGE_RE = /^\/v2\/mailboxes\/([^/]+)\/messages\/([^/]+)$/;
const APPROVAL_PREVIEW_RE = /^\/v2\/approvals\/([^/]+)$/;
const APPROVAL_CONFIRM_RE = /^\/v2\/approvals\/([^/]+)\/confirm$/;
const APPROVAL_REJECT_RE = /^\/v2\/approvals\/([^/]+)\/reject$/;

export const DID_CACHE_TTL_SECS = 300;
const DEFAULT_V2_MAIL_DOMAIN = "agents.multimail.dev";
const DEFAULT_APPROVAL_BASE_URL = "https://api.agents.multimail.dev";
const DEFAULT_SYSTEM_MAIL_FROM = "system@agents.multimail.dev";

export const MTA_STS_WELL_KNOWN_PATH = "/.well-known/mta-sts.txt";
export const MTA_STS_MIN_MAX_AGE = 86_400;
export const MTA_STS_MAX_MAX_AGE = 31_557_600;
export const MTA_STS_DEFAULT_MAX_AGE = 86_400;
const MTA_STS_MX_PATTERN = "*.mx.cloudflare.net";

type MtaStsMode = "testing" | "enforce";

function parseMtaStsMode(raw: string | undefined): MtaStsMode | null {
  if (raw === undefined) {
    return "testing";
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed === "testing") {
    return "testing";
  }
  if (trimmed === "enforce") {
    return "enforce";
  }
  return null;
}

function parseMtaStsMaxAge(raw: string | undefined): number | null {
  if (raw === undefined) {
    return MTA_STS_DEFAULT_MAX_AGE;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return MTA_STS_DEFAULT_MAX_AGE;
  }
  if (!/^[1-9]\d*$/.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return null;
  }
  return Math.min(MTA_STS_MAX_MAX_AGE, Math.max(MTA_STS_MIN_MAX_AGE, parsed));
}

function handleMtaStsHostRequest(
  request: Request,
  pathname: string,
  modeRaw: string | undefined,
  maxAgeRaw: string | undefined,
): Response {
  if (pathname !== MTA_STS_WELL_KNOWN_PATH) {
    return new Response("Not Found\n", {
      status: 404,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "x-content-type-options": "nosniff",
      },
    });
  }

  if (request.method !== "GET") {
    return new Response("Method Not Allowed\n", {
      status: 405,
      headers: {
        allow: "GET",
        "content-type": "text/plain; charset=utf-8",
        "x-content-type-options": "nosniff",
      },
    });
  }

  const mode = parseMtaStsMode(modeRaw);
  const maxAge = parseMtaStsMaxAge(maxAgeRaw);
  if (mode === null || maxAge === null) {
    return new Response("Invalid MTA-STS policy configuration\n", {
      status: 500,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  }

  const body =
    `version: STSv1\r\n` +
    `mode: ${mode}\r\n` +
    `mx: ${MTA_STS_MX_PATTERN}\r\n` +
    `max_age: ${maxAge}\r\n`;

  return new Response(body, {
    status: 200,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "public, max-age=3600",
      "x-content-type-options": "nosniff",
    },
  });
}

function parseCsvSet(raw: string | undefined): ReadonlySet<string> {
  const out = new Set<string>();
  if (raw === undefined || raw.trim().length === 0) {
    return out;
  }
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length > 0) {
      out.add(trimmed);
    }
  }
  return out;
}

function buildRuntimeDeps(
  env: CoreEnv,
  defaultResolver: DidResolver,
  overrides?: CoreAppOverrides,
): CoreRuntimeDeps {
  const nowFn = overrides?.nowUnixSecs ?? (() => Math.floor(Date.now() / 1000));

  const defaultTransport: OutboundTransport | undefined =
    env.SEND_EMAIL !== undefined
      ? new CloudflareEmailTransport({
          sendEmail: env.SEND_EMAIL,
          retryQueue: env.SEND_RETRY_QUEUE,
          nowUnixSecs: nowFn,
        })
      : undefined;

  const outboundTransport = overrides?.outboundTransport ?? defaultTransport;
  const systemMailTransport = overrides?.systemMailTransport ?? outboundTransport;

  const hasSeedOverride = overrides !== undefined && "serviceSeedSecret" in overrides;
  const hasHmacOverride = overrides !== undefined && "approvalHmacSecret" in overrides;

  return {
    didResolver: overrides?.didResolver ?? defaultResolver,
    mailboxReader: overrides?.mailboxReader ?? new DurableObjectMailboxReader(env.MAILBOX_DO),
    agentDo: overrides?.agentDo ?? createDurableObjectAgentClient(env.AGENT_DO),
    configDb: env.CONFIG_DB,
    nowUnixSecs: nowFn,
    outboundTransport,
    systemMailTransport,
    serviceDid: overrides?.serviceDid ?? env.SERVICE_DID ?? "",
    trustedDelegationRoots:
      overrides?.trustedDelegationRoots ?? parseCsvSet(env.TRUSTED_DELEGATION_ROOTS),
    v2MailDomain: overrides?.v2MailDomain ?? env.V2_MAIL_DOMAIN ?? DEFAULT_V2_MAIL_DOMAIN,
    approvalBaseUrl:
      overrides?.approvalBaseUrl ?? env.APPROVAL_BASE_URL ?? DEFAULT_APPROVAL_BASE_URL,
    systemMailFrom: overrides?.systemMailFrom ?? env.SYSTEM_MAIL_FROM ?? DEFAULT_SYSTEM_MAIL_FROM,
    ownerNotificationEmail: overrides?.ownerNotificationEmail ?? env.OWNER_NOTIFICATION_EMAIL,
    serviceSeedSecret: hasSeedOverride ? overrides.serviceSeedSecret : env.SERVICE_MLDSA_SEED,
    approvalHmacSecret: hasHmacOverride ? overrides.approvalHmacSecret : env.APPROVAL_HMAC_SECRET,
  };
}

export function createCoreHandler(overrides?: CoreAppOverrides): {
  fetch(request: Request, env: CoreEnv): Promise<Response>;
  queue(batch: MessageBatch, env: CoreEnv, ctx?: ExecutionContext): Promise<void>;
} {
  // P2-2: 300 s DID cache TTL matches RFC 9421 ±300 s clock skew bound.
  const defaultResolver = new CachingDidWebvhResolver(new HttpDidLogFetcher(), DID_CACHE_TTL_SECS);

  return {
    async fetch(request: Request, env: CoreEnv): Promise<Response> {
      const url = new URL(request.url);
      const pathname = url.pathname;

      // Strict hostname isolation: `mta-sts.*` may ONLY serve `GET /.well-known/mta-sts.txt`.
      // Handled before constructing runtime deps so API/approval routes and secrets are unreachable.
      if (url.hostname.toLowerCase().startsWith("mta-sts.")) {
        const modeRaw =
          overrides !== undefined && "mtaStsMode" in overrides
            ? overrides.mtaStsMode
            : env.MTA_STS_MODE;
        const maxAgeRaw =
          overrides !== undefined && "mtaStsMaxAge" in overrides
            ? overrides.mtaStsMaxAge
            : env.MTA_STS_MAX_AGE;
        return handleMtaStsHostRequest(request, pathname, modeRaw, maxAgeRaw);
      }

      const deps = buildRuntimeDeps(env, defaultResolver, overrides);

      const collectionMatch = MESSAGES_COLLECTION_RE.exec(pathname);
      if (collectionMatch !== null) {
        const rawAddr = collectionMatch[1];
        if (rawAddr === undefined) {
          return jsonResponse({ error: "NOT_FOUND", message: "missing mailbox address" }, 404);
        }
        if (request.method === "GET") {
          return handleListMessages(request, rawAddr, deps);
        }
        if (request.method === "POST") {
          return handleSendMessage(request, rawAddr, deps);
        }
        return jsonResponse(
          { error: "METHOD_NOT_ALLOWED", message: `method ${request.method} not allowed` },
          405,
        );
      }

      const getMatch = GET_MESSAGE_RE.exec(pathname);
      if (getMatch !== null) {
        if (request.method !== "GET") {
          return jsonResponse(
            { error: "METHOD_NOT_ALLOWED", message: `method ${request.method} not allowed` },
            405,
          );
        }
        const rawAddr = getMatch[1];
        const rawId = getMatch[2];
        if (rawAddr === undefined || rawId === undefined) {
          return jsonResponse({ error: "NOT_FOUND", message: "missing route parameters" }, 404);
        }
        return handleGetMessage(request, rawAddr, rawId, deps);
      }

      const previewMatch = APPROVAL_PREVIEW_RE.exec(pathname);
      if (previewMatch !== null) {
        if (request.method !== "GET") {
          return jsonResponse(
            { error: "METHOD_NOT_ALLOWED", message: `method ${request.method} not allowed` },
            405,
          );
        }
        const rawId = previewMatch[1];
        if (rawId === undefined) {
          return jsonResponse({ error: "NOT_FOUND", message: "missing approval id" }, 404);
        }
        return handleGetApprovalPreview(request, rawId, deps);
      }

      const confirmMatch = APPROVAL_CONFIRM_RE.exec(pathname);
      if (confirmMatch !== null) {
        if (request.method !== "POST") {
          return jsonResponse(
            { error: "METHOD_NOT_ALLOWED", message: `method ${request.method} not allowed` },
            405,
          );
        }
        const rawId = confirmMatch[1];
        if (rawId === undefined) {
          return jsonResponse({ error: "NOT_FOUND", message: "missing approval id" }, 404);
        }
        return handleConfirmApproval(request, rawId, deps);
      }

      const rejectMatch = APPROVAL_REJECT_RE.exec(pathname);
      if (rejectMatch !== null) {
        if (request.method !== "POST") {
          return jsonResponse(
            { error: "METHOD_NOT_ALLOWED", message: `method ${request.method} not allowed` },
            405,
          );
        }
        const rawId = rejectMatch[1];
        if (rawId === undefined) {
          return jsonResponse({ error: "NOT_FOUND", message: "missing approval id" }, 404);
        }
        return handleRejectApproval(request, rawId, deps);
      }

      return jsonResponse({ error: "NOT_FOUND", message: "route not found" }, 404);
    },

    async queue(batch: MessageBatch, env: CoreEnv): Promise<void> {
      const deps = buildRuntimeDeps(env, defaultResolver, overrides);
      await handleSendRetryBatch(batch, deps);
    },
  };
}

const defaultHandler = createCoreHandler();

export default {
  async fetch(request: Request, env: CoreEnv): Promise<Response> {
    return defaultHandler.fetch(request, env);
  },
  async queue(batch: MessageBatch, env: CoreEnv, ctx: ExecutionContext): Promise<void> {
    await defaultHandler.queue(batch, env, ctx);
  },
};
