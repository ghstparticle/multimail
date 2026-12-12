/**
 * Deterministic test fixture builders for `did:webvh` v1.0 logs and `X-MM-Proof` v4 bundles.
 */

import { utf8Encode } from "../../src/proof/bytes.ts";
import {
  computeMessageHashV4,
  computeMmBodyV1Hash,
  type CanonicalMimeLeaf,
  type EmailMessageHeadersV4,
} from "../../src/proof/canon.ts";
import {
  issueDelegationMlDsa65,
  type DelegationV2Payload,
} from "../../src/proof/delegation.ts";
import { computeSha256Multihash, encodeMlDsa65Multikey } from "../../src/proof/kid.ts";
import {
  generateMlDsa65KeyPair,
  type GeneratedMlDsa65KeyPair,
} from "../../src/proof/mldsa.ts";
import {
  encodeMmProofHeadersV4,
  signServiceClaimMlDsa65,
  type OrderedHeader,
  type ServiceClaimPayload,
  type TrustedServiceSet,
} from "../../src/proof/mm-proof.ts";
import {
  CachingDidWebvhResolver,
  computeJcsEntryHash,
  computeNextKeyHash,
  generateWebvhUpdateKey,
  SCID_PLACEHOLDER,
  signEddsaJcs2022Proof,
  WEBVH_METHOD_V1,
  webvhUnavailableErr,
  type DidLogFetcher,
  type GeneratedUpdateKey,
  type JsonObject,
} from "../../src/proof/webvh.ts";
import { err, ok } from "../../src/shared/result.ts";

export interface BuiltWebvhIdentity {
  readonly did: string;
  readonly scid: string;
  readonly didJsonl: string;
  readonly mldsaKeyPair: GeneratedMlDsa65KeyPair;
  readonly updateKey1: GeneratedUpdateKey;
  readonly nextUpdateKey2: GeneratedUpdateKey;
  readonly latestVersionId: string;
}

export async function buildWebvhIdentity(
  hostAndPath: string,
  versionTime = "2026-12-08T12:00:00Z",
): Promise<BuiltWebvhIdentity> {
  const mldsaRes = await generateMlDsa65KeyPair();
  if (!mldsaRes.ok) throw new Error(mldsaRes.error.message);
  const uk1Res = await generateWebvhUpdateKey();
  if (!uk1Res.ok) throw new Error(uk1Res.error.message);
  const uk2Res = await generateWebvhUpdateKey();
  if (!uk2Res.ok) throw new Error(uk2Res.error.message);

  const mkRes = encodeMlDsa65Multikey(mldsaRes.value.rawPublicKey);
  if (!mkRes.ok) throw new Error(mkRes.error.message);

  const nextHash = await computeNextKeyHash(uk2Res.value.multikey);
  const placeholderDid = `did:webvh:${SCID_PLACEHOLDER}:${hostAndPath}`;

  const stateTemplate = (did: string): JsonObject => ({
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [
      {
        id: `${did}#pq-1`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: mkRes.value,
      },
    ],
    authentication: [`${did}#pq-1`],
    assertionMethod: ["#pq-1"],
  });

  const prelimEntry: JsonObject = {
    versionId: SCID_PLACEHOLDER,
    versionTime,
    parameters: {
      method: WEBVH_METHOD_V1,
      scid: SCID_PLACEHOLDER,
      updateKeys: [uk1Res.value.multikey],
      nextKeyHashes: [nextHash],
      portable: false,
    },
    state: stateTemplate(placeholderDid),
  };
  const scid = await computeJcsEntryHash(prelimEntry);
  const did = `did:webvh:${scid}:${hostAndPath}`;

  const resolvedParams: JsonObject = {
    method: WEBVH_METHOD_V1,
    scid,
    updateKeys: [uk1Res.value.multikey],
    nextKeyHashes: [nextHash],
    portable: false,
  };
  const resolvedState = stateTemplate(did);

  const entryHash = await computeJcsEntryHash({
    versionId: scid,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  });
  const versionId = `1-${entryHash}`;

  const docForSign: JsonObject = {
    versionId,
    versionTime,
    parameters: resolvedParams,
    state: resolvedState,
  };
  const proof = await signEddsaJcs2022Proof(uk1Res.value, docForSign, versionTime);
  const fullEntry: JsonObject = { ...docForSign, proof: [proof] };

  return {
    did,
    scid,
    didJsonl: `${JSON.stringify(fullEntry)}\n`,
    mldsaKeyPair: mldsaRes.value,
    updateKey1: uk1Res.value,
    nextUpdateKey2: uk2Res.value,
    latestVersionId: versionId,
  };
}

export async function appendWebvhEntry(
  prevVersionId: string,
  prevNum: number,
  did: string,
  newMldsaRawPk: Uint8Array,
  currentUpdateKey: GeneratedUpdateKey,
  nextUpdateKey: GeneratedUpdateKey | undefined,
  versionTime: string,
  options?: { readonly deactivated?: boolean; readonly omitNextKeyHashes?: boolean },
): Promise<{ readonly line: string; readonly versionId: string }> {
  const mkRes = encodeMlDsa65Multikey(newMldsaRawPk);
  if (!mkRes.ok) throw new Error(mkRes.error.message);

  const paramsObj: Record<string, JsonObject[string]> = {
    updateKeys: [currentUpdateKey.multikey],
  };
  if (options?.deactivated === true) {
    paramsObj["deactivated"] = true;
  } else if (options?.omitNextKeyHashes !== true && nextUpdateKey !== undefined) {
    paramsObj["nextKeyHashes"] = [await computeNextKeyHash(nextUpdateKey.multikey)];
  }

  const state: JsonObject = {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [
      {
        id: `${did}#pq-next`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: mkRes.value,
      },
    ],
    authentication: [`${did}#pq-next`],
    assertionMethod: ["#pq-next"],
  };

  const entryHash = await computeJcsEntryHash({
    versionId: prevVersionId,
    versionTime,
    parameters: paramsObj,
    state,
  });
  const versionId = `${prevNum + 1}-${entryHash}`;
  const docForSign: JsonObject = {
    versionId,
    versionTime,
    parameters: paramsObj,
    state,
  };
  const proof = await signEddsaJcs2022Proof(currentUpdateKey, docForSign, versionTime);
  return {
    line: JSON.stringify({ ...docForSign, proof: [proof] }),
    versionId,
  };
}

export function makeInMemoryResolver(logs: ReadonlyMap<string, string>): CachingDidWebvhResolver {
  const fetcher: DidLogFetcher = {
    fetchDidJsonl(did: string) {
      const log = logs.get(did);
      if (log === undefined) {
        return Promise.resolve(err(webvhUnavailableErr(`DID not found: ${did}`)));
      }
      return Promise.resolve(ok(log));
    },
  };
  return new CachingDidWebvhResolver(fetcher, 3600);
}

export interface ValidV4Fixture {
  readonly now: number;
  readonly service: BuiltWebvhIdentity;
  readonly agent: BuiltWebvhIdentity;
  readonly resolver: CachingDidWebvhResolver;
  readonly trustedSvc: TrustedServiceSet;
  readonly leaves: readonly CanonicalMimeLeaf[];
  readonly email: EmailMessageHeadersV4;
  readonly delegationPayload: DelegationV2Payload;
  readonly delegationCose: Uint8Array;
  readonly serviceClaim: ServiceClaimPayload;
  readonly serviceCose: Uint8Array;
  readonly proofHeaders: readonly OrderedHeader[];
  readonly allHeaders: readonly OrderedHeader[];
}

export async function buildValidV4Fixture(overrides?: {
  readonly includePk?: boolean;
  readonly otherCustomHeadersBytes?: number;
  readonly from?: string;
  readonly to?: readonly string[];
  readonly cc?: readonly string[];
  readonly subject?: string;
  readonly cmd?: string;
  readonly dlgNbf?: number;
  readonly dlgExp?: number;
  readonly claimIat?: number;
  readonly claimExp?: number;
  readonly leaves?: readonly CanonicalMimeLeaf[];
}): Promise<ValidV4Fixture> {
  const now = 1_796_740_800; // 2026-12-08T16:00:00Z
  const service = await buildWebvhIdentity("agents.multimail.dev:service");
  const agent = await buildWebvhIdentity("directory.layr0.dev:agents:nate");

  const logs = new Map<string, string>([
    [service.did, service.didJsonl],
    [agent.did, agent.didJsonl],
  ]);
  const resolver = makeInMemoryResolver(logs);
  const trustedSvc: TrustedServiceSet = {
    trustedServiceDids: new Set([service.did]),
    trustedDelegationRoots: new Set([agent.did]),
  };

  const leaves: readonly CanonicalMimeLeaf[] = overrides?.leaves ?? [
    {
      contentType: "text/plain; charset=utf-8",
      charset: "utf-8",
      content: utf8Encode("Hello from MultiMail v2!\nSecond line.\n"),
    },
  ];
  const bodyHashRes = await computeMmBodyV1Hash(leaves);
  if (!bodyHashRes.ok) throw new Error(bodyHashRes.error.message);

  const from = overrides?.from ?? "nate@agents.multimail.dev";
  const to = overrides?.to ?? ["alice@example.com"];
  const cc = overrides?.cc ?? ["bob@example.com"];
  const subject = overrides?.subject ?? "Quarterly Report";
  const iat = overrides?.claimIat ?? now;
  const email: EmailMessageHeadersV4 = {
    mmMsgId: "01JFMV2TEST000000000000001@agents.multimail.dev",
    from,
    to,
    cc,
    subject,
    iat,
    bodySha256: bodyHashRes.value,
  };

  const msgHashRes = await computeMessageHashV4(email);
  if (!msgHashRes.ok) throw new Error(msgHashRes.error.message);

  const delegationPayload: DelegationV2Payload = {
    iss: agent.did,
    aud: service.did,
    sub: agent.did,
    cmd: overrides?.cmd ?? "/email/send",
    pol: [["==", ".from", from.trim().toLowerCase()]],
    nonce: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8),
    nbf: overrides?.dlgNbf ?? now - 60,
    exp: overrides?.dlgExp ?? now + 3600,
    prf: [],
  };

  const dlgRes = await issueDelegationMlDsa65(
    delegationPayload,
    agent.mldsaKeyPair.privateKey,
    agent.mldsaKeyPair.rawPublicKey,
  );
  if (!dlgRes.ok) throw new Error(dlgRes.error.message);
  const delegationCose = dlgRes.value;
  const dlgHash = await computeSha256Multihash(delegationCose);

  const serviceClaim: ServiceClaimPayload = {
    iss: service.did,
    agent: agent.did,
    from: from.trim().toLowerCase(),
    msg: msgHashRes.value,
    dlgHash,
    iat,
    exp: overrides?.claimExp ?? now + 3600,
  };
  const svcCoseRes = await signServiceClaimMlDsa65(
    serviceClaim,
    service.mldsaKeyPair.privateKey,
    service.mldsaKeyPair.rawPublicKey,
  );
  if (!svcCoseRes.ok) throw new Error(svcCoseRes.error.message);
  const serviceCose = svcCoseRes.value;

  const includePk = overrides?.includePk ?? true;
  const encodedRes = await encodeMmProofHeadersV4(
    service.did,
    agent.did,
    serviceCose,
    delegationCose,
    includePk ? agent.mldsaKeyPair.rawPublicKey : undefined,
    overrides?.otherCustomHeadersBytes ?? 0,
  );
  if (!encodedRes.ok) throw new Error(encodedRes.error.message);

  const proofHeaders = encodedRes.value.headers;
  const allHeaders: readonly OrderedHeader[] = [
    { name: "X-MM-Msg-Id", value: email.mmMsgId },
    ...proofHeaders,
  ];

  return {
    now,
    service,
    agent,
    resolver,
    trustedSvc,
    leaves,
    email,
    delegationPayload,
    delegationCose,
    serviceClaim,
    serviceCose,
    proofHeaders,
    allHeaders,
  };
}
