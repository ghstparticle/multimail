/**
 * UCAN-v1 CBOR delegation verifier & encoder over pure ML-DSA-65 `COSE_Sign1`.
 *
 * Security invariants (INV-8, INV-9):
 * - Deny unknown fields in the delegation payload CBOR map.
 * - Fail-closed `pol` predicate grammar: ONLY `["==", ".from", "<addr-spec>"]`.
 * - Time bounds: `nbf <= exp`, `nbf - 300 <= now <= exp + 300`, `/email/*` TTL <= 86,400 s.
 * - Capability hierarchy: `cmd` must start with `/`; segment-boundary prefix attenuation.
 * - Hash-linked `prf` DAG: 34-byte `sha2-256` multihashes, <= 8 per node, no duplicates
 *   within a node, <= 64 total visits with memoization, depth <= 16, cycle detection.
 */

import { type Kid } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  asciiLowerCase,
  base58Encode,
  constantTimeEqual,
  hexEncodeLower,
  trimAsciiSpHtab,
} from "./bytes.ts";
import {
  cborArray,
  cborBytes,
  cborInt,
  cborMap,
  cborText,
  decodeCbor,
  encodeCbor,
  type CborValue,
} from "./cbor.ts";
import {
  parseCoseSign1,
  signCoseSign1MlDsa65,
  TYP_LAYR0_DELEGATION,
  verifyCoseSign1MlDsa65,
} from "./cose.ts";
import { computeSha256Multihash, validateKidBytes } from "./kid.ts";

export const CLOCK_SKEW_SECS = 300;
export const MAX_DELEGATION_CHAIN_DEPTH = 16;
export const MAX_DELEGATION_PAYLOAD_SIZE = 8_192;
export const DEFAULT_EMAIL_DELEGATION_TTL_SECS = 86_400;
export const MAX_PRF_PER_NODE = 8;
export const MAX_DAG_NODE_VISITS = 64;

export type RawPolicyStatement = readonly string[];

export interface DelegationV2Payload {
  readonly iss: string;
  readonly aud: string;
  readonly sub: string;
  readonly cmd: string;
  readonly pol: readonly RawPolicyStatement[];
  readonly nonce: Uint8Array;
  readonly nbf?: number | undefined;
  readonly exp: number;
  readonly prf: readonly Uint8Array[];
  readonly meta?: Readonly<Record<string, string>> | undefined;
}

export interface PolicyContext {
  readonly from?: string | undefined;
}

export type DelegationError = {
  readonly code:
    | "COSE_VERIFICATION"
    | "PAYLOAD_DECODE"
    | "UNKNOWN_FIELD"
    | "UNKNOWN_ISSUER"
    | "UNTRUSTED_ROOT"
    | "EXPIRED"
    | "NOT_YET_VALID"
    | "INVALID_CAPABILITY"
    | "ATTENUATION_VIOLATION"
    | "BROKEN_CHAIN"
    | "BROKEN_SUBJECT_CHAIN"
    | "MALFORMED_PROOF_HASH"
    | "MISSING_PARENT_PROOF"
    | "PARENT_HASH_MISMATCH"
    | "CHAIN_TOO_DEEP"
    | "CYCLE_DETECTED"
    | "TOO_MANY_PARENT_PROOFS"
    | "DUPLICATE_PARENT_PROOF"
    | "NODE_VISIT_BUDGET_EXCEEDED"
    | "EMAIL_TTL_EXCEEDED"
    | "UNSUPPORTED_POLICY_PREDICATE"
    | "POLICY_VIOLATION"
    | "AUDIENCE_MISMATCH"
    | "SUBJECT_MISMATCH";
  readonly message: string;
};

export interface VerifiedDelegation {
  readonly payload: DelegationV2Payload;
  readonly kid: Kid;
  readonly kidBytes: Uint8Array;
  readonly verifiedMlDsa65Pk: Uint8Array;
  readonly enforcedFrom: string | undefined;
  readonly chainDepth: number;
}

/**
 * Resolve an issuer DID to candidate ML-DSA-65 raw public keys (1,952 bytes each).
 * Returns `undefined` or an empty array when the issuer cannot be resolved.
 */
export type DelegationKeyResolver = (
  issuerDid: string,
  kidBytes?: Uint8Array,
) => Promise<Uint8Array | undefined> | Uint8Array | undefined;

export function normalizeAddrSpecRaw(addr: string): string {
  return asciiLowerCase(trimAsciiSpHtab(addr));
}

/**
 * Validate a UCAN capability path (must start with `/`).
 */
export function isValidCapabilityPath(cmd: string): boolean {
  return cmd.startsWith("/");
}

/**
 * Return true iff `child` is equal to or attenuated under `parent` at a segment boundary.
 * `"/"` is the root wildcard authorizing every capability path.
 */
export function isCapabilitySubsetOf(child: string, parent: string): boolean {
  if (!isValidCapabilityPath(child) || !isValidCapabilityPath(parent)) {
    return false;
  }
  if (parent === "/") {
    return true;
  }
  if (child === parent) {
    return true;
  }
  return child.startsWith(parent) && child.charCodeAt(parent.length) === 0x2f /* '/' */;
}

function parsePolicyStatement(raw: RawPolicyStatement): Result<string, DelegationError> {
  if (raw.length !== 3 || raw[0] !== "==" || raw[1] !== ".from") {
    return err({
      code: "UNSUPPORTED_POLICY_PREDICATE",
      message: `unsupported policy predicate (fail-closed): ${raw.join(" ")}`,
    });
  }
  const value = raw[2];
  if (value === undefined || trimAsciiSpHtab(value).length === 0) {
    return err({
      code: "UNSUPPORTED_POLICY_PREDICATE",
      message: "empty .from policy predicate value",
    });
  }
  return ok(normalizeAddrSpecRaw(value));
}

function evaluatePolicies(
  rawPol: readonly RawPolicyStatement[],
  ctx: PolicyContext,
): Result<string | undefined, DelegationError> {
  let matchedFrom: string | undefined;
  for (const stmt of rawPol) {
    const parsed = parsePolicyStatement(stmt);
    if (!parsed.ok) {
      return parsed;
    }
    const expectedFrom = parsed.value;
    if (matchedFrom !== undefined && matchedFrom !== expectedFrom) {
      return err({
        code: "POLICY_VIOLATION",
        message: `conflicting .from policy predicates: '${matchedFrom}' vs '${expectedFrom}'`,
      });
    }
    const actual = ctx.from !== undefined ? normalizeAddrSpecRaw(ctx.from) : "";
    if (actual !== expectedFrom) {
      return err({
        code: "POLICY_VIOLATION",
        message: `policy violation on .from: expected '${expectedFrom}', got '${actual}'`,
      });
    }
    matchedFrom = expectedFrom;
  }
  return ok(matchedFrom);
}

/**
 * Decode a `DelegationV2Payload` from deterministic CBOR bytes, failing closed on
 * any unknown field, missing required field, wrong type, or oversized payload.
 */
export function decodeDelegationPayloadCbor(
  bytes: Uint8Array,
): Result<DelegationV2Payload, DelegationError> {
  if (bytes.byteLength > MAX_DELEGATION_PAYLOAD_SIZE) {
    return err({
      code: "PAYLOAD_DECODE",
      message: `delegation payload exceeds ${MAX_DELEGATION_PAYLOAD_SIZE} bytes`,
    });
  }
  // Rust `ciborium`/serde serializes `DelegationV2Payload` in struct declaration order
  // (`iss, aud, sub, cmd, pol, nonce, nbf?, exp, prf, meta?`), not RFC 8949 §4.2.1
  // length-first order. Pass `canonicalMapKeys: false` here for byte compatibility with
  // shipped layr0-v0.1.0 & PR #80 while keeping duplicate-key, non-minimal-int,
  // indefinite-length, unknown-field, and trailing-byte checks strictly enforced.
  const decoded = decodeCbor(bytes, {
    maxBytes: MAX_DELEGATION_PAYLOAD_SIZE,
    canonicalMapKeys: false,
  });
  if (!decoded.ok) {
    return err({
      code: "PAYLOAD_DECODE",
      message: `delegation CBOR decode failed: ${decoded.error.message}`,
    });
  }
  if (decoded.value.kind !== "map") {
    return err({
      code: "PAYLOAD_DECODE",
      message: "delegation payload must be a CBOR map",
    });
  }

  let iss: string | undefined;
  let aud: string | undefined;
  let sub: string | undefined;
  let cmd: string | undefined;
  let pol: RawPolicyStatement[] = [];
  let nonce: Uint8Array | undefined;
  let nbf: number | undefined;
  let exp: number | undefined;
  let prf: Uint8Array[] = [];
  let meta: Record<string, string> | undefined;

  for (const [k, v] of decoded.value.entries) {
    if (k.kind !== "text") {
      return err({
        code: "PAYLOAD_DECODE",
        message: "delegation payload keys must be text strings",
      });
    }
    switch (k.value) {
      case "iss":
        if (v.kind !== "text") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.iss must be text" });
        }
        iss = v.value;
        break;
      case "aud":
        if (v.kind !== "text") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.aud must be text" });
        }
        aud = v.value;
        break;
      case "sub":
        if (v.kind !== "text") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.sub must be text" });
        }
        sub = v.value;
        break;
      case "cmd":
        if (v.kind !== "text") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.cmd must be text" });
        }
        cmd = v.value;
        break;
      case "pol": {
        if (v.kind !== "array") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.pol must be an array" });
        }
        const statements: RawPolicyStatement[] = [];
        for (const stmtVal of v.value) {
          if (stmtVal.kind !== "array") {
            return err({
              code: "PAYLOAD_DECODE",
              message: "delegation.pol entry must be a string array",
            });
          }
          const tuple: string[] = [];
          for (const elem of stmtVal.value) {
            if (elem.kind !== "text") {
              return err({
                code: "PAYLOAD_DECODE",
                message: "delegation.pol tuple element must be text",
              });
            }
            tuple.push(elem.value);
          }
          statements.push(tuple);
        }
        pol = statements;
        break;
      }
      case "nonce":
        if (v.kind !== "bytes") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.nonce must be bstr" });
        }
        nonce = v.value;
        break;
      case "nbf":
        if (v.kind !== "int" || v.value < 0) {
          return err({
            code: "PAYLOAD_DECODE",
            message: "delegation.nbf must be a non-negative integer",
          });
        }
        nbf = v.value;
        break;
      case "exp":
        if (v.kind !== "int" || v.value < 0) {
          return err({
            code: "PAYLOAD_DECODE",
            message: "delegation.exp must be a non-negative integer",
          });
        }
        exp = v.value;
        break;
      case "prf": {
        if (v.kind !== "array") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.prf must be an array" });
        }
        const hashes: Uint8Array[] = [];
        for (const item of v.value) {
          if (item.kind !== "bytes") {
            return err({
              code: "PAYLOAD_DECODE",
              message: "delegation.prf entry must be a byte string",
            });
          }
          hashes.push(item.value);
        }
        prf = hashes;
        break;
      }
      case "meta": {
        if (v.kind !== "map") {
          return err({ code: "PAYLOAD_DECODE", message: "delegation.meta must be a map" });
        }
        const metaMap: Record<string, string> = {};
        for (const [mk, mv] of v.entries) {
          if (mk.kind !== "text" || mv.kind !== "text") {
            return err({
              code: "PAYLOAD_DECODE",
              message: "delegation.meta must map text to text",
            });
          }
          metaMap[mk.value] = mv.value;
        }
        meta = metaMap;
        break;
      }
      default:
        return err({
          code: "UNKNOWN_FIELD",
          message: `unknown delegation payload field '${k.value}' (fail-closed)`,
        });
    }
  }

  if (
    iss === undefined ||
    aud === undefined ||
    sub === undefined ||
    cmd === undefined ||
    nonce === undefined ||
    exp === undefined
  ) {
    return err({
      code: "PAYLOAD_DECODE",
      message: "delegation payload missing required field (iss/aud/sub/cmd/nonce/exp)",
    });
  }

  return ok({
    iss,
    aud,
    sub,
    cmd,
    pol,
    nonce,
    nbf,
    exp,
    prf,
    meta,
  });
}

/**
 * Encode a `DelegationV2Payload` to deterministic CBOR bytes (matching Rust field order).
 */
export function encodeDelegationPayloadCbor(
  payload: DelegationV2Payload,
): Result<Uint8Array, DelegationError> {
  for (const stmt of payload.pol) {
    const valid = parsePolicyStatement(stmt);
    if (!valid.ok) {
      return valid;
    }
  }
  const entries: (readonly [CborValue, CborValue])[] = [
    [cborText("iss"), cborText(payload.iss)],
    [cborText("aud"), cborText(payload.aud)],
    [cborText("sub"), cborText(payload.sub)],
    [cborText("cmd"), cborText(payload.cmd)],
    [
      cborText("pol"),
      cborArray(payload.pol.map((stmt) => cborArray(stmt.map((s) => cborText(s))))),
    ],
    [cborText("nonce"), cborBytes(payload.nonce)],
  ];
  if (payload.nbf !== undefined) {
    entries.push([cborText("nbf"), cborInt(payload.nbf)]);
  }
  entries.push([cborText("exp"), cborInt(payload.exp)]);
  entries.push([cborText("prf"), cborArray(payload.prf.map((h) => cborBytes(h)))]);
  if (payload.meta !== undefined) {
    const sortedMetaKeys = Object.keys(payload.meta).sort();
    const metaEntries: (readonly [CborValue, CborValue])[] = [];
    for (const k of sortedMetaKeys) {
      const val = payload.meta[k];
      if (val !== undefined) {
        metaEntries.push([cborText(k), cborText(val)]);
      }
    }
    entries.push([cborText("meta"), cborMap(metaEntries)]);
  }

  // Preserve Rust `ciborium`/serde struct declaration order for byte-identical encoding.
  const encoded = encodeCbor(cborMap(entries), { preserveMapOrder: true });
  if (encoded.byteLength > MAX_DELEGATION_PAYLOAD_SIZE) {
    return err({
      code: "PAYLOAD_DECODE",
      message: `encoded delegation payload exceeds ${MAX_DELEGATION_PAYLOAD_SIZE} bytes`,
    });
  }
  return ok(encoded);
}

/**
 * Sign a v2 delegation payload as pure ML-DSA-65 `COSE_Sign1` (`typ = application/layr0-dlg+cbor`).
 */
export async function issueDelegationMlDsa65(
  payload: DelegationV2Payload,
  privateKey: CryptoKey,
  publicKeyRaw: Uint8Array,
): Promise<Result<Uint8Array, DelegationError>> {
  const cborRes = encodeDelegationPayloadCbor(payload);
  if (!cborRes.ok) {
    return cborRes;
  }
  const signed = await signCoseSign1MlDsa65(
    privateKey,
    publicKeyRaw,
    TYP_LAYR0_DELEGATION,
    cborRes.value,
  );
  if (!signed.ok) {
    return err({ code: "COSE_VERIFICATION", message: signed.error.message });
  }
  return ok(signed.value);
}

interface VerifiedNodeMemo {
  readonly payload: DelegationV2Payload;
  readonly kid: Kid;
  readonly kidBytes: Uint8Array;
  readonly verifiedMlDsa65Pk: Uint8Array;
  readonly enforcedFrom: string | undefined;
  readonly subtreeDepth: number;
}

export interface VerifyDelegationChainInput {
  readonly leafCoseBytes: Uint8Array;
  /** Parent COSE bytes keyed by lowercase hex of their 34-byte sha2-256 multihash. */
  readonly parentStore: ReadonlyMap<string, Uint8Array>;
  readonly resolveIssuerKey: DelegationKeyResolver;
  readonly trustedRoots: ReadonlySet<string>;
  readonly expectedAudience?: string | undefined;
  readonly expectedSubject?: string | undefined;
  readonly policyCtx: PolicyContext;
  readonly nowUnixSecs: number;
}

async function verifyNodeRecursive(
  coseBytes: Uint8Array,
  input: VerifyDelegationChainInput,
  depth: number,
  visiting: Set<string>,
  memo: Map<string, VerifiedNodeMemo>,
  visits: { count: number },
): Promise<Result<VerifiedNodeMemo, DelegationError>> {
  if (depth > MAX_DELEGATION_CHAIN_DEPTH) {
    return err({
      code: "CHAIN_TOO_DEEP",
      message: `delegation chain exceeds maximum depth ${MAX_DELEGATION_CHAIN_DEPTH}`,
    });
  }

  visits.count += 1;
  if (visits.count > MAX_DAG_NODE_VISITS) {
    return err({
      code: "NODE_VISIT_BUDGET_EXCEEDED",
      message: `delegation DAG visit budget exceeded (max ${MAX_DAG_NODE_VISITS})`,
    });
  }

  const nodeHashBytes = await computeSha256Multihash(coseBytes);
  const nodeHashHex = hexEncodeLower(nodeHashBytes);

  if (visiting.has(nodeHashHex)) {
    return err({ code: "CYCLE_DETECTED", message: "cycle detected in delegation prf graph" });
  }
  const cached = memo.get(nodeHashHex);
  if (cached !== undefined) {
    const pathDepth = depth + Math.max(0, cached.subtreeDepth - 1);
    if (pathDepth > MAX_DELEGATION_CHAIN_DEPTH) {
      return err({
        code: "CHAIN_TOO_DEEP",
        message: `delegation chain exceeds maximum depth ${MAX_DELEGATION_CHAIN_DEPTH}`,
      });
    }
    return ok(cached);
  }
  visiting.add(nodeHashHex);

  // Parse unverified COSE_Sign1 solely to locate `iss` and `kid` for key lookup;
  // never trust any claim until ML-DSA-65 COSE_Sign1 verification succeeds.
  const parsedUnverified = parseCoseSign1(coseBytes);
  if (!parsedUnverified.ok) {
    return err({ code: "COSE_VERIFICATION", message: parsedUnverified.error.message });
  }
  const unverifiedPayload = decodeDelegationPayloadCbor(parsedUnverified.value.payload);
  if (!unverifiedPayload.ok) {
    return unverifiedPayload;
  }

  const issuerPk = await input.resolveIssuerKey(
    unverifiedPayload.value.iss,
    parsedUnverified.value.protectedHeader.kid,
  );
  if (issuerPk === undefined) {
    return err({
      code: "UNKNOWN_ISSUER",
      message: `delegation issuer '${unverifiedPayload.value.iss}' could not be resolved to an ML-DSA-65 key`,
    });
  }

  const verifiedCose = await verifyCoseSign1MlDsa65(coseBytes, issuerPk, TYP_LAYR0_DELEGATION);
  if (!verifiedCose.ok) {
    return err({ code: "COSE_VERIFICATION", message: verifiedCose.error.message });
  }

  const payloadRes = decodeDelegationPayloadCbor(verifiedCose.value.payload);
  if (!payloadRes.ok) {
    return payloadRes;
  }
  const payload = payloadRes.value;

  // Time window with ±300 s skew tolerance.
  if (input.nowUnixSecs > payload.exp + CLOCK_SKEW_SECS) {
    return err({
      code: "EXPIRED",
      message: `delegation expired at ${payload.exp} (now=${input.nowUnixSecs}, skew=${CLOCK_SKEW_SECS}s)`,
    });
  }
  if (payload.nbf !== undefined) {
    if (payload.nbf > payload.exp) {
      return err({
        code: "EXPIRED",
        message: `delegation nbf (${payload.nbf}) exceeds exp (${payload.exp})`,
      });
    }
    if (input.nowUnixSecs + CLOCK_SKEW_SECS < payload.nbf) {
      return err({
        code: "NOT_YET_VALID",
        message: `delegation not valid before ${payload.nbf} (now=${input.nowUnixSecs}, skew=${CLOCK_SKEW_SECS}s)`,
      });
    }
  }

  // Capability syntax and /email/* 24-hour TTL ceiling.
  if (!isValidCapabilityPath(payload.cmd)) {
    return err({
      code: "INVALID_CAPABILITY",
      message: `capability path must start with '/', got '${payload.cmd}'`,
    });
  }
  if (payload.cmd === "/email" || payload.cmd.startsWith("/email/")) {
    const ttlSecs =
      payload.nbf !== undefined
        ? payload.exp - payload.nbf
        : Math.max(0, payload.exp - input.nowUnixSecs);
    if (ttlSecs > DEFAULT_EMAIL_DELEGATION_TTL_SECS) {
      return err({
        code: "EMAIL_TTL_EXCEEDED",
        message: `/email/* delegation TTL ${ttlSecs}s exceeds max ${DEFAULT_EMAIL_DELEGATION_TTL_SECS}s`,
      });
    }
  }

  // Policy predicates (fail-closed).
  const polRes = evaluatePolicies(payload.pol, input.policyCtx);
  if (!polRes.ok) {
    return polRes;
  }
  let enforcedFrom = polRes.value;

  // `prf` fan-out & uniqueness cap.
  if (payload.prf.length > MAX_PRF_PER_NODE) {
    return err({
      code: "TOO_MANY_PARENT_PROOFS",
      message: `node has ${payload.prf.length} prf entries, exceeding max ${MAX_PRF_PER_NODE}`,
    });
  }

  let maxSubtreeDepth = 1;
  if (payload.prf.length === 0) {
    if (!input.trustedRoots.has(payload.iss)) {
      return err({
        code: "UNTRUSTED_ROOT",
        message: `root issuer '${payload.iss}' is not in trusted roots`,
      });
    }
  } else {
    const seenNodePrfs = new Set<string>();
    for (const prfRaw of payload.prf) {
      const validHash = validateKidBytes(prfRaw);
      if (!validHash.ok) {
        return err({
          code: "MALFORMED_PROOF_HASH",
          message: "malformed prf multihash (expected 34-byte sha2-256 multihash)",
        });
      }
      const hashHex = hexEncodeLower(validHash.value);
      if (seenNodePrfs.has(hashHex)) {
        return err({
          code: "DUPLICATE_PARENT_PROOF",
          message: "duplicate parent proof hash in delegation prf list",
        });
      }
      seenNodePrfs.add(hashHex);

      const parentBytes = input.parentStore.get(hashHex);
      if (parentBytes === undefined) {
        return err({
          code: "MISSING_PARENT_PROOF",
          message: `missing parent proof referenced by prf hash ${base58Encode(validHash.value)}`,
        });
      }
      const actualParentHash = await computeSha256Multihash(parentBytes);
      if (!constantTimeEqual(actualParentHash, validHash.value)) {
        return err({
          code: "PARENT_HASH_MISMATCH",
          message: `parent proof hash mismatch for ${base58Encode(validHash.value)}`,
        });
      }

      const parentRes = await verifyNodeRecursive(
        parentBytes,
        input,
        depth + 1,
        visiting,
        memo,
        visits,
      );
      if (!parentRes.ok) {
        return parentRes;
      }
      const parent = parentRes.value;
      maxSubtreeDepth = Math.max(maxSubtreeDepth, parent.subtreeDepth + 1);

      if (parent.payload.aud !== payload.iss) {
        return err({
          code: "BROKEN_CHAIN",
          message: `broken delegation chain: parent.aud '${parent.payload.aud}' != child.iss '${payload.iss}'`,
        });
      }
      if (parent.payload.sub !== payload.sub) {
        return err({
          code: "BROKEN_SUBJECT_CHAIN",
          message: `broken subject chain: parent.sub '${parent.payload.sub}' != child.sub '${payload.sub}'`,
        });
      }
      if (!isCapabilitySubsetOf(payload.cmd, parent.payload.cmd)) {
        return err({
          code: "ATTENUATION_VIOLATION",
          message: `attenuation violation: child cmd '${payload.cmd}' is not a subset of parent '${parent.payload.cmd}'`,
        });
      }
      if (parent.enforcedFrom !== undefined) {
        if (enforcedFrom !== undefined && enforcedFrom !== parent.enforcedFrom) {
          return err({
            code: "POLICY_VIOLATION",
            message: `parent .from '${parent.enforcedFrom}' disagrees with child .from '${enforcedFrom}'`,
          });
        }
        enforcedFrom = parent.enforcedFrom;
      }
    }
  }

  visiting.delete(nodeHashHex);
  const memoEntry: VerifiedNodeMemo = {
    payload,
    kid: verifiedCose.value.kid,
    kidBytes: verifiedCose.value.kidBytes,
    verifiedMlDsa65Pk: new Uint8Array(issuerPk),
    enforcedFrom,
    subtreeDepth: maxSubtreeDepth,
  };
  memo.set(nodeHashHex, memoEntry);
  return ok(memoEntry);
}

/**
 * Verify a standalone or hash-linked multi-hop v2 ML-DSA-65 COSE delegation chain.
 */
export async function verifyDelegationChainV2(
  input: VerifyDelegationChainInput,
): Promise<Result<VerifiedDelegation, DelegationError>> {
  const visiting = new Set<string>();
  const memo = new Map<string, VerifiedNodeMemo>();
  const visits = { count: 0 };

  const leafRes = await verifyNodeRecursive(
    input.leafCoseBytes,
    input,
    1,
    visiting,
    memo,
    visits,
  );
  if (!leafRes.ok) {
    return leafRes;
  }
  const leaf = leafRes.value;

  if (input.expectedAudience !== undefined && leaf.payload.aud !== input.expectedAudience) {
    return err({
      code: "AUDIENCE_MISMATCH",
      message: `leaf audience mismatch: expected '${input.expectedAudience}', got '${leaf.payload.aud}'`,
    });
  }
  if (input.expectedSubject !== undefined && leaf.payload.sub !== input.expectedSubject) {
    return err({
      code: "SUBJECT_MISMATCH",
      message: `leaf subject mismatch: expected '${input.expectedSubject}', got '${leaf.payload.sub}'`,
    });
  }

  return ok({
    payload: leaf.payload,
    kid: leaf.kid,
    kidBytes: leaf.kidBytes,
    verifiedMlDsa65Pk: leaf.verifiedMlDsa65Pk,
    enforcedFrom: leaf.enforcedFrom,
    chainDepth: leaf.subtreeDepth,
  });
}
