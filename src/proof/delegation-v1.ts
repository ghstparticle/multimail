/**
 * Unified, transport-agnostic, 100% Post-Quantum (ML-DSA-65 / FIPS 204)
 * owner-to-agent delegation (`layr0-delegation-v1`) and human-owner action
 * approval (`layr0-approval-v1`) encoder, canonicalizer, signer, and verifier.
 *
 * Security invariants:
 * - Pure FIPS 204 ML-DSA-65 (`ctx = ""`) ONLY via native WebCrypto (`./mldsa.ts`);
 *   zero classical Ed25519 / ECDSA / RSA fallback on delegation or approval records.
 * - Strict RFC 8785 JCS canonicalization with domain-separated signing preimages:
 *   `UTF8("layr0-delegation-v1") || 0x00 || UTF8(JCS(unsigned))` and
 *   `UTF8("layr0-approval-v1")   || 0x00 || UTF8(JCS(unsigned))`.
 * - Non-malleable `delegation_digest`: computed over canonical JCS of
 *   `{ ...unsigned, sig: { alg, value } }`, excluding optional unauthenticated
 *   `sig.kid` lookup hints so toggling `sig.kid` cannot malleate `delegation_digest`/`prf`.
 * - Fail-closed schema validation: rejects prototype-chain injection (`__proto__`),
 *   duplicate JSON keys, unknown fields, non-ML-DSA-65 `alg`, invalid `did:webvh`,
 *   invalid IDs/timestamps/nonces, semantic duplicate capabilities, widened scopes,
 *   widened windows, `prf` cycles, duplicate/excessive parent proofs, depth > 4,
 *   unsealed or expired delegations, tampered digests, wrong owner/agent DIDs,
 *   expired records, and post-signature replayed nonces.
 */

import { parseAddrSpec } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  asciiLowerCase,
  base58Decode,
  base58Encode,
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  concatBytes,
  constantTimeEqual,
  hexEncodeLower,
  sha256,
  utf8ByteLength,
  utf8Encode,
} from "./bytes.ts";
import { computeMlDsa65KidBytes, kidMatchesMlDsa65PublicKey, validateKidBytes } from "./kid.ts";
import {
  MLDSA65_PK_RAW_BYTES,
  MLDSA65_SIG_BYTES,
  signMlDsa65,
  verifyMlDsa65Raw,
} from "./mldsa.ts";
import {
  canonicalizeJcs,
  parseJsonNoDuplicateKeys,
  parseWebvhDid,
  type DidResolver,
  type JsonObject,
  type JsonValue,
} from "./webvh.ts";

export const DELEGATION_V1_VERSION = "layr0-delegation-v1" as const;
export const APPROVAL_V1_VERSION = "layr0-approval-v1" as const;
export const MLDSA65_ALG_V1 = "ML-DSA-65" as const;

export const MAX_DELEGATION_DEPTH_V1 = 4;
export const MAX_PARENT_CANDIDATES_V1 = 16;
export const MAX_SCOPES_PER_DELEGATION_V1 = 32;
export const MAX_RECORD_JSON_BYTES_V1 = 32_768;
export const MAX_CLOCK_SKEW_SECS_V1 = 300;
export const MAX_CAPABILITY_RESOURCE_LEN_V1 = 512;

const DELEGATION_V1_DOMAIN_PREFIX = concatBytes([
  utf8Encode(DELEGATION_V1_VERSION),
  Uint8Array.of(0x00),
]);

const APPROVAL_V1_DOMAIN_PREFIX = concatBytes([
  utf8Encode(APPROVAL_V1_VERSION),
  Uint8Array.of(0x00),
]);

/**
 * Module-private nominal brand + runtime WeakSet seal ensuring
 * `VerifiedDelegationChainV1` can ONLY be minted by `verifyDelegationChain`.
 */
const VERIFIED_DELEGATION_CHAIN_BRAND: unique symbol = Symbol("VerifiedDelegationChainV1");
const SEALED_DELEGATION_CHAINS = new WeakSet<VerifiedDelegationChainV1>();
const SEALED_OWNER_APPROVALS = new WeakSet<VerifiedOwnerApprovalV1>();

/**
 * Runtime seal predicate verifying that `approval` was genuinely minted by
 * `verifyOwnerApproval` (never fabricated as a plain object literal).
 */
export function isSealedOwnerApprovalV1(approval: VerifiedOwnerApprovalV1): boolean {
  return SEALED_OWNER_APPROVALS.has(approval);
}

const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const UUID_LOWER_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA256_HEX_LOWER_RE = /^[0-9a-f]{64}$/;
const DOMAIN_OR_ACTION_RE = /^[a-z][a-z0-9_-]{0,63}$/;
const CURRENCY_ISO4217_RE = /^[A-Z]{3}$/;
const NONCE_V1_RE = /^[A-Za-z0-9_-]{16,128}$/;

const ALLOWED_SIG_KEYS: ReadonlySet<string> = new Set(["alg", "value", "kid"]);
const ALLOWED_SCOPE_KEYS: ReadonlySet<string> = new Set([
  "capability",
  "requires_approval",
  "max_amount_minor",
  "currency",
  "max_per_hour",
  "max_per_day",
]);
const ALLOWED_DELEGATION_KEYS: ReadonlySet<string> = new Set([
  "version",
  "id",
  "issuer",
  "subject",
  "scopes",
  "not_before",
  "expires_at",
  "prf",
  "sig",
]);
const ALLOWED_APPROVAL_KEYS: ReadonlySet<string> = new Set([
  "version",
  "id",
  "owner_did",
  "agent_did",
  "delegation_digest",
  "action_kind",
  "action_digest",
  "issued_at",
  "expires_at",
  "nonce",
  "sig",
]);

export interface MlDsa65SignatureV1 {
  readonly alg: typeof MLDSA65_ALG_V1;
  readonly value: string;
  readonly kid?: string | undefined;
}

export interface DelegationScopeV1 {
  readonly capability: string;
  readonly requires_approval: boolean;
  readonly max_amount_minor?: number | undefined;
  readonly currency?: string | undefined;
  readonly max_per_hour?: number | undefined;
  readonly max_per_day?: number | undefined;
}

export interface ParsedCapabilityV1 {
  readonly domain: string;
  readonly action: string;
  readonly resource?: string | undefined;
}

export interface UnsignedDelegationV1 {
  readonly version: typeof DELEGATION_V1_VERSION;
  readonly id: string;
  readonly issuer: string;
  readonly subject: string;
  readonly scopes: readonly DelegationScopeV1[];
  readonly not_before: number;
  readonly expires_at: number;
  readonly prf?: string | undefined;
}

export interface DelegationRecordV1 extends UnsignedDelegationV1 {
  readonly sig: MlDsa65SignatureV1;
}

export interface UnsignedApprovalV1 {
  readonly version: typeof APPROVAL_V1_VERSION;
  readonly id: string;
  readonly owner_did: string;
  readonly agent_did: string;
  readonly delegation_digest: string;
  readonly action_kind: string;
  readonly action_digest: string;
  readonly issued_at: number;
  readonly expires_at: number;
  readonly nonce: string;
}

export interface ApprovalRecordV1 extends UnsignedApprovalV1 {
  readonly sig: MlDsa65SignatureV1;
}

export type DelegationV1ErrorCode =
  | "INVALID_JSON"
  | "DUPLICATE_JSON_KEY"
  | "RECORD_TOO_LARGE"
  | "UNKNOWN_FIELD"
  | "INVALID_VERSION"
  | "INVALID_ID"
  | "INVALID_DID"
  | "INVALID_SCOPE"
  | "DUPLICATE_CAPABILITY"
  | "INVALID_TIMESTAMP"
  | "INVALID_PRF"
  | "INVALID_SIGNATURE_OBJECT"
  | "UNSUPPORTED_ALG"
  | "INVALID_KID"
  | "KID_MISMATCH"
  | "UNKNOWN_ISSUER"
  | "UNTRUSTED_ROOT"
  | "SIGNATURE_INVALID"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "INVALID_CLOCK_SKEW"
  | "CHAIN_TOO_DEEP"
  | "CYCLE_DETECTED"
  | "TOO_MANY_PARENT_PROOFS"
  | "DUPLICATE_PARENT_PROOF"
  | "MISSING_PARENT_PROOF"
  | "PARENT_DIGEST_MISMATCH"
  | "BROKEN_CHAIN"
  | "SCOPE_ATTENUATION_VIOLATION"
  | "WINDOW_ATTENUATION_VIOLATION"
  | "SUBJECT_MISMATCH"
  | "CRYPTO_ERROR";

export type DelegationV1Error = {
  readonly code: DelegationV1ErrorCode;
  readonly message: string;
};

export type ApprovalV1ErrorCode =
  | "INVALID_JSON"
  | "DUPLICATE_JSON_KEY"
  | "RECORD_TOO_LARGE"
  | "UNKNOWN_FIELD"
  | "INVALID_VERSION"
  | "INVALID_ID"
  | "INVALID_DID"
  | "INVALID_DIGEST"
  | "INVALID_ACTION_KIND"
  | "INVALID_TIMESTAMP"
  | "INVALID_NONCE"
  | "INVALID_SIGNATURE_OBJECT"
  | "UNSUPPORTED_ALG"
  | "INVALID_KID"
  | "KID_MISMATCH"
  | "UNKNOWN_OWNER"
  | "UNVERIFIED_DELEGATION"
  | "OWNER_DID_MISMATCH"
  | "AGENT_DID_MISMATCH"
  | "DELEGATION_DIGEST_MISMATCH"
  | "ACTION_KIND_MISMATCH"
  | "ACTION_DIGEST_MISMATCH"
  | "SCOPE_NOT_AUTHORIZED"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "INVALID_CLOCK_SKEW"
  | "REPLAYED_NONCE"
  | "SIGNATURE_INVALID"
  | "CRYPTO_ERROR";

export type ApprovalV1Error = {
  readonly code: ApprovalV1ErrorCode;
  readonly message: string;
};

/**
 * Resolve a `did:webvh` identifier (and optional 34-byte sha2-256 multihash `kid`)
 * to one or more active raw 1,952-byte ML-DSA-65 public keys (supporting key rotation).
 */
export type DelegationV1KeyResolver = (
  did: string,
  kidBytes?: Uint8Array,
) =>
  | Promise<Uint8Array | readonly Uint8Array[] | undefined>
  | Uint8Array
  | readonly Uint8Array[]
  | undefined;

/**
 * Adapt a `did:webvh` `DidResolver` into a `DelegationV1KeyResolver`, enforcing
 * fail-closed deactivation (`!log.deactivated`) and exposing all active ML-DSA-65 keys
 * for seamless multi-key rotation when `sig.kid` is omitted.
 */
export function createWebvhKeyResolver(
  resolver: DidResolver,
  nowUnixSecs: number,
): DelegationV1KeyResolver {
  return async (did: string) => {
    const resolved = await resolver.resolve(did, nowUnixSecs);
    if (!resolved.ok) {
      return undefined;
    }
    if (resolved.value.deactivated || resolved.value.currentMlDsa65Keys.length === 0) {
      return undefined;
    }
    return resolved.value.currentMlDsa65Keys;
  };
}

export interface VerifyDelegationChainV1Input {
  readonly leaf: unknown;
  /**
   * Parent delegation records supplied either as a map keyed by lowercase 64-hex
   * SHA-256 delegation digest (validated lazily on lookup) or as a bounded array
   * (`<= 16` candidates) of parent records.
   */
  readonly parents?:
    | ReadonlyMap<string, unknown>
    | readonly unknown[]
    | undefined;
  readonly resolveIssuerKey: DelegationV1KeyResolver;
  readonly trustedRoots: ReadonlySet<string>;
  readonly nowUnixSecs: number;
  /** Optional clock skew tolerance in seconds (`0 <= clockSkewSecs <= 300`, default `0`). */
  readonly clockSkewSecs?: number | undefined;
  readonly expectedSubject?: string | undefined;
}

/**
 * Sealed typestate proof of a verified `layr0-delegation-v1` chain.
 * Constructible ONLY by `verifyDelegationChain` (compile-time brand + runtime WeakSet seal).
 */
export interface VerifiedDelegationChainV1 {
  readonly [VERIFIED_DELEGATION_CHAIN_BRAND]: true;
  readonly leaf: DelegationRecordV1;
  readonly root: DelegationRecordV1;
  /** Ordered `[leaf, ..., root]` with `1 <= chain.length <= 4`. */
  readonly chain: readonly DelegationRecordV1[];
  readonly digests: readonly string[];
  readonly leafDigest: string;
  readonly rootDigest: string;
  readonly rootOwnerDid: string;
  readonly subjectDid: string;
  readonly depth: number;
  readonly effectiveScopes: readonly DelegationScopeV1[];
  readonly effectiveNotBefore: number;
  readonly effectiveExpiresAt: number;
}

export interface VerifyOwnerApprovalV1Input {
  readonly approval: unknown;
  readonly verifiedDelegation: VerifiedDelegationChainV1;
  readonly resolveOwnerKey: DelegationV1KeyResolver;
  readonly expectedActionKind: string;
  readonly expectedActionDigest: string;
  readonly expectedAgentDid?: string | undefined;
  /** Optional concrete resource (e.g. mailbox or peer DID; wildcard `*` forbidden) checked against delegated scopes. */
  readonly actionResource?: string | undefined;
  /** Optional monetary amount in minor units checked against delegated `max_amount_minor`. */
  readonly actionAmountMinor?: number | undefined;
  /** Optional ISO-4217 currency checked alongside `actionAmountMinor`. */
  readonly actionCurrency?: string | undefined;
  readonly nowUnixSecs: number;
  /** Optional clock skew tolerance in seconds (`0 <= clockSkewSecs <= 300`, default `0`). */
  readonly clockSkewSecs?: number | undefined;
  /**
   * Required pure anti-replay set of previously consumed nonces.
   * Checked AFTER ML-DSA-65 signature verification to prevent unauthenticated nonce-existence probing.
   */
  readonly usedNonces: ReadonlySet<string>;
}

export interface VerifiedOwnerApprovalV1 {
  readonly approval: ApprovalRecordV1;
  readonly delegation: VerifiedDelegationChainV1;
  readonly matchedScope: DelegationScopeV1;
  readonly ownerDid: string;
  readonly agentDid: string;
  readonly delegationDigest: string;
  readonly actionKind: string;
  readonly actionDigest: string;
  readonly nonce: string;
}

// ---------------------------------------------------------------------------
// Internal validation primitives (prototype-injection hardened)
// ---------------------------------------------------------------------------

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function ownProp(obj: Readonly<Record<string, unknown>>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function isValidRecordId(id: string): boolean {
  return ULID_RE.test(id) || UUID_LOWER_RE.test(id);
}

function isValidSha256Hex(value: string): boolean {
  return SHA256_HEX_LOWER_RE.test(value);
}

function isPrintableAsciiResource(resource: string): boolean {
  if (resource.length === 0 || resource.length > MAX_CAPABILITY_RESOURCE_LEN_V1) {
    return false;
  }
  for (let i = 0; i < resource.length; i += 1) {
    const code = resource.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  return constantTimeEqual(utf8Encode(a), utf8Encode(b));
}

function checkAllowedKeys(
  obj: Readonly<Record<string, unknown>>,
  allowed: ReadonlySet<string>,
  context: string,
): string | undefined {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return `unknown field '${key}' in ${context} (fail-closed)`;
    }
  }
  return undefined;
}

function normalizeCandidateKeys(
  resolved: Uint8Array | readonly Uint8Array[] | undefined,
): readonly Uint8Array[] {
  if (resolved === undefined) {
    return [];
  }
  if (resolved instanceof Uint8Array) {
    return [resolved];
  }
  return resolved;
}

function validateSignatureObject(
  raw: unknown,
): Result<
  { readonly sig: MlDsa65SignatureV1; readonly sigBytes: Uint8Array; readonly kidBytes?: Uint8Array },
  { readonly code: "UNKNOWN_FIELD" | "INVALID_SIGNATURE_OBJECT" | "UNSUPPORTED_ALG" | "INVALID_KID"; readonly message: string }
> {
  if (!isPlainRecord(raw)) {
    return err({ code: "INVALID_SIGNATURE_OBJECT", message: "sig must be a JSON object" });
  }
  const unknownMsg = checkAllowedKeys(raw, ALLOWED_SIG_KEYS, "sig");
  if (unknownMsg !== undefined) {
    return err({ code: "UNKNOWN_FIELD", message: unknownMsg });
  }

  const alg = ownProp(raw, "alg");
  if (alg !== MLDSA65_ALG_V1) {
    return err({
      code: "UNSUPPORTED_ALG",
      message: `unsupported signature alg '${String(alg)}' (ML-DSA-65 only; zero classical fallback)`,
    });
  }

  const value = ownProp(raw, "value");
  if (typeof value !== "string" || value.length === 0) {
    return err({
      code: "INVALID_SIGNATURE_OBJECT",
      message: "sig.value must be a non-empty base64url-nopad string",
    });
  }
  const sigBytesRes = base64UrlDecodeNoPad(value);
  if (!sigBytesRes.ok) {
    return err({
      code: "INVALID_SIGNATURE_OBJECT",
      message: `sig.value invalid base64url: ${sigBytesRes.error}`,
    });
  }
  if (sigBytesRes.value.byteLength !== MLDSA65_SIG_BYTES) {
    return err({
      code: "INVALID_SIGNATURE_OBJECT",
      message: `sig.value must decode to ${MLDSA65_SIG_BYTES} bytes, got ${sigBytesRes.value.byteLength}`,
    });
  }

  let kid: string | undefined;
  let kidBytes: Uint8Array | undefined;
  const rawKid = ownProp(raw, "kid");
  if (Object.hasOwn(raw, "kid") && rawKid !== undefined) {
    if (typeof rawKid !== "string" || rawKid.length === 0) {
      return err({ code: "INVALID_KID", message: "sig.kid must be a non-empty base58btc string" });
    }
    const decodedKid = base58Decode(rawKid);
    if (!decodedKid.ok) {
      return err({ code: "INVALID_KID", message: `sig.kid invalid base58btc: ${decodedKid.error}` });
    }
    const validKid = validateKidBytes(decodedKid.value);
    if (!validKid.ok) {
      return err({ code: "INVALID_KID", message: `sig.kid invalid sha2-256 multihash: ${validKid.error.message}` });
    }
    kid = rawKid;
    kidBytes = validKid.value;
  }

  const sig: MlDsa65SignatureV1 =
    kid !== undefined
      ? { alg: MLDSA65_ALG_V1, value, kid }
      : { alg: MLDSA65_ALG_V1, value };

  return ok(
    kidBytes !== undefined
      ? { sig, sigBytes: sigBytesRes.value, kidBytes }
      : { sig, sigBytes: sigBytesRes.value },
  );
}

// ---------------------------------------------------------------------------
// Capability & Scope Parsing + Monotonic Attenuation Preorder
// ---------------------------------------------------------------------------

function normalizeResourceForDomain(domain: string, resource: string | undefined): string | undefined {
  if (resource === undefined || resource === "*") {
    return undefined;
  }
  if (domain === "email") {
    return asciiLowerCase(resource);
  }
  return resource;
}

function canonicalCapabilityDedupKey(parsed: ParsedCapabilityV1): string {
  const normRes = normalizeResourceForDomain(parsed.domain, parsed.resource);
  return `${parsed.domain}:${parsed.action}:${normRes ?? "*"}`;
}

/**
 * Parse a structured capability string `<domain>:<action>` or `<domain>:<action>:<resource>`.
 * Preserves colons inside `<resource>` (e.g., `relay:message:did:webvh:Qm...:peer.example`).
 * For `email` domain with a concrete mailbox resource, validates strict RFC 5322 addr-spec syntax.
 */
export function parseCapabilityV1(raw: string): Result<ParsedCapabilityV1, DelegationV1Error> {
  const firstColon = raw.indexOf(":");
  if (firstColon <= 0) {
    return err({
      code: "INVALID_SCOPE",
      message: `capability '${raw}' must have at least <domain>:<action>`,
    });
  }
  const domain = raw.slice(0, firstColon);
  if (!DOMAIN_OR_ACTION_RE.test(domain)) {
    return err({
      code: "INVALID_SCOPE",
      message: `invalid capability domain '${domain}'`,
    });
  }
  const rest = raw.slice(firstColon + 1);
  const secondColon = rest.indexOf(":");
  const action = secondColon === -1 ? rest : rest.slice(0, secondColon);
  if (action !== "*" && !DOMAIN_OR_ACTION_RE.test(action)) {
    return err({
      code: "INVALID_SCOPE",
      message: `invalid capability action '${action}'`,
    });
  }
  if (secondColon === -1) {
    return ok({ domain, action });
  }
  const resource = rest.slice(secondColon + 1);
  if (!isPrintableAsciiResource(resource)) {
    return err({
      code: "INVALID_SCOPE",
      message: `invalid capability resource in '${raw}'`,
    });
  }
  if (domain === "email" && resource !== "*") {
    const parsedAddr = parseAddrSpec(resource);
    if (!parsedAddr.ok) {
      return err({
        code: "INVALID_SCOPE",
        message: `invalid email mailbox resource '${resource}': ${parsedAddr.error.message}`,
      });
    }
  }
  return ok({ domain, action, resource });
}

/**
 * Validate a concrete `action_kind` for `layr0-approval-v1`: `<domain>:<action>` (no wildcard `*`).
 */
export function parseConcreteActionKindV1(
  raw: string,
): Result<{ readonly domain: string; readonly action: string }, ApprovalV1Error> {
  const parts = raw.split(":");
  if (parts.length !== 2) {
    return err({
      code: "INVALID_ACTION_KIND",
      message: `action_kind '${raw}' must have exact format <domain>:<action>`,
    });
  }
  const domain = parts[0] ?? "";
  const action = parts[1] ?? "";
  if (!DOMAIN_OR_ACTION_RE.test(domain) || !DOMAIN_OR_ACTION_RE.test(action)) {
    return err({
      code: "INVALID_ACTION_KIND",
      message: `action_kind '${raw}' must use concrete lowercase domain and action (wildcards forbidden)`,
    });
  }
  return ok({ domain, action });
}

/**
 * Return true iff `child` capability is equal to or strictly narrower than `parent` capability.
 * Forms a reflexive, transitive preorder matching `MultiMailV2.capAttenuates` in Lean 4.
 * For `email` domain, mailbox resources are compared ASCII-case-insensitively.
 */
export function isCapabilityAttenuatedV1(childRaw: string, parentRaw: string): boolean {
  const childRes = parseCapabilityV1(childRaw);
  const parentRes = parseCapabilityV1(parentRaw);
  if (!childRes.ok || !parentRes.ok) {
    return false;
  }
  const child = childRes.value;
  const parent = parentRes.value;

  if (child.domain !== parent.domain) {
    return false;
  }
  if (parent.action !== "*" && child.action !== parent.action) {
    return false;
  }
  const parentNormRes = normalizeResourceForDomain(parent.domain, parent.resource);
  if (parentNormRes === undefined) {
    return true;
  }
  const childNormRes = normalizeResourceForDomain(child.domain, child.resource);
  return childNormRes === parentNormRes;
}

function isUpperBoundAttenuated(
  childBound: number | undefined,
  parentBound: number | undefined,
): boolean {
  if (parentBound === undefined) {
    return true;
  }
  return childBound !== undefined && childBound <= parentBound;
}

/**
 * Return true iff `child` scope is equal to or strictly attenuated under `parent` scope:
 * - capability narrowed (`isCapabilityAttenuatedV1`)
 * - `requires_approval` monotone (`parent.requires_approval => child.requires_approval`)
 * - `max_amount_minor` / `currency` monotone
 * - `max_per_hour` / `max_per_day` monotone
 */
export function isScopeAttenuatedV1(
  child: DelegationScopeV1,
  parent: DelegationScopeV1,
): boolean {
  if (!isCapabilityAttenuatedV1(child.capability, parent.capability)) {
    return false;
  }
  if (parent.requires_approval && !child.requires_approval) {
    return false;
  }
  if (!isUpperBoundAttenuated(child.max_amount_minor, parent.max_amount_minor)) {
    return false;
  }
  if (parent.currency !== undefined && child.currency !== parent.currency) {
    return false;
  }
  if (!isUpperBoundAttenuated(child.max_per_hour, parent.max_per_hour)) {
    return false;
  }
  if (!isUpperBoundAttenuated(child.max_per_day, parent.max_per_day)) {
    return false;
  }
  return true;
}

/**
 * Return true iff every scope in `childScopes` is attenuated under at least one scope in `parentScopes`.
 */
export function areScopesAttenuatedV1(
  childScopes: readonly DelegationScopeV1[],
  parentScopes: readonly DelegationScopeV1[],
): boolean {
  if (childScopes.length === 0 || parentScopes.length === 0) {
    return false;
  }
  for (const cs of childScopes) {
    let covered = false;
    for (const ps of parentScopes) {
      if (isScopeAttenuatedV1(cs, ps)) {
        covered = true;
        break;
      }
    }
    if (!covered) {
      return false;
    }
  }
  return true;
}

/**
 * Find the first scope in `scopes` authorizing `(actionKind, resource?, amountMinor?, currency?)`.
 * Enforces concrete action resource (rejects wildcard `"*"`), capability attenuation,
 * and optional monetary ceiling + currency matching.
 */
export function findAuthorizingScopeV1(
  scopes: readonly DelegationScopeV1[],
  actionKind: string,
  resource?: string,
  amountMinor?: number,
  currency?: string,
): DelegationScopeV1 | undefined {
  const kindRes = parseConcreteActionKindV1(actionKind);
  if (!kindRes.ok) {
    return undefined;
  }
  if (resource !== undefined) {
    if (resource === "*" || !isPrintableAsciiResource(resource)) {
      return undefined;
    }
    if (kindRes.value.domain === "email" && !parseAddrSpec(resource).ok) {
      return undefined;
    }
  }
  if (amountMinor !== undefined && !isNonNegativeSafeInt(amountMinor)) {
    return undefined;
  }
  if (currency !== undefined && !CURRENCY_ISO4217_RE.test(currency)) {
    return undefined;
  }
  const requestedCap = resource !== undefined ? `${actionKind}:${resource}` : actionKind;

  for (const scope of scopes) {
    if (!isCapabilityAttenuatedV1(requestedCap, scope.capability)) {
      continue;
    }
    if (scope.max_amount_minor !== undefined) {
      if (amountMinor === undefined || amountMinor > scope.max_amount_minor) {
        continue;
      }
      if (scope.currency !== undefined && currency !== scope.currency) {
        continue;
      }
    }
    return scope;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Schema Validation & Strict JSON Parsing
// ---------------------------------------------------------------------------

function validateScopeObject(
  raw: unknown,
): Result<{ readonly scope: DelegationScopeV1; readonly parsedCap: ParsedCapabilityV1 }, DelegationV1Error> {
  if (!isPlainRecord(raw)) {
    return err({ code: "INVALID_SCOPE", message: "scope entry must be a JSON object" });
  }
  const unknownMsg = checkAllowedKeys(raw, ALLOWED_SCOPE_KEYS, "scope");
  if (unknownMsg !== undefined) {
    return err({ code: "UNKNOWN_FIELD", message: unknownMsg });
  }

  const capability = ownProp(raw, "capability");
  if (typeof capability !== "string") {
    return err({ code: "INVALID_SCOPE", message: "scope.capability must be a string" });
  }
  const parsedCap = parseCapabilityV1(capability);
  if (!parsedCap.ok) {
    return parsedCap;
  }

  const requiresApproval = ownProp(raw, "requires_approval");
  if (typeof requiresApproval !== "boolean") {
    return err({
      code: "INVALID_SCOPE",
      message: "scope.requires_approval must be an explicit boolean",
    });
  }

  let maxAmountMinor: number | undefined;
  const rawMaxAmount = ownProp(raw, "max_amount_minor");
  if (Object.hasOwn(raw, "max_amount_minor") && rawMaxAmount !== undefined) {
    if (!isNonNegativeSafeInt(rawMaxAmount)) {
      return err({
        code: "INVALID_SCOPE",
        message: "scope.max_amount_minor must be a non-negative safe integer",
      });
    }
    maxAmountMinor = rawMaxAmount;
  }

  let currency: string | undefined;
  const rawCurrency = ownProp(raw, "currency");
  if (Object.hasOwn(raw, "currency") && rawCurrency !== undefined) {
    if (typeof rawCurrency !== "string" || !CURRENCY_ISO4217_RE.test(rawCurrency)) {
      return err({
        code: "INVALID_SCOPE",
        message: "scope.currency must be an uppercase 3-letter ISO-4217 code",
      });
    }
    currency = rawCurrency;
  }

  if ((maxAmountMinor !== undefined) !== (currency !== undefined)) {
    return err({
      code: "INVALID_SCOPE",
      message: "scope.max_amount_minor and scope.currency must either both be present or both be omitted",
    });
  }

  let maxPerHour: number | undefined;
  const rawMaxPerHour = ownProp(raw, "max_per_hour");
  if (Object.hasOwn(raw, "max_per_hour") && rawMaxPerHour !== undefined) {
    if (!isPositiveSafeInt(rawMaxPerHour)) {
      return err({
        code: "INVALID_SCOPE",
        message: "scope.max_per_hour must be a positive safe integer",
      });
    }
    maxPerHour = rawMaxPerHour;
  }

  let maxPerDay: number | undefined;
  const rawMaxPerDay = ownProp(raw, "max_per_day");
  if (Object.hasOwn(raw, "max_per_day") && rawMaxPerDay !== undefined) {
    if (!isPositiveSafeInt(rawMaxPerDay)) {
      return err({
        code: "INVALID_SCOPE",
        message: "scope.max_per_day must be a positive safe integer",
      });
    }
    maxPerDay = rawMaxPerDay;
  }

  if (maxPerHour !== undefined && maxPerDay !== undefined && maxPerHour > maxPerDay) {
    return err({
      code: "INVALID_SCOPE",
      message: `scope.max_per_hour (${maxPerHour}) exceeds scope.max_per_day (${maxPerDay})`,
    });
  }

  return ok({
    scope: {
      capability,
      requires_approval: requiresApproval,
      ...(maxAmountMinor !== undefined ? { max_amount_minor: maxAmountMinor } : {}),
      ...(currency !== undefined ? { currency } : {}),
      ...(maxPerHour !== undefined ? { max_per_hour: maxPerHour } : {}),
      ...(maxPerDay !== undefined ? { max_per_day: maxPerDay } : {}),
    },
    parsedCap: parsedCap.value,
  });
}

function validateUnsignedDelegationFields(
  raw: Readonly<Record<string, unknown>>,
): Result<UnsignedDelegationV1, DelegationV1Error> {
  const version = ownProp(raw, "version");
  if (version !== DELEGATION_V1_VERSION) {
    return err({
      code: "INVALID_VERSION",
      message: `expected version '${DELEGATION_V1_VERSION}', got '${String(version)}'`,
    });
  }

  const id = ownProp(raw, "id");
  if (typeof id !== "string" || !isValidRecordId(id)) {
    return err({
      code: "INVALID_ID",
      message: "delegation.id must be a valid ULID or canonical lowercase UUID",
    });
  }

  const issuer = ownProp(raw, "issuer");
  if (typeof issuer !== "string" || !parseWebvhDid(issuer).ok) {
    return err({
      code: "INVALID_DID",
      message: "delegation.issuer must be a valid did:webvh identifier",
    });
  }

  const subject = ownProp(raw, "subject");
  if (typeof subject !== "string" || !parseWebvhDid(subject).ok) {
    return err({
      code: "INVALID_DID",
      message: "delegation.subject must be a valid did:webvh identifier",
    });
  }

  const rawScopes = ownProp(raw, "scopes");
  if (!Array.isArray(rawScopes) || rawScopes.length === 0) {
    return err({
      code: "INVALID_SCOPE",
      message: "delegation.scopes must be a non-empty array",
    });
  }
  if (rawScopes.length > MAX_SCOPES_PER_DELEGATION_V1) {
    return err({
      code: "INVALID_SCOPE",
      message: `delegation.scopes exceeds maximum count ${MAX_SCOPES_PER_DELEGATION_V1}`,
    });
  }

  const scopes: DelegationScopeV1[] = [];
  const seenCapabilities = new Set<string>();
  for (const item of rawScopes) {
    const scopeRes = validateScopeObject(item);
    if (!scopeRes.ok) {
      return scopeRes;
    }
    const dedupKey = canonicalCapabilityDedupKey(scopeRes.value.parsedCap);
    if (seenCapabilities.has(dedupKey)) {
      return err({
        code: "DUPLICATE_CAPABILITY",
        message: `duplicate semantic capability '${scopeRes.value.scope.capability}' in delegation.scopes`,
      });
    }
    seenCapabilities.add(dedupKey);
    scopes.push(scopeRes.value.scope);
  }

  const notBefore = ownProp(raw, "not_before");
  const expiresAt = ownProp(raw, "expires_at");
  if (!isNonNegativeSafeInt(notBefore) || !isNonNegativeSafeInt(expiresAt)) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: "delegation.not_before and delegation.expires_at must be non-negative safe integers",
    });
  }
  if (notBefore > expiresAt) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: `delegation.not_before (${notBefore}) exceeds delegation.expires_at (${expiresAt})`,
    });
  }

  let prf: string | undefined;
  const rawPrf = ownProp(raw, "prf");
  if (Object.hasOwn(raw, "prf") && rawPrf !== undefined) {
    if (typeof rawPrf !== "string" || !isValidSha256Hex(rawPrf)) {
      return err({
        code: "INVALID_PRF",
        message: "delegation.prf must be a 64-character lowercase hex SHA-256 digest",
      });
    }
    prf = rawPrf;
  }

  return ok({
    version: DELEGATION_V1_VERSION,
    id,
    issuer,
    subject,
    scopes,
    not_before: notBefore,
    expires_at: expiresAt,
    ...(prf !== undefined ? { prf } : {}),
  });
}

/**
 * Strictly validate an untrusted value as a signed `layr0-delegation-v1` record.
 * Fails closed on prototype injection, unknown fields, invalid DIDs/IDs/timestamps/scopes,
 * or non-ML-DSA-65 `sig.alg`.
 */
export function validateDelegationV1(raw: unknown): Result<DelegationRecordV1, DelegationV1Error> {
  if (!isPlainRecord(raw)) {
    return err({ code: "INVALID_JSON", message: "delegation record must be a plain JSON object" });
  }
  const unknownMsg = checkAllowedKeys(raw, ALLOWED_DELEGATION_KEYS, "layr0-delegation-v1");
  if (unknownMsg !== undefined) {
    return err({ code: "UNKNOWN_FIELD", message: unknownMsg });
  }
  const unsignedRes = validateUnsignedDelegationFields(raw);
  if (!unsignedRes.ok) {
    return unsignedRes;
  }
  const sigRes = validateSignatureObject(ownProp(raw, "sig"));
  if (!sigRes.ok) {
    return err({ code: sigRes.error.code, message: sigRes.error.message });
  }
  return ok({
    ...unsignedRes.value,
    sig: sigRes.value.sig,
  });
}

/**
 * Parse raw JSON into a validated `layr0-delegation-v1` record, rejecting duplicate JSON keys,
 * `"__proto__"` keys, oversized payloads, unknown fields, and malformed schemas.
 */
export function parseDelegationV1Json(rawJson: string): Result<DelegationRecordV1, DelegationV1Error> {
  if (utf8ByteLength(rawJson) > MAX_RECORD_JSON_BYTES_V1) {
    return err({
      code: "RECORD_TOO_LARGE",
      message: `delegation JSON exceeds maximum ${MAX_RECORD_JSON_BYTES_V1} bytes`,
    });
  }
  const parsed = parseJsonNoDuplicateKeys(rawJson);
  if (!parsed.ok) {
    return err({
      code: parsed.error.code === "DUPLICATE_JSON_KEY" ? "DUPLICATE_JSON_KEY" : "INVALID_JSON",
      message: parsed.error.message,
    });
  }
  return validateDelegationV1(parsed.value);
}

function validateUnsignedApprovalFields(
  raw: Readonly<Record<string, unknown>>,
): Result<UnsignedApprovalV1, ApprovalV1Error> {
  const version = ownProp(raw, "version");
  if (version !== APPROVAL_V1_VERSION) {
    return err({
      code: "INVALID_VERSION",
      message: `expected version '${APPROVAL_V1_VERSION}', got '${String(version)}'`,
    });
  }

  const id = ownProp(raw, "id");
  if (typeof id !== "string" || !isValidRecordId(id)) {
    return err({
      code: "INVALID_ID",
      message: "approval.id must be a valid ULID or canonical lowercase UUID",
    });
  }

  const ownerDid = ownProp(raw, "owner_did");
  if (typeof ownerDid !== "string" || !parseWebvhDid(ownerDid).ok) {
    return err({
      code: "INVALID_DID",
      message: "approval.owner_did must be a valid did:webvh identifier",
    });
  }

  const agentDid = ownProp(raw, "agent_did");
  if (typeof agentDid !== "string" || !parseWebvhDid(agentDid).ok) {
    return err({
      code: "INVALID_DID",
      message: "approval.agent_did must be a valid did:webvh identifier",
    });
  }

  const delegationDigest = ownProp(raw, "delegation_digest");
  if (typeof delegationDigest !== "string" || !isValidSha256Hex(delegationDigest)) {
    return err({
      code: "INVALID_DIGEST",
      message: "approval.delegation_digest must be a 64-character lowercase hex SHA-256 digest",
    });
  }

  const actionKind = ownProp(raw, "action_kind");
  if (typeof actionKind !== "string") {
    return err({ code: "INVALID_ACTION_KIND", message: "approval.action_kind must be a string" });
  }
  const kindRes = parseConcreteActionKindV1(actionKind);
  if (!kindRes.ok) {
    return kindRes;
  }

  const actionDigest = ownProp(raw, "action_digest");
  if (typeof actionDigest !== "string" || !isValidSha256Hex(actionDigest)) {
    return err({
      code: "INVALID_DIGEST",
      message: "approval.action_digest must be a 64-character lowercase hex SHA-256 digest",
    });
  }

  const issuedAt = ownProp(raw, "issued_at");
  const expiresAt = ownProp(raw, "expires_at");
  if (!isNonNegativeSafeInt(issuedAt) || !isNonNegativeSafeInt(expiresAt)) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: "approval.issued_at and approval.expires_at must be non-negative safe integers",
    });
  }
  if (issuedAt > expiresAt) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: `approval.issued_at (${issuedAt}) exceeds approval.expires_at (${expiresAt})`,
    });
  }

  const nonce = ownProp(raw, "nonce");
  if (typeof nonce !== "string" || !NONCE_V1_RE.test(nonce)) {
    return err({
      code: "INVALID_NONCE",
      message: "approval.nonce must be 16..128 URL-safe characters ([A-Za-z0-9_-])",
    });
  }

  return ok({
    version: APPROVAL_V1_VERSION,
    id,
    owner_did: ownerDid,
    agent_did: agentDid,
    delegation_digest: delegationDigest,
    action_kind: actionKind,
    action_digest: actionDigest,
    issued_at: issuedAt,
    expires_at: expiresAt,
    nonce,
  });
}

/**
 * Strictly validate an untrusted value as a signed `layr0-approval-v1` record.
 */
export function validateApprovalV1(raw: unknown): Result<ApprovalRecordV1, ApprovalV1Error> {
  if (!isPlainRecord(raw)) {
    return err({ code: "INVALID_JSON", message: "approval record must be a plain JSON object" });
  }
  const unknownMsg = checkAllowedKeys(raw, ALLOWED_APPROVAL_KEYS, "layr0-approval-v1");
  if (unknownMsg !== undefined) {
    return err({ code: "UNKNOWN_FIELD", message: unknownMsg });
  }
  const unsignedRes = validateUnsignedApprovalFields(raw);
  if (!unsignedRes.ok) {
    return unsignedRes;
  }
  const sigRes = validateSignatureObject(ownProp(raw, "sig"));
  if (!sigRes.ok) {
    return err({ code: sigRes.error.code, message: sigRes.error.message });
  }
  return ok({
    ...unsignedRes.value,
    sig: sigRes.value.sig,
  });
}

/**
 * Parse raw JSON into a validated `layr0-approval-v1` record, rejecting duplicate JSON keys,
 * `"__proto__"` keys, oversized payloads, unknown fields, and malformed schemas.
 */
export function parseApprovalV1Json(rawJson: string): Result<ApprovalRecordV1, ApprovalV1Error> {
  if (utf8ByteLength(rawJson) > MAX_RECORD_JSON_BYTES_V1) {
    return err({
      code: "RECORD_TOO_LARGE",
      message: `approval JSON exceeds maximum ${MAX_RECORD_JSON_BYTES_V1} bytes`,
    });
  }
  const parsed = parseJsonNoDuplicateKeys(rawJson);
  if (!parsed.ok) {
    return err({
      code: parsed.error.code === "DUPLICATE_JSON_KEY" ? "DUPLICATE_JSON_KEY" : "INVALID_JSON",
      message: parsed.error.message,
    });
  }
  return validateApprovalV1(parsed.value);
}

// ---------------------------------------------------------------------------
// Canonical JCS Conversion, Domain-Separated Signing Bytes & Digests
// ---------------------------------------------------------------------------

function scopeToJsonObject(scope: DelegationScopeV1): JsonObject {
  const out: Record<string, JsonValue> = {
    capability: scope.capability,
    requires_approval: scope.requires_approval,
  };
  if (scope.max_amount_minor !== undefined) {
    out["max_amount_minor"] = scope.max_amount_minor;
  }
  if (scope.currency !== undefined) {
    out["currency"] = scope.currency;
  }
  if (scope.max_per_hour !== undefined) {
    out["max_per_hour"] = scope.max_per_hour;
  }
  if (scope.max_per_day !== undefined) {
    out["max_per_day"] = scope.max_per_day;
  }
  return out;
}

function sigToJsonObject(sig: MlDsa65SignatureV1, includeKid: boolean): JsonObject {
  const out: Record<string, JsonValue> = {
    alg: sig.alg,
    value: sig.value,
  };
  if (includeKid && sig.kid !== undefined) {
    out["kid"] = sig.kid;
  }
  return out;
}

function unsignedDelegationToJsonObject(unsigned: UnsignedDelegationV1): JsonObject {
  const out: Record<string, JsonValue> = {
    version: unsigned.version,
    id: unsigned.id,
    issuer: unsigned.issuer,
    subject: unsigned.subject,
    scopes: unsigned.scopes.map(scopeToJsonObject),
    not_before: unsigned.not_before,
    expires_at: unsigned.expires_at,
  };
  if (unsigned.prf !== undefined) {
    out["prf"] = unsigned.prf;
  }
  return out;
}

function signedDelegationToJsonObject(
  record: DelegationRecordV1,
  includeKid: boolean,
): JsonObject {
  return {
    ...unsignedDelegationToJsonObject(record),
    sig: sigToJsonObject(record.sig, includeKid),
  };
}

function unsignedApprovalToJsonObject(unsigned: UnsignedApprovalV1): JsonObject {
  return {
    version: unsigned.version,
    id: unsigned.id,
    owner_did: unsigned.owner_did,
    agent_did: unsigned.agent_did,
    delegation_digest: unsigned.delegation_digest,
    action_kind: unsigned.action_kind,
    action_digest: unsigned.action_digest,
    issued_at: unsigned.issued_at,
    expires_at: unsigned.expires_at,
    nonce: unsigned.nonce,
  };
}

function signedApprovalToJsonObject(record: ApprovalRecordV1): JsonObject {
  return {
    ...unsignedApprovalToJsonObject(record),
    sig: sigToJsonObject(record.sig, true),
  };
}

/**
 * Canonical RFC 8785 JCS string of an unsigned `layr0-delegation-v1` payload.
 */
export function canonicalizeDelegationPayloadV1(unsigned: UnsignedDelegationV1): string {
  return canonicalizeJcs(unsignedDelegationToJsonObject(unsigned));
}

/**
 * Canonical RFC 8785 JCS string of a signed `layr0-delegation-v1` record for digesting.
 * Excludes optional unauthenticated `sig.kid` lookup hints so toggling `sig.kid`
 * cannot malleate `delegation_digest` or `prf` links (P2-1).
 */
export function canonicalizeSignedDelegationV1(record: DelegationRecordV1): string {
  return canonicalizeJcs(signedDelegationToJsonObject(record, false));
}

/**
 * Domain-separated signing input for `layr0-delegation-v1`:
 * `UTF8("layr0-delegation-v1") || 0x00 || UTF8(JCS(unsigned))`.
 */
export function buildDelegationSigningBytesV1(unsigned: UnsignedDelegationV1): Uint8Array {
  return concatBytes([
    DELEGATION_V1_DOMAIN_PREFIX,
    utf8Encode(canonicalizeDelegationPayloadV1(unsigned)),
  ]);
}

/**
 * Lowercase 64-char hex SHA-256 digest of a signed `layr0-delegation-v1` record's
 * non-malleable JCS bytes (excluding optional unauthenticated `sig.kid`).
 */
export async function computeDelegationDigestV1(record: DelegationRecordV1): Promise<string> {
  const digest = await sha256(utf8Encode(canonicalizeSignedDelegationV1(record)));
  return hexEncodeLower(digest);
}

/**
 * Canonical RFC 8785 JCS string of an unsigned `layr0-approval-v1` payload.
 */
export function canonicalizeApprovalPayloadV1(unsigned: UnsignedApprovalV1): string {
  return canonicalizeJcs(unsignedApprovalToJsonObject(unsigned));
}

/**
 * Canonical RFC 8785 JCS string of a signed `layr0-approval-v1` record.
 */
export function canonicalizeSignedApprovalV1(record: ApprovalRecordV1): string {
  return canonicalizeJcs(signedApprovalToJsonObject(record));
}

/**
 * Domain-separated signing input for `layr0-approval-v1`:
 * `UTF8("layr0-approval-v1") || 0x00 || UTF8(JCS(unsigned))`.
 */
export function buildApprovalSigningBytesV1(unsigned: UnsignedApprovalV1): Uint8Array {
  return concatBytes([
    APPROVAL_V1_DOMAIN_PREFIX,
    utf8Encode(canonicalizeApprovalPayloadV1(unsigned)),
  ]);
}

/**
 * Lowercase 64-char hex SHA-256 digest of an arbitrary canonical JCS proposed action payload.
 */
export async function computeActionDigestV1(payload: JsonValue): Promise<string> {
  const digest = await sha256(utf8Encode(canonicalizeJcs(payload)));
  return hexEncodeLower(digest);
}

// ---------------------------------------------------------------------------
// Pure ML-DSA-65 Signers (Native WebCrypto Only)
// ---------------------------------------------------------------------------

/**
 * Validate and sign an unsigned `layr0-delegation-v1` payload with pure ML-DSA-65 (`ctx = ""`).
 * If `publicKeyRaw` (1,952 bytes) is provided, embeds its 34-byte sha2-256 multihash as `sig.kid`.
 */
export async function signDelegationV1(
  unsigned: UnsignedDelegationV1,
  privateKey: CryptoKey,
  publicKeyRaw?: Uint8Array,
): Promise<Result<DelegationRecordV1, DelegationV1Error>> {
  const checked = validateUnsignedDelegationFields(unsignedDelegationToJsonObject(unsigned));
  if (!checked.ok) {
    return checked;
  }

  let kid: string | undefined;
  if (publicKeyRaw !== undefined) {
    if (publicKeyRaw.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `ML-DSA-65 raw public key must be ${MLDSA65_PK_RAW_BYTES} bytes, got ${publicKeyRaw.byteLength}`,
      });
    }
    const kidRes = await computeMlDsa65KidBytes(publicKeyRaw);
    if (!kidRes.ok) {
      return err({ code: "CRYPTO_ERROR", message: kidRes.error.message });
    }
    kid = base58Encode(kidRes.value);
  }

  const signingBytes = buildDelegationSigningBytesV1(checked.value);
  const sigRes = await signMlDsa65(privateKey, signingBytes);
  if (!sigRes.ok) {
    return err({ code: "CRYPTO_ERROR", message: sigRes.error.message });
  }

  const sig: MlDsa65SignatureV1 =
    kid !== undefined
      ? { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigRes.value), kid }
      : { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigRes.value) };

  return ok({
    ...checked.value,
    sig,
  });
}

/**
 * Validate and sign an unsigned `layr0-approval-v1` payload with pure ML-DSA-65 (`ctx = ""`).
 * If `publicKeyRaw` (1,952 bytes) is provided, embeds its 34-byte sha2-256 multihash as `sig.kid`.
 */
export async function signApprovalV1(
  unsigned: UnsignedApprovalV1,
  privateKey: CryptoKey,
  publicKeyRaw?: Uint8Array,
): Promise<Result<ApprovalRecordV1, ApprovalV1Error>> {
  const checked = validateUnsignedApprovalFields(unsignedApprovalToJsonObject(unsigned));
  if (!checked.ok) {
    return checked;
  }

  let kid: string | undefined;
  if (publicKeyRaw !== undefined) {
    if (publicKeyRaw.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `ML-DSA-65 raw public key must be ${MLDSA65_PK_RAW_BYTES} bytes, got ${publicKeyRaw.byteLength}`,
      });
    }
    const kidRes = await computeMlDsa65KidBytes(publicKeyRaw);
    if (!kidRes.ok) {
      return err({ code: "CRYPTO_ERROR", message: kidRes.error.message });
    }
    kid = base58Encode(kidRes.value);
  }

  const signingBytes = buildApprovalSigningBytesV1(checked.value);
  const sigRes = await signMlDsa65(privateKey, signingBytes);
  if (!sigRes.ok) {
    return err({ code: "CRYPTO_ERROR", message: sigRes.error.message });
  }

  const sig: MlDsa65SignatureV1 =
    kid !== undefined
      ? { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigRes.value), kid }
      : { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigRes.value) };

  return ok({
    ...checked.value,
    sig,
  });
}

// ---------------------------------------------------------------------------
// Multi-Key ML-DSA-65 Verification Helper
// ---------------------------------------------------------------------------

async function verifySignatureAgainstCandidates(
  candidates: readonly Uint8Array[],
  signingBytes: Uint8Array,
  sigBytes: Uint8Array,
  kidBytes: Uint8Array | undefined,
  label: string,
): Promise<
  Result<
    true,
    { readonly code: "KID_MISMATCH" | "SIGNATURE_INVALID" | "CRYPTO_ERROR"; readonly message: string }
  >
> {
  for (const pk of candidates) {
    if (pk.byteLength !== MLDSA65_PK_RAW_BYTES) {
      return err({
        code: "CRYPTO_ERROR",
        message: `resolved public key for ${label} has invalid length ${pk.byteLength}`,
      });
    }
  }

  let matchingKeys: readonly Uint8Array[] = candidates;
  if (kidBytes !== undefined) {
    const filtered: Uint8Array[] = [];
    for (const pk of candidates) {
      if (await kidMatchesMlDsa65PublicKey(kidBytes, pk)) {
        filtered.push(pk);
      }
    }
    if (filtered.length === 0) {
      return err({
        code: "KID_MISMATCH",
        message: `${label} sig.kid does not match any resolved ML-DSA-65 public key`,
      });
    }
    matchingKeys = filtered;
  }

  for (const pk of matchingKeys) {
    const verified = await verifyMlDsa65Raw(pk, signingBytes, sigBytes);
    if (!verified.ok) {
      return err({ code: "CRYPTO_ERROR", message: verified.error.message });
    }
    if (verified.value) {
      return ok(true);
    }
  }

  return err({
    code: "SIGNATURE_INVALID",
    message: `ML-DSA-65 signature verification failed for ${label}`,
  });
}

// ---------------------------------------------------------------------------
// Delegation Chain Verifier (`verifyDelegationChain`)
// ---------------------------------------------------------------------------

function isParentArray(
  parents: ReadonlyMap<string, unknown> | readonly unknown[],
): parents is readonly unknown[] {
  return Array.isArray(parents);
}

interface ParentLookup {
  readonly get: (digest: string) => Result<DelegationRecordV1 | undefined, DelegationV1Error>;
}

async function prepareParentLookup(
  parents: ReadonlyMap<string, unknown> | readonly unknown[] | undefined,
): Promise<Result<ParentLookup, DelegationV1Error>> {
  if (parents === undefined) {
    return ok({ get: () => ok(undefined) });
  }
  if (isParentArray(parents)) {
    if (parents.length > MAX_PARENT_CANDIDATES_V1) {
      return err({
        code: "TOO_MANY_PARENT_PROOFS",
        message: `parents array length (${parents.length}) exceeds maximum ${MAX_PARENT_CANDIDATES_V1}`,
      });
    }
    const map = new Map<string, DelegationRecordV1>();
    for (const item of parents) {
      const validated = validateDelegationV1(item);
      if (!validated.ok) {
        return validated;
      }
      const digest = await computeDelegationDigestV1(validated.value);
      if (map.has(digest)) {
        return err({
          code: "DUPLICATE_PARENT_PROOF",
          message: `duplicate parent delegation digest '${digest}' in parent store`,
        });
      }
      map.set(digest, validated.value);
    }
    return ok({ get: (digest: string) => ok(map.get(digest)) });
  }

  // Lazy lookup on Map: never eagerly hashes unrelated entries (P3-1 DoS protection).
  return ok({
    get: (digest: string) => {
      if (!parents.has(digest)) {
        return ok(undefined);
      }
      const rawParent = parents.get(digest);
      return validateDelegationV1(rawParent);
    },
  });
}

async function verifySingleDelegationCryptoAndTime(
  record: DelegationRecordV1,
  resolveIssuerKey: DelegationV1KeyResolver,
  nowUnixSecs: number,
  clockSkewSecs: number,
): Promise<Result<true, DelegationV1Error>> {
  // Overflow-safe subtraction across [0, Number.MAX_SAFE_INTEGER].
  if (record.not_before - nowUnixSecs > clockSkewSecs) {
    return err({
      code: "NOT_YET_VALID",
      message: `delegation '${record.id}' not valid before ${record.not_before} (now=${nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }
  if (nowUnixSecs - record.expires_at > clockSkewSecs) {
    return err({
      code: "EXPIRED",
      message: `delegation '${record.id}' expired at ${record.expires_at} (now=${nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }

  const sigMeta = validateSignatureObject(record.sig);
  if (!sigMeta.ok) {
    return err({ code: sigMeta.error.code, message: sigMeta.error.message });
  }

  const resolved = await resolveIssuerKey(record.issuer, sigMeta.value.kidBytes);
  const candidates = normalizeCandidateKeys(resolved);
  if (candidates.length === 0) {
    return err({
      code: "UNKNOWN_ISSUER",
      message: `unable to resolve ML-DSA-65 public key for issuer '${record.issuer}'`,
    });
  }

  const unsigned: UnsignedDelegationV1 = {
    version: record.version,
    id: record.id,
    issuer: record.issuer,
    subject: record.subject,
    scopes: record.scopes,
    not_before: record.not_before,
    expires_at: record.expires_at,
    ...(record.prf !== undefined ? { prf: record.prf } : {}),
  };
  const signingBytes = buildDelegationSigningBytesV1(unsigned);
  const sigVerify = await verifySignatureAgainstCandidates(
    candidates,
    signingBytes,
    sigMeta.value.sigBytes,
    sigMeta.value.kidBytes,
    `delegation '${record.id}'`,
  );
  if (!sigVerify.ok) {
    return err({ code: sigVerify.error.code, message: sigVerify.error.message });
  }
  return ok(true);
}

/**
 * Verify a 1-hop or multi-hop (`depth <= 4`) `layr0-delegation-v1` chain with pure
 * ML-DSA-65 signatures, strict acyclicity, root trust, and monotonic scope & window attenuation.
 * Returns a sealed `VerifiedDelegationChainV1`.
 */
export async function verifyDelegationChain(
  input: VerifyDelegationChainV1Input,
): Promise<Result<VerifiedDelegationChainV1, DelegationV1Error>> {
  const clockSkewSecs = input.clockSkewSecs ?? 0;
  if (!isNonNegativeSafeInt(clockSkewSecs) || clockSkewSecs > MAX_CLOCK_SKEW_SECS_V1) {
    return err({
      code: "INVALID_CLOCK_SKEW",
      message: `clockSkewSecs must be an integer in [0, ${MAX_CLOCK_SKEW_SECS_V1}]`,
    });
  }
  if (!isNonNegativeSafeInt(input.nowUnixSecs)) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: "nowUnixSecs must be a non-negative safe integer",
    });
  }

  const leafRes = validateDelegationV1(input.leaf);
  if (!leafRes.ok) {
    return leafRes;
  }
  const parentLookupRes = await prepareParentLookup(input.parents);
  if (!parentLookupRes.ok) {
    return parentLookupRes;
  }
  const parentLookup = parentLookupRes.value;

  const chain: DelegationRecordV1[] = [];
  const digests: string[] = [];
  const visitedDigests = new Set<string>();

  let current: DelegationRecordV1 = leafRes.value;

  for (;;) {
    const currentDigest = await computeDelegationDigestV1(current);
    if (visitedDigests.has(currentDigest)) {
      return err({
        code: "CYCLE_DETECTED",
        message: `cycle detected in delegation prf chain at digest '${currentDigest}'`,
      });
    }
    visitedDigests.add(currentDigest);

    const cryptoRes = await verifySingleDelegationCryptoAndTime(
      current,
      input.resolveIssuerKey,
      input.nowUnixSecs,
      clockSkewSecs,
    );
    if (!cryptoRes.ok) {
      return cryptoRes;
    }

    chain.push(current);
    digests.push(currentDigest);

    if (current.prf === undefined) {
      if (!input.trustedRoots.has(current.issuer)) {
        return err({
          code: "UNTRUSTED_ROOT",
          message: `root delegation issuer '${current.issuer}' is not in trustedRoots`,
        });
      }
      break;
    }

    // Check cycle BEFORE depth overflow so even a 4-hop cycle reports CYCLE_DETECTED.
    if (visitedDigests.has(current.prf)) {
      return err({
        code: "CYCLE_DETECTED",
        message: `cycle detected: delegation '${current.id}' references already-visited prf '${current.prf}'`,
      });
    }

    if (chain.length >= MAX_DELEGATION_DEPTH_V1) {
      return err({
        code: "CHAIN_TOO_DEEP",
        message: `delegation chain exceeds maximum depth ${MAX_DELEGATION_DEPTH_V1}`,
      });
    }

    const parentRes = parentLookup.get(current.prf);
    if (!parentRes.ok) {
      return parentRes;
    }
    const parent = parentRes.value;
    if (parent === undefined) {
      return err({
        code: "MISSING_PARENT_PROOF",
        message: `missing parent delegation for prf '${current.prf}'`,
      });
    }

    const actualParentDigest = await computeDelegationDigestV1(parent);
    if (visitedDigests.has(actualParentDigest)) {
      return err({
        code: "CYCLE_DETECTED",
        message: `cycle detected: parent store for prf '${current.prf}' resolves to already-visited delegation '${actualParentDigest}'`,
      });
    }
    if (!constantTimeHexEqual(actualParentDigest, current.prf)) {
      return err({
        code: "PARENT_DIGEST_MISMATCH",
        message: `parent delegation digest mismatch for prf '${current.prf}'`,
      });
    }

    // Enforce authority chain & strict monotonic attenuation on every hop (child -> parent).
    if (current.issuer !== parent.subject) {
      return err({
        code: "BROKEN_CHAIN",
        message: `broken delegation chain: child.issuer '${current.issuer}' != parent.subject '${parent.subject}'`,
      });
    }
    if (current.not_before < parent.not_before || current.expires_at > parent.expires_at) {
      return err({
        code: "WINDOW_ATTENUATION_VIOLATION",
        message: `child time window [${current.not_before}, ${current.expires_at}] widens parent window [${parent.not_before}, ${parent.expires_at}]`,
      });
    }
    if (!areScopesAttenuatedV1(current.scopes, parent.scopes)) {
      return err({
        code: "SCOPE_ATTENUATION_VIOLATION",
        message: `child delegation '${current.id}' widens scopes beyond parent '${parent.id}'`,
      });
    }

    current = parent;
  }

  const leaf = chain[0];
  const root = chain[chain.length - 1];
  const leafDigest = digests[0];
  const rootDigest = digests[digests.length - 1];
  if (
    leaf === undefined ||
    root === undefined ||
    leafDigest === undefined ||
    rootDigest === undefined
  ) {
    return err({ code: "INVALID_JSON", message: "empty delegation chain" });
  }

  if (input.expectedSubject !== undefined && leaf.subject !== input.expectedSubject) {
    return err({
      code: "SUBJECT_MISMATCH",
      message: `leaf subject '${leaf.subject}' does not match expected '${input.expectedSubject}'`,
    });
  }

  const sealed: VerifiedDelegationChainV1 = {
    [VERIFIED_DELEGATION_CHAIN_BRAND]: true,
    leaf,
    root,
    chain,
    digests,
    leafDigest,
    rootDigest,
    rootOwnerDid: root.issuer,
    subjectDid: leaf.subject,
    depth: chain.length,
    effectiveScopes: leaf.scopes,
    effectiveNotBefore: leaf.not_before,
    effectiveExpiresAt: leaf.expires_at,
  };
  SEALED_DELEGATION_CHAINS.add(sealed);
  return ok(sealed);
}

// ---------------------------------------------------------------------------
// Owner Approval Verifier (`verifyOwnerApproval`)
// ---------------------------------------------------------------------------

/**
 * Verify a pure ML-DSA-65 `layr0-approval-v1` human-owner approval record against a
 * sealed, currently-valid `VerifiedDelegationChainV1`, exact action digest, root owner DID,
 * agent DID, validity window, delegated scope authority, and post-signature anti-replay nonce set.
 */
export async function verifyOwnerApproval(
  input: VerifyOwnerApprovalV1Input,
): Promise<Result<VerifiedOwnerApprovalV1, ApprovalV1Error>> {
  const clockSkewSecs = input.clockSkewSecs ?? 0;
  if (!isNonNegativeSafeInt(clockSkewSecs) || clockSkewSecs > MAX_CLOCK_SKEW_SECS_V1) {
    return err({
      code: "INVALID_CLOCK_SKEW",
      message: `clockSkewSecs must be an integer in [0, ${MAX_CLOCK_SKEW_SECS_V1}]`,
    });
  }
  if (!isNonNegativeSafeInt(input.nowUnixSecs)) {
    return err({
      code: "INVALID_TIMESTAMP",
      message: "nowUnixSecs must be a non-negative safe integer",
    });
  }

  // 0. Runtime seal check: delegation MUST have been minted by `verifyDelegationChain`.
  const delegation = input.verifiedDelegation;
  if (!SEALED_DELEGATION_CHAINS.has(delegation)) {
    return err({
      code: "UNVERIFIED_DELEGATION",
      message: "verifiedDelegation was not minted by verifyDelegationChain (unsealed object rejected)",
    });
  }

  const expectedKindRes = parseConcreteActionKindV1(input.expectedActionKind);
  if (!expectedKindRes.ok) {
    return expectedKindRes;
  }
  if (!isValidSha256Hex(input.expectedActionDigest)) {
    return err({
      code: "INVALID_DIGEST",
      message: "expectedActionDigest must be a 64-character lowercase hex SHA-256 digest",
    });
  }

  const approvalRes = validateApprovalV1(input.approval);
  if (!approvalRes.ok) {
    return approvalRes;
  }
  const approval = approvalRes.value;

  // 1. Delegation validity window at `nowUnixSecs` (P1-2: stale cached delegations fail closed!).
  if (delegation.effectiveNotBefore - input.nowUnixSecs > clockSkewSecs) {
    return err({
      code: "NOT_YET_VALID",
      message: `verified delegation '${delegation.leaf.id}' not valid before ${delegation.effectiveNotBefore} (now=${input.nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }
  if (input.nowUnixSecs - delegation.effectiveExpiresAt > clockSkewSecs) {
    return err({
      code: "EXPIRED",
      message: `verified delegation '${delegation.leaf.id}' expired at ${delegation.effectiveExpiresAt} (now=${input.nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }

  // 2. Root-owner binding: only the root owner of the verified delegation chain may approve.
  if (approval.owner_did !== delegation.rootOwnerDid) {
    return err({
      code: "OWNER_DID_MISMATCH",
      message: `approval.owner_did '${approval.owner_did}' does not match delegation root owner '${delegation.rootOwnerDid}'`,
    });
  }

  // 3. Agent binding: approval must target the verified leaf delegate (and expectedAgentDid if set).
  if (approval.agent_did !== delegation.subjectDid) {
    return err({
      code: "AGENT_DID_MISMATCH",
      message: `approval.agent_did '${approval.agent_did}' does not match delegation subject '${delegation.subjectDid}'`,
    });
  }
  if (input.expectedAgentDid !== undefined && approval.agent_did !== input.expectedAgentDid) {
    return err({
      code: "AGENT_DID_MISMATCH",
      message: `approval.agent_did '${approval.agent_did}' does not match expected agent '${input.expectedAgentDid}'`,
    });
  }

  // 4. Delegation digest binding (constant-time).
  if (!constantTimeHexEqual(approval.delegation_digest, delegation.leafDigest)) {
    return err({
      code: "DELEGATION_DIGEST_MISMATCH",
      message: "approval.delegation_digest does not match verified leaf delegation digest",
    });
  }

  // 5. Exact action_kind & action_digest binding (constant-time).
  if (approval.action_kind !== input.expectedActionKind) {
    return err({
      code: "ACTION_KIND_MISMATCH",
      message: `approval.action_kind '${approval.action_kind}' does not match expected '${input.expectedActionKind}'`,
    });
  }
  if (!constantTimeHexEqual(approval.action_digest, input.expectedActionDigest)) {
    return err({
      code: "ACTION_DIGEST_MISMATCH",
      message: "approval.action_digest does not match expected canonical action digest",
    });
  }

  // 6. Scope authorization check (prevents escalation beyond delegated / root owner authority).
  const matchedScope = findAuthorizingScopeV1(
    delegation.effectiveScopes,
    approval.action_kind,
    input.actionResource,
    input.actionAmountMinor,
    input.actionCurrency,
  );
  if (matchedScope === undefined) {
    return err({
      code: "SCOPE_NOT_AUTHORIZED",
      message: `verified delegation does not authorize action '${approval.action_kind}' within requested resource/monetary bounds`,
    });
  }

  // 7. Approval validity window check (overflow-safe subtraction).
  if (approval.issued_at - input.nowUnixSecs > clockSkewSecs) {
    return err({
      code: "NOT_YET_VALID",
      message: `approval '${approval.id}' not valid before ${approval.issued_at} (now=${input.nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }
  if (input.nowUnixSecs - approval.expires_at > clockSkewSecs) {
    return err({
      code: "EXPIRED",
      message: `approval '${approval.id}' expired at ${approval.expires_at} (now=${input.nowUnixSecs}, skew=${clockSkewSecs}s)`,
    });
  }

  // 8. Pure ML-DSA-65 signature verification against root owner's resolved public key(s).
  const sigMeta = validateSignatureObject(approval.sig);
  if (!sigMeta.ok) {
    return err({ code: sigMeta.error.code, message: sigMeta.error.message });
  }

  const resolvedOwner = await input.resolveOwnerKey(approval.owner_did, sigMeta.value.kidBytes);
  const ownerCandidates = normalizeCandidateKeys(resolvedOwner);
  if (ownerCandidates.length === 0) {
    return err({
      code: "UNKNOWN_OWNER",
      message: `unable to resolve ML-DSA-65 public key for owner '${approval.owner_did}'`,
    });
  }

  const unsigned: UnsignedApprovalV1 = {
    version: approval.version,
    id: approval.id,
    owner_did: approval.owner_did,
    agent_did: approval.agent_did,
    delegation_digest: approval.delegation_digest,
    action_kind: approval.action_kind,
    action_digest: approval.action_digest,
    issued_at: approval.issued_at,
    expires_at: approval.expires_at,
    nonce: approval.nonce,
  };
  const signingBytes = buildApprovalSigningBytesV1(unsigned);
  const sigVerify = await verifySignatureAgainstCandidates(
    ownerCandidates,
    signingBytes,
    sigMeta.value.sigBytes,
    sigMeta.value.kidBytes,
    `approval '${approval.id}'`,
  );
  if (!sigVerify.ok) {
    return err({ code: sigVerify.error.code, message: sigVerify.error.message });
  }

  // 9. Single-use anti-replay check AFTER signature verification (prevents unauthenticated nonce oracle).
  if (input.usedNonces.has(approval.nonce)) {
    return err({
      code: "REPLAYED_NONCE",
      message: `approval nonce '${approval.nonce}' has already been consumed`,
    });
  }

  const sealedApproval: VerifiedOwnerApprovalV1 = Object.freeze({
    approval,
    delegation,
    matchedScope,
    ownerDid: approval.owner_did,
    agentDid: approval.agent_did,
    delegationDigest: approval.delegation_digest,
    actionKind: approval.action_kind,
    actionDigest: approval.action_digest,
    nonce: approval.nonce,
  });
  SEALED_OWNER_APPROVALS.add(sealedApproval);
  return ok(sealedApproval);
}

// ---------------------------------------------------------------------------
// Bridge Helper: `layr0-delegation-v1` -> MultiMail v2 `X-MM-Proof` v4 UCAN
// ---------------------------------------------------------------------------

/**
 * Project a concrete `email:send:<mailbox>` scope onto MultiMail v2 `X-MM-Proof` v4
 * UCAN `cmd` (`/email/send`) and `pol` (`[["==", ".from", "<mailbox>"]]`).
 */
export function emailScopeToUcanPolicy(
  scope: DelegationScopeV1,
): Result<{ readonly cmd: string; readonly pol: readonly (readonly string[])[] }, DelegationV1Error> {
  const parsed = parseCapabilityV1(scope.capability);
  if (!parsed.ok) {
    return parsed;
  }
  if (parsed.value.domain !== "email" || parsed.value.action !== "send") {
    return err({
      code: "INVALID_SCOPE",
      message: `scope '${scope.capability}' is not an email:send capability`,
    });
  }
  const mailbox = parsed.value.resource;
  if (mailbox === undefined || mailbox === "*") {
    return err({
      code: "INVALID_SCOPE",
      message: `email:send scope '${scope.capability}' must specify a concrete mailbox address`,
    });
  }
  const normalizedAddr = parseAddrSpec(mailbox);
  if (!normalizedAddr.ok) {
    return err({
      code: "INVALID_SCOPE",
      message: `email:send scope '${scope.capability}' has invalid mailbox address: ${normalizedAddr.error.message}`,
    });
  }
  return ok({
    cmd: "/email/send",
    pol: [["==", ".from", normalizedAddr.value]],
  });
}
