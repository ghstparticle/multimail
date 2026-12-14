/**
 * Strict `did:webvh` v1.0 log verifier, RFC 8785 JCS canonicalizer, and resolver
 * cache for MultiMail v2 (INV-6, approved Q5(ii)).
 *
 * Security invariants:
 * - `parameters.method` MUST equal `"did:webvh:1.0"`.
 * - SCID verification on entry 1 (`{SCID}` substitution + JCS SHA-256 multihash)
 *   and SCID immutability across ALL entries.
 * - Sequential `versionId` (`1-<hash>`, `2-<hash>`, ...) and full `entryHash` chain.
 * - Strict UTC ISO-8601 `versionTime` monotonicity (`t[i] > t[i-1]`) and future skew <= 300 s.
 * - Mandatory single-use pre-rotated `updateKeys` & non-empty `nextKeyHashes` on every
 *   non-deactivating entry; every `updateKey` after entry 1 MUST hash into previous
 *   `nextKeyHashes` and MUST NOT repeat any key used in an earlier entry.
 * - Data Integrity proofs MUST use `type = "DataIntegrityProof"`,
 *   `cryptosuite = "eddsa-jcs-2022"`, `proofPurpose = "assertionMethod"`, verified via
 *   native WebCrypto Ed25519 (approved Q5(ii) transport/log-only exception; NEVER agent identity).
 * - Deactivated DIDs reject any subsequent entry and expose ZERO active ML-DSA-65 keys.
 * - Duplicate JSON keys and excessive JSON nesting are rejected fail-closed.
 */

import { err, ok, type Result } from "../shared/result.ts";
import {
  base58Decode,
  base58Encode,
  concatBytes,
  constantTimeStringEqual,
  sha256,
  utf8Encode,
} from "./bytes.ts";
import {
  computeSha256MultihashB58,
  decodeEd25519Multikey,
  decodeMlDsa65Multikey,
  encodeEd25519Multikey,
  validateKidBytes,
} from "./kid.ts";

export const WEBVH_METHOD_V1 = "did:webvh:1.0";
export const SCID_PLACEHOLDER = "{SCID}";
export const DI_PROOF_TYPE = "DataIntegrityProof";
export const DI_CRYPTOSUITE_EDDSA_JCS_2022 = "eddsa-jcs-2022";
export const DI_PROOF_PURPOSE_ASSERTION = "assertionMethod";
export const MAX_FUTURE_SKEW_SECS = 300;
export const MAX_LOG_ENTRIES = 1024;
export const MAX_JSON_DEPTH = 32;

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | readonly JsonValue[] | JsonObject;
export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export type WebvhErrorCategory = "unavailable" | "integrity";

export type WebvhErrorCode =
  | "INVALID_DID"
  | "INVALID_JSON"
  | "DUPLICATE_JSON_KEY"
  | "EMPTY_LOG"
  | "LOG_TOO_LARGE"
  | "UNSUPPORTED_METHOD"
  | "SCID_MISMATCH"
  | "ENTRY_HASH_MISMATCH"
  | "INVALID_VERSION_ID"
  | "INVALID_VERSION_TIME"
  | "MISSING_UPDATE_KEYS"
  | "REUSED_UPDATE_KEY"
  | "MISSING_NEXT_KEY_HASHES"
  | "PREROTATION_MISMATCH"
  | "UNSUPPORTED_WITNESS"
  | "INVALID_PROOF"
  | "SIGNATURE_INVALID"
  | "POST_DEACTIVATION_ENTRY"
  | "DID_DEACTIVATED"
  | "INVALID_DID_DOCUMENT"
  | "RESOLVE_FAILED";

export type WebvhError = {
  readonly code: WebvhErrorCode;
  /**
   * `"unavailable"` indicates transient fetch/network/not-found failures where
   * `pk=1` offline fallback is permitted. `"integrity"` indicates any cryptographic,
   * structural, witness, pre-rotation, or deactivation failure that MUST fail closed.
   */
  readonly category: WebvhErrorCategory;
  readonly message: string;
};

export function webvhIntegrityErr(code: Exclude<WebvhErrorCode, "RESOLVE_FAILED">, message: string): WebvhError {
  return { code, category: "integrity", message };
}

export function webvhUnavailableErr(message: string): WebvhError {
  return { code: "RESOLVE_FAILED", category: "unavailable", message };
}

export interface ParsedWebvhDid {
  readonly scid: string;
  readonly hostEncoded: string;
  readonly pathSegments: readonly string[];
}

export interface VerifiedLogVersion {
  readonly versionNum: number;
  readonly versionId: string;
  readonly versionTime: string;
  readonly versionTimeUnix: number;
  readonly state: JsonObject;
  readonly activeUpdateKeys: readonly string[];
  readonly nextKeyHashes: readonly string[];
}

export interface VerifiedDidLog {
  readonly did: string;
  readonly scid: string;
  readonly latestVersionId: string;
  readonly versions: readonly VerifiedLogVersion[];
  readonly deactivated: boolean;
  readonly portable: boolean;
  /** Active ML-DSA-65 `assertionMethod` raw public keys (empty if deactivated). */
  readonly currentMlDsa65Keys: readonly Uint8Array[];
}

// ---------------------------------------------------------------------------
// Strict JSON parser (rejecting duplicate object keys & excessive nesting)
// ---------------------------------------------------------------------------

interface JsonCursor {
  readonly src: string;
  pos: number;
}

function skipWs(c: JsonCursor): void {
  while (c.pos < c.src.length) {
    const ch = c.src.charCodeAt(c.pos);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      c.pos += 1;
    } else {
      break;
    }
  }
}

function parseJsonString(c: JsonCursor): Result<string, WebvhError> {
  if (c.src.charCodeAt(c.pos) !== 0x22 /* '"' */) {
    return err({ code: "INVALID_JSON", category: "integrity", message: `expected '"' at offset ${c.pos}` });
  }
  const start = c.pos;
  c.pos += 1;
  while (c.pos < c.src.length) {
    const ch = c.src.charCodeAt(c.pos);
    if (ch === 0x5c /* '\\' */) {
      c.pos += 2;
      continue;
    }
    if (ch === 0x22 /* '"' */) {
      c.pos += 1;
      try {
        const parsed: unknown = JSON.parse(c.src.slice(start, c.pos));
        if (typeof parsed !== "string") {
          return err({ code: "INVALID_JSON", category: "integrity", message: "parsed JSON string was not string" });
        }
        return ok(parsed);
      } catch {
        return err({ code: "INVALID_JSON", category: "integrity", message: "invalid JSON string escape" });
      }
    }
    if (ch < 0x20) {
      return err({ code: "INVALID_JSON", category: "integrity", message: "unescaped control character in JSON string" });
    }
    c.pos += 1;
  }
  return err({ code: "INVALID_JSON", category: "integrity", message: "unterminated JSON string" });
}

function parseJsonValue(c: JsonCursor, depth: number): Result<JsonValue, WebvhError> {
  if (depth > MAX_JSON_DEPTH) {
    return err({ code: "INVALID_JSON", category: "integrity", message: `JSON nesting exceeds max depth ${MAX_JSON_DEPTH}` });
  }
  skipWs(c);
  if (c.pos >= c.src.length) {
    return err({ code: "INVALID_JSON", category: "integrity", message: "unexpected end of JSON" });
  }
  const ch = c.src.charCodeAt(c.pos);
  if (ch === 0x22 /* '"' */) {
    return parseJsonString(c);
  }
  if (ch === 0x7b /* '{' */) {
    c.pos += 1;
    skipWs(c);
    const obj: Record<string, JsonValue> = {};
    const seen = new Set<string>();
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x7d /* '}' */) {
      c.pos += 1;
      return ok(obj);
    }
    while (c.pos < c.src.length) {
      skipWs(c);
      const keyRes = parseJsonString(c);
      if (!keyRes.ok) {
        return keyRes;
      }
      if (seen.has(keyRes.value)) {
        return err({
          code: "DUPLICATE_JSON_KEY",
          category: "integrity",
          message: `duplicate JSON object key '${keyRes.value}'`,
        });
      }
      seen.add(keyRes.value);
      skipWs(c);
      if (c.src.charCodeAt(c.pos) !== 0x3a /* ':' */) {
        return err({ code: "INVALID_JSON", category: "integrity", message: `expected ':' at offset ${c.pos}` });
      }
      c.pos += 1;
      const valRes = parseJsonValue(c, depth + 1);
      if (!valRes.ok) {
        return valRes;
      }
      Object.defineProperty(obj, keyRes.value, {
        value: valRes.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      skipWs(c);
      const sep = c.src.charCodeAt(c.pos);
      if (sep === 0x2c /* ',' */) {
        c.pos += 1;
        continue;
      }
      if (sep === 0x7d /* '}' */) {
        c.pos += 1;
        return ok(obj);
      }
      return err({ code: "INVALID_JSON", category: "integrity", message: `expected ',' or '}' at offset ${c.pos}` });
    }
    return err({ code: "INVALID_JSON", category: "integrity", message: "unterminated JSON object" });
  }
  if (ch === 0x5b /* '[' */) {
    c.pos += 1;
    skipWs(c);
    const arr: JsonValue[] = [];
    if (c.pos < c.src.length && c.src.charCodeAt(c.pos) === 0x5d /* ']' */) {
      c.pos += 1;
      return ok(arr);
    }
    while (c.pos < c.src.length) {
      const valRes = parseJsonValue(c, depth + 1);
      if (!valRes.ok) {
        return valRes;
      }
      arr.push(valRes.value);
      skipWs(c);
      const sep = c.src.charCodeAt(c.pos);
      if (sep === 0x2c /* ',' */) {
        c.pos += 1;
        continue;
      }
      if (sep === 0x5d /* ']' */) {
        c.pos += 1;
        return ok(arr);
      }
      return err({ code: "INVALID_JSON", category: "integrity", message: `expected ',' or ']' at offset ${c.pos}` });
    }
    return err({ code: "INVALID_JSON", category: "integrity", message: "unterminated JSON array" });
  }
  if (c.src.startsWith("true", c.pos)) {
    c.pos += 4;
    return ok(true);
  }
  if (c.src.startsWith("false", c.pos)) {
    c.pos += 5;
    return ok(false);
  }
  if (c.src.startsWith("null", c.pos)) {
    c.pos += 4;
    return ok(null);
  }
  // Number
  const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(c.src.slice(c.pos));
  if (numMatch === null) {
    return err({ code: "INVALID_JSON", category: "integrity", message: `unexpected token at offset ${c.pos}` });
  }
  const numStr = numMatch[0];
  c.pos += numStr.length;
  const num = Number(numStr);
  if (!Number.isFinite(num)) {
    return err({ code: "INVALID_JSON", category: "integrity", message: `non-finite JSON number '${numStr}'` });
  }
  return ok(num);
}

/**
 * Parse JSON rejecting duplicate object keys and trailing garbage (INV-9).
 */
export function parseJsonNoDuplicateKeys(src: string): Result<JsonValue, WebvhError> {
  const c: JsonCursor = { src, pos: 0 };
  const valRes = parseJsonValue(c, 0);
  if (!valRes.ok) {
    return valRes;
  }
  skipWs(c);
  if (c.pos !== c.src.length) {
    return err({ code: "INVALID_JSON", category: "integrity", message: "trailing data after JSON value" });
  }
  return valRes;
}

// ---------------------------------------------------------------------------
// RFC 8785 JSON Canonicalization Scheme (JCS)
// ---------------------------------------------------------------------------

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

function isJsonArray(val: JsonValue): val is readonly JsonValue[] {
  return Array.isArray(val);
}

function isJsonObject(val: JsonValue): val is JsonObject {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

/**
 * RFC 8785 JSON Canonicalization Scheme (UTF-16 code-unit key order, ES2015 Number formatting).
 */
export function canonicalizeJcs(val: JsonValue): string {
  if (val === null) {
    return "null";
  }
  if (typeof val === "boolean") {
    return val ? "true" : "false";
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new RangeError("JCS cannot canonicalize non-finite number");
    }
    return Object.is(val, -0) ? "0" : String(val);
  }
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (isJsonArray(val)) {
    const items: string[] = [];
    for (const item of val) {
      items.push(canonicalizeJcs(item));
    }
    return `[${items.join(",")}]`;
  }
  if (isJsonObject(val)) {
    const keys = Object.keys(val).sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const k of keys) {
      const child = val[k];
      if (child !== undefined) {
        parts.push(`${JSON.stringify(k)}:${canonicalizeJcs(child)}`);
      }
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

export async function computeJcsEntryHash(val: JsonValue): Promise<string> {
  return computeSha256MultihashB58(utf8Encode(canonicalizeJcs(val)));
}

export async function computeNextKeyHash(multikey: string): Promise<string> {
  return computeSha256MultihashB58(utf8Encode(multikey));
}

function replaceJsonStrings(val: JsonValue, from: string, to: string): JsonValue {
  if (typeof val === "string") {
    return val.split(from).join(to);
  }
  if (isJsonArray(val)) {
    return val.map((item) => replaceJsonStrings(item, from, to));
  }
  if (isJsonObject(val)) {
    const out: Record<string, JsonValue> = {};
    for (const k of Object.keys(val)) {
      const child = val[k];
      if (child !== undefined) {
        out[k.split(from).join(to)] = replaceJsonStrings(child, from, to);
      }
    }
    return out;
  }
  return val;
}

// ---------------------------------------------------------------------------
// DID identifier parsing & UTC ISO-8601 timestamp parsing
// ---------------------------------------------------------------------------

function validateSha256MultihashB58(s: string): Result<Uint8Array, WebvhError> {
  const decoded = base58Decode(s);
  if (!decoded.ok) {
    return err({ code: "INVALID_DID", category: "integrity", message: `invalid base58 multihash '${s}': ${decoded.error}` });
  }
  const valid = validateKidBytes(decoded.value);
  if (!valid.ok) {
    return err({ code: "INVALID_DID", category: "integrity", message: `invalid sha2-256 multihash '${s}'` });
  }
  return ok(valid.value);
}

function isPrintableNonWsAscii(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

const WEBVH_HOST_RE = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?:%3[Aa][0-9]{1,5})?$/;
const WEBVH_PATH_SEG_RE = /^[A-Za-z0-9._~%-]+$/;

export function parseWebvhDid(did: string): Result<ParsedWebvhDid, WebvhError> {
  if (!isPrintableNonWsAscii(did)) {
    return err({
      code: "INVALID_DID",
      category: "integrity",
      message: "did:webvh contains whitespace, control characters, non-ASCII, or lone surrogates",
    });
  }
  if (!did.startsWith("did:webvh:")) {
    return err({ code: "INVALID_DID", category: "integrity", message: `not a did:webvh identifier: ${did}` });
  }
  const rest = did.slice("did:webvh:".length);
  const parts = rest.split(":");
  if (parts.length < 2) {
    return err({ code: "INVALID_DID", category: "integrity", message: `did:webvh requires SCID and host: ${did}` });
  }
  const scid = parts[0] ?? "";
  const scidValid = validateSha256MultihashB58(scid);
  if (!scidValid.ok) {
    return scidValid;
  }
  const hostEncoded = parts[1] ?? "";
  if (
    hostEncoded.length === 0 ||
    hostEncoded.includes("@") ||
    hostEncoded.includes("/") ||
    hostEncoded.includes("\\") ||
    hostEncoded.includes("?") ||
    hostEncoded.includes("#") ||
    hostEncoded.includes("..") ||
    !WEBVH_HOST_RE.test(hostEncoded)
  ) {
    return err({ code: "INVALID_DID", category: "integrity", message: `invalid did:webvh host '${hostEncoded}'` });
  }
  const pathSegments: string[] = [];
  for (let i = 2; i < parts.length; i += 1) {
    const seg = parts[i] ?? "";
    if (
      seg.length === 0 ||
      seg === "." ||
      seg === ".." ||
      seg.includes("@") ||
      seg.includes("/") ||
      seg.includes("\\") ||
      seg.includes("?") ||
      seg.includes("#") ||
      !WEBVH_PATH_SEG_RE.test(seg)
    ) {
      return err({ code: "INVALID_DID", category: "integrity", message: `invalid did:webvh path segment '${seg}'` });
    }
    pathSegments.push(seg);
  }
  return ok({ scid, hostEncoded, pathSegments });
}

export function webvhDidToHttpsLogUrl(parsed: ParsedWebvhDid): string {
  const host = parsed.hostEncoded.replace(/%3A/gi, ":");
  if (parsed.pathSegments.length === 0) {
    return `https://${host}/.well-known/did.jsonl`;
  }
  return `https://${host}/${parsed.pathSegments.join("/")}/did.jsonl`;
}

/**
 * Parse strict UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS[.<frac>](Z|+00:00)`) to Unix seconds.
 */
export function parseUtcIso8601(s: string): Result<number, WebvhError> {
  let body: string;
  if (s.endsWith("Z")) {
    body = s.slice(0, -1);
  } else if (s.endsWith("+00:00")) {
    body = s.slice(0, -6);
  } else {
    return err({
      code: "INVALID_VERSION_TIME",
      category: "integrity",
      message: `versionTime '${s}' must be UTC ('Z' or '+00:00')`,
    });
  }
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?$/.exec(body);
  if (match === null) {
    return err({ code: "INVALID_VERSION_TIME", category: "integrity", message: `invalid ISO-8601 timestamp '${s}'` });
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const min = Number(match[5]);
  const sec = Number(match[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59) {
    return err({ code: "INVALID_VERSION_TIME", category: "integrity", message: `out-of-range ISO-8601 date '${s}'` });
  }
  const ms = Date.UTC(year, month - 1, day, hour, min, sec);
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() + 1 !== month ||
    check.getUTCDate() !== day
  ) {
    return err({ code: "INVALID_VERSION_TIME", category: "integrity", message: `invalid calendar date '${s}'` });
  }
  return ok(Math.floor(ms / 1000));
}

// ---------------------------------------------------------------------------
// W3C Data Integrity `eddsa-jcs-2022` via WebCrypto Ed25519 (Q5(ii))
// ---------------------------------------------------------------------------

function toOwnedBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

async function eddsaJcs2022HashData(
  docWithoutProof: JsonObject,
  proofOptsWithoutValue: JsonObject,
): Promise<Uint8Array> {
  const proofHash = await sha256(utf8Encode(canonicalizeJcs(proofOptsWithoutValue)));
  const docHash = await sha256(utf8Encode(canonicalizeJcs(docWithoutProof)));
  return concatBytes([proofHash, docHash]);
}

function extractEd25519MultikeyFromVm(
  vm: string,
): Result<{ readonly multikey: string; readonly rawPk32: Uint8Array }, WebvhError> {
  let multikey: string;
  if (vm.startsWith("did:key:")) {
    const rest = vm.slice("did:key:".length);
    const hashIdx = rest.indexOf("#");
    if (hashIdx >= 0) {
      const left = rest.slice(0, hashIdx);
      const right = rest.slice(hashIdx + 1);
      if (left !== right) {
        return err({
          code: "INVALID_PROOF",
          category: "integrity",
          message: `did:key verificationMethod fragment mismatch '${vm}'`,
        });
      }
      multikey = left;
    } else {
      multikey = rest;
    }
  } else if (vm.startsWith("z")) {
    multikey = vm;
  } else {
    return err({
      code: "INVALID_PROOF",
      category: "integrity",
      message: `unsupported verificationMethod '${vm}'`,
    });
  }
  const raw = decodeEd25519Multikey(multikey);
  if (!raw.ok) {
    return err({ code: "INVALID_PROOF", category: "integrity", message: raw.error.message });
  }
  return ok({ multikey, rawPk32: raw.value });
}

async function verifyEddsaJcs2022Proof(
  docWithoutProof: JsonObject,
  proofVal: JsonValue,
): Promise<Result<string, WebvhError>> {
  if (!isJsonObject(proofVal)) {
    return err({ code: "INVALID_PROOF", category: "integrity", message: "Data Integrity proof must be an object" });
  }
  if (proofVal["type"] !== DI_PROOF_TYPE) {
    return err({ code: "INVALID_PROOF", category: "integrity", message: `expected proof type '${DI_PROOF_TYPE}'` });
  }
  if (proofVal["cryptosuite"] !== DI_CRYPTOSUITE_EDDSA_JCS_2022) {
    return err({
      code: "INVALID_PROOF",
      category: "integrity",
      message: `rejected cryptosuite '${JSON.stringify(proofVal["cryptosuite"])}' (requires '${DI_CRYPTOSUITE_EDDSA_JCS_2022}')`,
    });
  }
  if (proofVal["proofPurpose"] !== DI_PROOF_PURPOSE_ASSERTION) {
    return err({
      code: "INVALID_PROOF",
      category: "integrity",
      message: `expected proofPurpose '${DI_PROOF_PURPOSE_ASSERTION}'`,
    });
  }
  const vm = proofVal["verificationMethod"];
  if (typeof vm !== "string") {
    return err({ code: "INVALID_PROOF", category: "integrity", message: "proof missing verificationMethod" });
  }
  const mkRes = extractEd25519MultikeyFromVm(vm);
  if (!mkRes.ok) {
    return mkRes;
  }
  const proofValue = proofVal["proofValue"];
  if (typeof proofValue !== "string" || !proofValue.startsWith("z")) {
    return err({
      code: "INVALID_PROOF",
      category: "integrity",
      message: "proofValue must be multibase 'z' base58btc string",
    });
  }
  const sigRes = base58Decode(proofValue.slice(1));
  if (!sigRes.ok || sigRes.value.byteLength !== 64) {
    return err({ code: "SIGNATURE_INVALID", category: "integrity", message: "invalid 64-byte Ed25519 proofValue" });
  }

  const opts: Record<string, JsonValue> = {};
  for (const k of Object.keys(proofVal)) {
    if (k !== "proofValue") {
      const v = proofVal[k];
      if (v !== undefined) {
        opts[k] = v;
      }
    }
  }
  const hashData = await eddsaJcs2022HashData(docWithoutProof, opts);
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      toOwnedBuffer(mkRes.value.rawPk32),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toOwnedBuffer(sigRes.value),
      toOwnedBuffer(hashData),
    );
    if (!valid) {
      return err({
        code: "SIGNATURE_INVALID",
        category: "integrity",
        message: "eddsa-jcs-2022 Ed25519 signature verification failed",
      });
    }
    return ok(mkRes.value.multikey);
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "SIGNATURE_INVALID", category: "integrity", message: `Ed25519 verify error: ${detail}` });
  }
}

// ---------------------------------------------------------------------------
// DID Document ML-DSA-65 `assertionMethod` extraction (fail-closed)
// ---------------------------------------------------------------------------

function extractAssertionMlDsa65Keys(state: JsonObject): Result<Uint8Array[], WebvhError> {
  const stateId = state["id"];
  if (typeof stateId !== "string") {
    return err({ code: "INVALID_DID_DOCUMENT", category: "integrity", message: "DID document state missing string 'id'" });
  }
  const assertionMethod = state["assertionMethod"];
  if (assertionMethod === undefined) {
    return ok([]);
  }
  if (!isJsonArray(assertionMethod)) {
    return err({
      code: "INVALID_DID_DOCUMENT",
      category: "integrity",
      message: "assertionMethod must be an array",
    });
  }

  const vmMap = new Map<string, JsonObject>();
  const verificationMethod = state["verificationMethod"];
  if (verificationMethod !== undefined) {
    if (!isJsonArray(verificationMethod)) {
      return err({
        code: "INVALID_DID_DOCUMENT",
        category: "integrity",
        message: "verificationMethod must be an array",
      });
    }
    for (const item of verificationMethod) {
      if (!isJsonObject(item) || typeof item["id"] !== "string") {
        return err({
          code: "INVALID_DID_DOCUMENT",
          category: "integrity",
          message: "verificationMethod entry must be an object with string 'id'",
        });
      }
      const vmId = item["id"];
      vmMap.set(vmId, item);
      if (vmId.startsWith("#")) {
        vmMap.set(`${stateId}${vmId}`, item);
      } else if (vmId.startsWith(`${stateId}#`)) {
        vmMap.set(vmId.slice(stateId.length), item);
      }
    }
  }

  const mldsaKeys: Uint8Array[] = [];
  for (const entry of assertionMethod) {
    let vmObj: JsonObject | undefined;
    if (typeof entry === "string") {
      vmObj = vmMap.get(entry);
      if (vmObj === undefined) {
        return err({
          code: "INVALID_DID_DOCUMENT",
          category: "integrity",
          message: `unresolvable assertionMethod reference '${entry}'`,
        });
      }
    } else if (isJsonObject(entry)) {
      vmObj = entry;
    } else {
      return err({
        code: "INVALID_DID_DOCUMENT",
        category: "integrity",
        message: "assertionMethod entry must be a reference string or object",
      });
    }

    const mb = vmObj["publicKeyMultibase"];
    if (typeof mb !== "string") {
      return err({
        code: "INVALID_DID_DOCUMENT",
        category: "integrity",
        message: "assertionMethod verificationMethod missing publicKeyMultibase",
      });
    }

    // Try ML-DSA-65 (`0x1211`) first; tolerate legacy Ed25519 (`0xed`) entries in DID doc
    // (ignored for ML-DSA-65 verification), reject any unknown/malformed/P-384 multicodec fail-closed.
    const pqRes = decodeMlDsa65Multikey(mb);
    if (pqRes.ok) {
      mldsaKeys.push(pqRes.value);
      continue;
    }
    const edRes = decodeEd25519Multikey(mb);
    if (edRes.ok) {
      continue;
    }
    return err({
      code: "INVALID_DID_DOCUMENT",
      category: "integrity",
      message: `invalid or unsupported assertionMethod publicKeyMultibase: ${pqRes.error.message}`,
    });
  }

  return ok(mldsaKeys);
}

function parseStringArray(val: JsonValue | undefined): string[] | undefined {
  if (val === undefined || !isJsonArray(val)) {
    return undefined;
  }
  const out: string[] = [];
  for (const item of val) {
    if (typeof item !== "string") {
      return undefined;
    }
    out.push(item);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Full `did:webvh` v1.0 log verifier
// ---------------------------------------------------------------------------

/**
 * Verify a complete `did.jsonl` log for `targetDid` under Layr0/MultiMail v2 strict rules (INV-6).
 */
export async function verifyDidWebvhLog(
  targetDid: string,
  didJsonl: string,
  nowUnixSecs: number,
): Promise<Result<VerifiedDidLog, WebvhError>> {
  const parsedTarget = parseWebvhDid(targetDid);
  if (!parsedTarget.ok) {
    return parsedTarget;
  }

  const lines = didJsonl
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    return err({ code: "EMPTY_LOG", category: "integrity", message: "did.jsonl log is empty" });
  }
  if (lines.length > MAX_LOG_ENTRIES) {
    return err({
      code: "LOG_TOO_LARGE",
      category: "integrity",
      message: `did.jsonl exceeds max ${MAX_LOG_ENTRIES} entries`,
    });
  }

  const versions: VerifiedLogVersion[] = [];
  let activeNextKeyHashes: readonly string[] = [];
  const usedUpdateKeys = new Set<string>();
  let portable = false;
  let deactivated = false;
  let didMatchCount = 0;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx] ?? "";
    const expectedNum = idx + 1;

    if (deactivated) {
      return err({
        code: "POST_DEACTIVATION_ENTRY",
        category: "integrity",
        message: "did:webvh log contains entries after deactivation",
      });
    }

    const rawValRes = parseJsonNoDuplicateKeys(line);
    if (!rawValRes.ok) {
      return rawValRes;
    }
    if (!isJsonObject(rawValRes.value)) {
      return err({
        code: "INVALID_JSON",
        category: "integrity",
        message: `did.jsonl line ${expectedNum} must be a JSON object`,
      });
    }
    const rawObj = rawValRes.value;
    const versionId = rawObj["versionId"];
    const versionTime = rawObj["versionTime"];
    const paramsVal = rawObj["parameters"];
    const stateVal = rawObj["state"];
    const proofVal = rawObj["proof"];

    if (
      typeof versionId !== "string" ||
      typeof versionTime !== "string" ||
      paramsVal === undefined ||
      !isJsonObject(paramsVal) ||
      stateVal === undefined ||
      !isJsonObject(stateVal) ||
      proofVal === undefined ||
      !isJsonArray(proofVal)
    ) {
      return err({
        code: "INVALID_JSON",
        category: "integrity",
        message: `did.jsonl line ${expectedNum} missing required entry fields`,
      });
    }

    // 1. Validate `parameters.method` and `parameters.scid`.
    const methodVal = paramsVal["method"];
    if (idx === 0) {
      if (methodVal !== WEBVH_METHOD_V1) {
        return err({
          code: "UNSUPPORTED_METHOD",
          category: "integrity",
          message: `entry 1 requires method '${WEBVH_METHOD_V1}', got '${JSON.stringify(methodVal)}'`,
        });
      }
      const paramsScid = paramsVal["scid"];
      if (
        typeof paramsScid !== "string" ||
        !constantTimeStringEqual(paramsScid, parsedTarget.value.scid)
      ) {
        return err({
          code: "SCID_MISMATCH",
          category: "integrity",
          message: "entry 1 parameters.scid does not match target DID SCID",
        });
      }
      if (typeof paramsVal["portable"] === "boolean") {
        portable = paramsVal["portable"];
      }
    } else if (methodVal !== undefined && methodVal !== WEBVH_METHOD_V1) {
      return err({
        code: "UNSUPPORTED_METHOD",
        category: "integrity",
        message: `unsupported did:webvh method '${JSON.stringify(methodVal)}' on entry ${expectedNum}`,
      });
    }

    // 2. Validate `versionId` numbering and single-dash format.
    const dashIdx = versionId.indexOf("-");
    if (dashIdx <= 0 || versionId.indexOf("-", dashIdx + 1) >= 0) {
      return err({
        code: "INVALID_VERSION_ID",
        category: "integrity",
        message: `malformed versionId '${versionId}' on entry ${expectedNum}`,
      });
    }
    const numStr = versionId.slice(0, dashIdx);
    const entryHash = versionId.slice(dashIdx + 1);
    if (!/^[1-9]\d*$/.test(numStr) || Number(numStr) !== expectedNum) {
      return err({
        code: "INVALID_VERSION_ID",
        category: "integrity",
        message: `versionId sequence mismatch: expected ${expectedNum}, got '${numStr}'`,
      });
    }
    const validEntryHash = validateSha256MultihashB58(entryHash);
    if (!validEntryHash.ok) {
      return err({
        code: "ENTRY_HASH_MISMATCH",
        category: "integrity",
        message: `entry ${expectedNum} versionId hash is not a valid sha2-256 multihash`,
      });
    }

    // 3. Validate `versionTime` (UTC ISO-8601, strictly increasing, <= now + 300s).
    const tsRes = parseUtcIso8601(versionTime);
    if (!tsRes.ok) {
      return tsRes;
    }
    const ts = tsRes.value;
    if (ts > nowUnixSecs + MAX_FUTURE_SKEW_SECS) {
      return err({
        code: "INVALID_VERSION_TIME",
        category: "integrity",
        message: `entry ${expectedNum} versionTime exceeds +${MAX_FUTURE_SKEW_SECS}s skew`,
      });
    }
    const prevVersion = versions[versions.length - 1];
    if (prevVersion !== undefined && ts <= prevVersion.versionTimeUnix) {
      return err({
        code: "INVALID_VERSION_TIME",
        category: "integrity",
        message: `entry ${expectedNum} versionTime must be strictly greater than previous entry`,
      });
    }

    // 4. Verify SCID on entry 1 and SCID immutability on every entry.
    const stateId = stateVal["id"];
    if (typeof stateId !== "string") {
      return err({
        code: "INVALID_DID_DOCUMENT",
        category: "integrity",
        message: `entry ${expectedNum} state missing 'id'`,
      });
    }
    const parsedStateDid = parseWebvhDid(stateId);
    if (
      !parsedStateDid.ok ||
      !constantTimeStringEqual(parsedStateDid.value.scid, parsedTarget.value.scid)
    ) {
      return err({
        code: "SCID_MISMATCH",
        category: "integrity",
        message: `entry ${expectedNum} state.id SCID mismatch`,
      });
    }
    if (prevVersion !== undefined) {
      const prevId = prevVersion.state["id"];
      if (prevId !== stateId && !portable) {
        return err({
          code: "INVALID_DID",
          category: "integrity",
          message: `entry ${expectedNum} changed DID while portable=false`,
        });
      }
    }
    if (stateId === targetDid) {
      didMatchCount += 1;
    }

    const docWithoutProof: Record<string, JsonValue> = {};
    for (const k of Object.keys(rawObj)) {
      if (k !== "proof") {
        const v = rawObj[k];
        if (v !== undefined) {
          docWithoutProof[k] = v;
        }
      }
    }

    if (idx === 0) {
      const prelim: Record<string, JsonValue> = {
        ...docWithoutProof,
        versionId: SCID_PLACEHOLDER,
      };
      const replaced = replaceJsonStrings(prelim, parsedTarget.value.scid, SCID_PLACEHOLDER);
      const computedScid = await computeJcsEntryHash(replaced);
      if (!constantTimeStringEqual(computedScid, parsedTarget.value.scid)) {
        return err({
          code: "SCID_MISMATCH",
          category: "integrity",
          message: `SCID verification failed: computed '${computedScid}', expected '${parsedTarget.value.scid}'`,
        });
      }
    }

    // 5. Verify `entryHash` chain linkage.
    const prevVid = prevVersion === undefined ? parsedTarget.value.scid : prevVersion.versionId;
    const entryForHash: JsonObject = {
      ...docWithoutProof,
      versionId: prevVid,
    };
    const computedHash = await computeJcsEntryHash(entryForHash);
    if (!constantTimeStringEqual(computedHash, entryHash)) {
      return err({
        code: "ENTRY_HASH_MISMATCH",
        category: "integrity",
        message: `entry ${expectedNum} entryHash mismatch: computed '${computedHash}', expected '${entryHash}'`,
      });
    }

    // 6. Mandatory single-use pre-rotation (`updateKeys` & `nextKeyHashes`).
    const isDeactivating = paramsVal["deactivated"] === true;
    const entryUpdateKeys = parseStringArray(paramsVal["updateKeys"]);
    if (entryUpdateKeys === undefined || entryUpdateKeys.length === 0) {
      return err({
        code: "MISSING_UPDATE_KEYS",
        category: "integrity",
        message: `entry ${expectedNum} missing or empty parameters.updateKeys`,
      });
    }

    const seenEntryKeys = new Set<string>();
    for (const mk of entryUpdateKeys) {
      if (seenEntryKeys.has(mk)) {
        return err({
          code: "REUSED_UPDATE_KEY",
          category: "integrity",
          message: `entry ${expectedNum} contains duplicate updateKey '${mk}'`,
        });
      }
      seenEntryKeys.add(mk);
      if (usedUpdateKeys.has(mk)) {
        return err({
          code: "REUSED_UPDATE_KEY",
          category: "integrity",
          message: `entry ${expectedNum} reuses previously revealed single-use updateKey '${mk}'`,
        });
      }
    }

    let nextHashes: string[];
    if (isDeactivating) {
      const maybeHashes = paramsVal["nextKeyHashes"];
      if (maybeHashes === undefined) {
        nextHashes = [];
      } else {
        const parsedHashes = parseStringArray(maybeHashes);
        if (parsedHashes === undefined) {
          return err({
            code: "MISSING_NEXT_KEY_HASHES",
            category: "integrity",
            message: `entry ${expectedNum} has invalid nextKeyHashes`,
          });
        }
        nextHashes = parsedHashes;
      }
    } else {
      const parsedHashes = parseStringArray(paramsVal["nextKeyHashes"]);
      if (parsedHashes === undefined || parsedHashes.length === 0) {
        return err({
          code: "MISSING_NEXT_KEY_HASHES",
          category: "integrity",
          message: `entry ${expectedNum} missing or empty parameters.nextKeyHashes (mandatory pre-rotation)`,
        });
      }
      nextHashes = parsedHashes;
    }

    if (idx > 0) {
      for (const mk of entryUpdateKeys) {
        const h = await computeNextKeyHash(mk);
        if (!activeNextKeyHashes.includes(h)) {
          return err({
            code: "PREROTATION_MISMATCH",
            category: "integrity",
            message: `entry ${expectedNum} updateKey '${mk}' not committed in previous nextKeyHashes`,
          });
        }
      }
    }

    for (const mk of entryUpdateKeys) {
      usedUpdateKeys.add(mk);
    }

    // 7. Verify `eddsa-jcs-2022` Data Integrity proof by an authorized update key.
    if (proofVal.length === 0) {
      return err({
        code: "INVALID_PROOF",
        category: "integrity",
        message: `entry ${expectedNum} missing Data Integrity proof`,
      });
    }
    let authorizedSigOk = false;
    for (const pv of proofVal) {
      const signerRes = await verifyEddsaJcs2022Proof(docWithoutProof, pv);
      if (!signerRes.ok) {
        return signerRes;
      }
      if (entryUpdateKeys.includes(signerRes.value)) {
        authorizedSigOk = true;
      }
    }
    if (!authorizedSigOk) {
      return err({
        code: "SIGNATURE_INVALID",
        category: "integrity",
        message: `entry ${expectedNum} proof not signed by an authorized updateKey`,
      });
    }

    // 7b. Fail closed on active `parameters.witness` (P2-3) until full did-witness.json
    //     threshold verification is implemented. Empty `{}` disables witnesses per did:webvh v1.0.
    const witnessParam = paramsVal["witness"];
    if (witnessParam !== undefined) {
      if (!isJsonObject(witnessParam)) {
        return err(
          webvhIntegrityErr(
            "UNSUPPORTED_WITNESS",
            `entry ${expectedNum} has non-object parameters.witness (fail-closed)`,
          ),
        );
      }
      const witnessKeys = Object.keys(witnessParam);
      if (witnessKeys.length > 0) {
        const threshold = witnessParam["threshold"];
        const witnesses = witnessParam["witnesses"];
        const hasActiveThreshold = typeof threshold === "number" && threshold > 0;
        const hasWitnessList =
          witnesses !== undefined && isJsonArray(witnesses) && witnesses.length > 0;
        const hasMalformedShape =
          (threshold !== undefined && (typeof threshold !== "number" || threshold < 0)) ||
          (witnesses !== undefined && !isJsonArray(witnesses)) ||
          witnessKeys.some((k) => k !== "threshold" && k !== "witnesses");
        if (hasActiveThreshold || hasWitnessList || hasMalformedShape) {
          return err(
            webvhIntegrityErr(
              "UNSUPPORTED_WITNESS",
              `entry ${expectedNum} declares active or malformed parameters.witness (fail-closed until did-witness.json verification is implemented)`,
            ),
          );
        }
      }
    }

    // 8. Validate assertionMethod fail-closed.
    const keysRes = extractAssertionMlDsa65Keys(stateVal);
    if (!keysRes.ok) {
      return keysRes;
    }

    if (isDeactivating) {
      deactivated = true;
    }
    activeNextKeyHashes = nextHashes;

    versions.push({
      versionNum: expectedNum,
      versionId,
      versionTime,
      versionTimeUnix: ts,
      state: stateVal,
      activeUpdateKeys: entryUpdateKeys,
      nextKeyHashes: nextHashes,
    });
  }

  if (didMatchCount === 0) {
    return err({
      code: "INVALID_DID",
      category: "integrity",
      message: `no entry in did.jsonl matched target DID '${targetDid}'`,
    });
  }

  const latest = versions[versions.length - 1];
  if (latest === undefined) {
    return err({ code: "EMPTY_LOG", category: "integrity", message: "no verified versions" });
  }

  let currentMlDsa65Keys: Uint8Array[] = [];
  if (!deactivated) {
    const latestKeys = extractAssertionMlDsa65Keys(latest.state);
    if (!latestKeys.ok) {
      return latestKeys;
    }
    currentMlDsa65Keys = latestKeys.value;
  }

  return ok({
    did: targetDid,
    scid: parsedTarget.value.scid,
    latestVersionId: latest.versionId,
    versions,
    deactivated,
    portable,
    currentMlDsa65Keys,
  });
}

// ---------------------------------------------------------------------------
// Resolver interface + versionId cache
// ---------------------------------------------------------------------------

export interface DidLogFetcher {
  fetchDidJsonl(did: string): Promise<Result<string, WebvhError>>;
}

export interface DidResolver {
  resolve(did: string, nowUnixSecs: number): Promise<Result<VerifiedDidLog, WebvhError>>;
}

interface CacheEntry {
  readonly verified: VerifiedDidLog;
  readonly cachedAtSecs: number;
  readonly versionId: string;
}

/**
 * Bounded LRU/FIFO caching `did:webvh` v1.0 resolver keyed by `(did, versionId)`
 * with bounded TTL and maximum entry cap (prevents unbounded isolate memory growth).
 */
export const DEFAULT_DID_CACHE_MAX_ENTRIES = 256;

export class CachingDidWebvhResolver implements DidResolver {
  private readonly fetcher: DidLogFetcher;
  private readonly ttlSecs: number;
  private readonly maxEntries: number;
  private readonly byDid = new Map<string, CacheEntry>();
  private readonly byVersionId = new Map<string, VerifiedDidLog>();

  public constructor(
    fetcher: DidLogFetcher,
    ttlSecs = 300,
    maxEntries = DEFAULT_DID_CACHE_MAX_ENTRIES,
  ) {
    this.fetcher = fetcher;
    this.ttlSecs = ttlSecs;
    this.maxEntries = Math.max(1, Math.floor(maxEntries));
  }

  public getCachedByVersionId(did: string, versionId: string): VerifiedDidLog | undefined {
    const key = `${did}@${versionId}`;
    const hit = this.byVersionId.get(key);
    if (hit !== undefined) {
      // Refresh recency order on hit (LRU)
      this.byVersionId.delete(key);
      this.byVersionId.set(key, hit);
    }
    return hit;
  }

  public get cacheSize(): number {
    return this.byDid.size;
  }

  public get versionCacheSize(): number {
    return this.byVersionId.size;
  }

  private setBounded<V>(map: Map<string, V>, key: string, value: V): void {
    if (map.has(key)) {
      map.delete(key);
    } else if (map.size >= this.maxEntries) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) {
        map.delete(oldestKey);
      }
    }
    map.set(key, value);
  }

  public async resolve(
    did: string,
    nowUnixSecs: number,
  ): Promise<Result<VerifiedDidLog, WebvhError>> {
    const cached = this.byDid.get(did);
    if (cached !== undefined && nowUnixSecs - cached.cachedAtSecs <= this.ttlSecs) {
      // Refresh recency order on hit (LRU)
      this.byDid.delete(did);
      this.byDid.set(did, cached);
      return ok(cached.verified);
    }

    const fetched = await this.fetcher.fetchDidJsonl(did);
    if (!fetched.ok) {
      return fetched;
    }
    const verified = await verifyDidWebvhLog(did, fetched.value, nowUnixSecs);
    if (!verified.ok) {
      return verified;
    }
    this.setBounded(this.byDid, did, {
      verified: verified.value,
      cachedAtSecs: nowUnixSecs,
      versionId: verified.value.latestVersionId,
    });
    this.setBounded(
      this.byVersionId,
      `${did}@${verified.value.latestVersionId}`,
      verified.value,
    );
    return verified;
  }
}

// ---------------------------------------------------------------------------
// Test/fixture builder helpers using WebCrypto Ed25519 (Q5(ii))
// ---------------------------------------------------------------------------

export interface GeneratedUpdateKey {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly rawPublicKey: Uint8Array;
  readonly multikey: string;
}

export async function generateWebvhUpdateKey(): Promise<Result<GeneratedUpdateKey, WebvhError>> {
  try {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    if (!("publicKey" in kp) || !("privateKey" in kp)) {
      return err({ code: "INVALID_PROOF", category: "integrity", message: "Ed25519 generateKey did not return keypair" });
    }
    const rawBuf = await crypto.subtle.exportKey("raw", kp.publicKey);
    if (!(rawBuf instanceof ArrayBuffer)) {
      return err({ code: "INVALID_PROOF", category: "integrity", message: "Ed25519 exportKey('raw') failed" });
    }
    const rawPublicKey = new Uint8Array(rawBuf);
    const mk = encodeEd25519Multikey(rawPublicKey);
    if (!mk.ok) {
      return err({ code: "INVALID_PROOF", category: "integrity", message: mk.error.message });
    }
    return ok({
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      rawPublicKey,
      multikey: mk.value,
    });
  } catch (caught: unknown) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return err({ code: "INVALID_PROOF", category: "integrity", message: `Ed25519 keygen error: ${detail}` });
  }
}

export async function signEddsaJcs2022Proof(
  updateKey: GeneratedUpdateKey,
  docWithoutProof: JsonObject,
  createdIso: string,
): Promise<JsonObject> {
  const vm = `did:key:${updateKey.multikey}#${updateKey.multikey}`;
  const opts: JsonObject = {
    type: DI_PROOF_TYPE,
    cryptosuite: DI_CRYPTOSUITE_EDDSA_JCS_2022,
    verificationMethod: vm,
    created: createdIso,
    proofPurpose: DI_PROOF_PURPOSE_ASSERTION,
  };
  const hashData = await eddsaJcs2022HashData(docWithoutProof, opts);
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    updateKey.privateKey,
    toOwnedBuffer(hashData),
  );
  const proofValue = `z${base58Encode(new Uint8Array(sigBuf))}`;
  return { ...opts, proofValue };
}
