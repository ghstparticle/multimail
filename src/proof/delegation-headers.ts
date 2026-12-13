/**
 * Email wire-header codec and canonical `email:send` action-digest builder for
 * `layr0-delegation-v1` (`X-MM-Delegation` / `X-MM-Delegation-1..n`) and
 * `layr0-approval-v1` (`X-MM-Approval` / `X-MM-Approval-1..n`).
 *
 * Security & wire-budget invariants:
 * - Zero double-base64url bloat: encodes each record as compact deterministic CBOR
 *   `[unsignedJcsText: tstr, sigRawBytes: bstr(3309), kidBytes?: bstr(34)]`, saving
 *   ~1,530 B per ML-DSA-65 signature so a 1-hop `owner_delegation` (~5.2 KB) fits
 *   alongside `X-MM-Proof` v4 (`pk=0`, ~10.4 KB) inside Cloudflare's hard 16,384 B
 *   custom header cap (~15.7 KB total). A fourth signature (attached `X-MM-Approval`
 *   or a 2-hop chain) can never fit: 4 x 4,412 base64url chars = 17,648 B.
 * - Strict RFC 5322 §2.1.1 unfolded line length cap: chunk value width is capped at
 *   950 chars so every emitted physical line `Name: Value` is strictly `<= 980` chars
 *   (`<= 998` octets without folding).
 * - Fail-closed reassembly: constant-time `SHA-256(rawBundle) == manifest.h` check
 *   BEFORE any CBOR or JSON decode; rejects duplicate manifests, missing/duplicate/extra
 *   chunks, unknown/duplicate manifest keys, per-header values `> 2,048 B`, duplicate
 *   JSON keys, `"__proto__"` keys, unknown fields, and `> 16` parent candidates.
 */

import { parseAddrSpec, parseHex32, type AddrSpec, type Hex32 } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  asciiLowerCase,
  base58Decode,
  base58Encode,
  base64UrlDecodeNoPad,
  base64UrlEncodeNoPad,
  constantTimeEqual,
  sha256,
  utf8ByteLength,
} from "./bytes.ts";
import { compareUtf8Lex } from "./canon.ts";
import {
  cborArray,
  cborBytes,
  cborText,
  decodeCbor,
  encodeCbor,
  type CborValue,
} from "./cbor.ts";
import {
  canonicalizeApprovalPayloadV1,
  canonicalizeDelegationPayloadV1,
  computeActionDigestV1,
  MAX_PARENT_CANDIDATES_V1,
  MAX_RECORD_JSON_BYTES_V1,
  MLDSA65_ALG_V1,
  validateApprovalV1,
  validateDelegationV1,
  type ApprovalRecordV1,
  type DelegationRecordV1,
} from "./delegation-v1.ts";
import { validateKidBytes } from "./kid.ts";
import { MLDSA65_SIG_BYTES } from "./mldsa.ts";
import {
  CF_MAX_HEADER_VALUE_BYTES,
  measureCustomHeadersBytes,
  type OrderedHeader,
} from "./mm-proof.ts";
import { parseJsonNoDuplicateKeys } from "./webvh.ts";

export const EMAIL_SEND_ACTION_KIND_V1 = "email:send" as const;
export const EMAIL_SEND_ACTION_SCHEMA_V1 = "email-send-action-v1" as const;

export const OWNER_DELEGATION_HEADER_NAME = "X-MM-Delegation" as const;
export const OWNER_APPROVAL_HEADER_NAME = "X-MM-Approval" as const;
export const OWNER_HEADER_VERSION_V1 = 1 as const;

/**
 * Outbound per-chunk base64url width emitted by `encodeOwnerDelegationHeadersV1`
 * and `encodeOwnerApprovalHeadersV1`.
 * `len("X-MM-Delegation-32: ") + 950 = 970 <= 980 <= 998` octets (RFC 5322 §2.1.1).
 */
export const OWNER_HEADER_ENCODE_CHUNK_CHARS = 950;
export const MAX_OWNER_HEADER_LINE_CHARS = 980;
export const MAX_OWNER_DELEGATION_CHUNKS = 32;
export const MAX_OWNER_DELEGATION_RAW_BYTES = 24_576;
export const MAX_OWNER_APPROVAL_CHUNKS = 12;
export const MAX_OWNER_APPROVAL_RAW_BYTES = 8_192;

export type OwnerHeaderErrorCode =
  | "MISSING_MANIFEST"
  | "DUPLICATE_MANIFEST"
  | "MALFORMED_MANIFEST"
  | "UNSUPPORTED_VERSION"
  | "MISSING_CHUNK"
  | "DUPLICATE_CHUNK"
  | "EXTRA_CHUNK"
  | "CHUNK_TOO_LARGE"
  | "INVALID_BASE64"
  | "BUNDLE_HASH_MISMATCH"
  | "MALFORMED_BUNDLE"
  | "TOO_MANY_PARENT_PROOFS"
  | "INVALID_RECORD";

export interface OwnerHeaderError {
  readonly code: OwnerHeaderErrorCode;
  readonly message: string;
}

export interface OwnerHeaderManifestV1 {
  readonly version: typeof OWNER_HEADER_VERSION_V1;
  readonly chunkCount: number;
  readonly bundleSha256: Uint8Array;
}

export interface EncodedOwnerHeaders {
  readonly headers: readonly OrderedHeader[];
  readonly rawBundleBytes: number;
  readonly headerBytes: number;
}

export interface DecodedOwnerDelegationBundle {
  readonly leaf: DelegationRecordV1;
  readonly parents: readonly DelegationRecordV1[];
  readonly rawBundleBytes: number;
  readonly headerBytes: number;
}

export interface DecodedOwnerApprovalBundle {
  readonly approval: ApprovalRecordV1;
  readonly rawBundleBytes: number;
  readonly headerBytes: number;
}

export interface EmailSendActionDigestInput {
  readonly from: AddrSpec | string;
  readonly to: readonly (AddrSpec | string)[];
  readonly cc: readonly (AddrSpec | string)[];
  readonly subject: string;
  readonly bodySha256Hex: Hex32 | string;
}

/**
 * Compute the canonical `layr0-approval-v1` `action_digest` for `action_kind = "email:send"`.
 *
 * Canonical JCS payload:
 * ```json
 * {
 *   "body_sha256": "<64-hex lowercase mm-body-v1>",
 *   "cc": ["<sorted lowercase addr-specs>"],
 *   "from": "<lowercase addr-spec>",
 *   "subject": "<RFC 2047 decoded subject>",
 *   "to": ["<sorted lowercase addr-specs>"],
 *   "v": "email-send-action-v1"
 * }
 * ```
 *
 * Identically reproducible by offline owner signers, outbound `mmv2-core`, and
 * inbound `mmv2-ingress` without depending on server-generated `X-MM-Msg-Id` or `iat`.
 */
export async function computeEmailSendActionDigestV1(
  input: EmailSendActionDigestInput,
): Promise<Result<Hex32, OwnerHeaderError>> {
  const fromRes = parseAddrSpec(input.from);
  if (!fromRes.ok) {
    return err({
      code: "INVALID_RECORD",
      message: `invalid email:send action 'from': ${fromRes.error.message}`,
    });
  }

  const normalizedTo: string[] = [];
  for (const addr of input.to) {
    const parsed = parseAddrSpec(addr);
    if (!parsed.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `invalid email:send action 'to': ${parsed.error.message}`,
      });
    }
    normalizedTo.push(parsed.value);
  }
  normalizedTo.sort(compareUtf8Lex);

  const normalizedCc: string[] = [];
  for (const addr of input.cc) {
    const parsed = parseAddrSpec(addr);
    if (!parsed.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `invalid email:send action 'cc': ${parsed.error.message}`,
      });
    }
    normalizedCc.push(parsed.value);
  }
  normalizedCc.sort(compareUtf8Lex);

  const bodyHexRes = parseHex32(input.bodySha256Hex);
  if (!bodyHexRes.ok) {
    return err({
      code: "INVALID_RECORD",
      message: `invalid email:send action 'body_sha256': ${bodyHexRes.error.message}`,
    });
  }

  const digestHex = await computeActionDigestV1({
    v: EMAIL_SEND_ACTION_SCHEMA_V1,
    from: fromRes.value,
    to: normalizedTo,
    cc: normalizedCc,
    subject: input.subject,
    body_sha256: bodyHexRes.value,
  });

  const branded = parseHex32(digestHex);
  if (!branded.ok) {
    return err({
      code: "INVALID_RECORD",
      message: "failed to brand computed email:send action_digest",
    });
  }
  return ok(branded.value);
}

// ---------------------------------------------------------------------------
// Header Presence Detection
// ---------------------------------------------------------------------------

export function hasAnyOwnerDelegationHeader(headers: readonly OrderedHeader[]): boolean {
  for (const h of headers) {
    const lower = asciiLowerCase(h.name);
    if (lower === "x-mm-delegation" || lower.startsWith("x-mm-delegation-")) {
      return true;
    }
  }
  return false;
}

export function hasAnyOwnerApprovalHeader(headers: readonly OrderedHeader[]): boolean {
  for (const h of headers) {
    const lower = asciiLowerCase(h.name);
    if (lower === "x-mm-approval" || lower.startsWith("x-mm-approval-")) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Compact CBOR Record Codec: `[unsignedJcsText, sigRawBytes(3309), kidBytes?(34)]`
// ---------------------------------------------------------------------------

function encodeCompactRecordCbor(
  unsignedJcsText: string,
  sigValueB64: string,
  sigKidB58: string | undefined,
  label: string,
): Result<CborValue, OwnerHeaderError> {
  const sigBytesRes = base64UrlDecodeNoPad(sigValueB64);
  if (!sigBytesRes.ok || sigBytesRes.value.byteLength !== MLDSA65_SIG_BYTES) {
    return err({
      code: "INVALID_RECORD",
      message: `${label} sig.value must decode to ${MLDSA65_SIG_BYTES} raw ML-DSA-65 bytes`,
    });
  }

  const elems: CborValue[] = [cborText(unsignedJcsText), cborBytes(sigBytesRes.value)];
  if (sigKidB58 !== undefined) {
    const kidDecoded = base58Decode(sigKidB58);
    if (!kidDecoded.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `${label} sig.kid invalid base58btc: ${kidDecoded.error}`,
      });
    }
    const validKid = validateKidBytes(kidDecoded.value);
    if (!validKid.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `${label} sig.kid invalid sha2-256 multihash: ${validKid.error.message}`,
      });
    }
    elems.push(cborBytes(validKid.value));
  }

  return ok(cborArray(elems));
}

function decodeCompactRecordToPlainObject(
  node: CborValue,
  label: string,
): Result<Record<string, unknown>, OwnerHeaderError> {
  if (node.kind !== "array" || (node.value.length !== 2 && node.value.length !== 3)) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `${label} compact CBOR entry must be a 2- or 3-element array`,
    });
  }
  const unsignedItem = node.value[0];
  const sigItem = node.value[1];
  const kidItem = node.value[2];

  if (unsignedItem === undefined || unsignedItem.kind !== "text") {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `${label} element 0 must be UTF-8 JCS text`,
    });
  }
  if (utf8ByteLength(unsignedItem.value) > MAX_RECORD_JSON_BYTES_V1) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `${label} unsigned payload exceeds ${MAX_RECORD_JSON_BYTES_V1} bytes`,
    });
  }
  if (sigItem === undefined || sigItem.kind !== "bytes" || sigItem.value.byteLength !== MLDSA65_SIG_BYTES) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `${label} element 1 must be ${MLDSA65_SIG_BYTES}-byte raw ML-DSA-65 signature`,
    });
  }

  let kidB58: string | undefined;
  if (kidItem !== undefined) {
    if (kidItem.kind !== "bytes") {
      return err({
        code: "MALFORMED_BUNDLE",
        message: `${label} element 2 must be 34-byte sha2-256 multihash kid`,
      });
    }
    const validKid = validateKidBytes(kidItem.value);
    if (!validKid.ok) {
      return err({
        code: "MALFORMED_BUNDLE",
        message: `${label} invalid kid bytes: ${validKid.error.message}`,
      });
    }
    kidB58 = base58Encode(validKid.value);
  }

  const parsedUnsigned = parseJsonNoDuplicateKeys(unsignedItem.value);
  if (!parsedUnsigned.ok) {
    return err({
      code: "INVALID_RECORD",
      message: `${label} unsigned JSON invalid: ${parsedUnsigned.error.message}`,
    });
  }
  const rawVal = parsedUnsigned.value;
  if (rawVal === null || typeof rawVal !== "object" || Array.isArray(rawVal)) {
    return err({
      code: "INVALID_RECORD",
      message: `${label} unsigned payload must be a JSON object`,
    });
  }
  if (Object.hasOwn(rawVal, "sig")) {
    return err({
      code: "INVALID_RECORD",
      message: `${label} unsigned payload must not contain embedded 'sig' field`,
    });
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rawVal)) {
    Object.defineProperty(out, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  out["sig"] =
    kidB58 !== undefined
      ? { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigItem.value), kid: kidB58 }
      : { alg: MLDSA65_ALG_V1, value: base64UrlEncodeNoPad(sigItem.value) };

  return ok(out);
}

// ---------------------------------------------------------------------------
// Generic Chunked Manifest Codec (shared by X-MM-Delegation & X-MM-Approval)
// ---------------------------------------------------------------------------

function serializeOwnerManifestV1(manifest: OwnerHeaderManifestV1): string {
  return `v=${manifest.version}; n=${manifest.chunkCount}; h=${base64UrlEncodeNoPad(manifest.bundleSha256)}`;
}

function parseOwnerManifestV1(
  raw: string,
  maxChunks: number,
  headerName: string,
): Result<OwnerHeaderManifestV1, OwnerHeaderError> {
  let version: number | undefined;
  let chunkCount: number | undefined;
  let bundleSha256: Uint8Array | undefined;
  const seenKeys = new Set<string>();

  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      return err({
        code: "MALFORMED_MANIFEST",
        message: `${headerName} malformed manifest pair '${trimmed}'`,
      });
    }
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (seenKeys.has(k)) {
      return err({
        code: "MALFORMED_MANIFEST",
        message: `${headerName} duplicate manifest key '${k}'`,
      });
    }
    seenKeys.add(k);

    switch (k) {
      case "v": {
        if (!/^\d+$/.test(v)) {
          return err({
            code: "MALFORMED_MANIFEST",
            message: `${headerName} invalid version '${v}'`,
          });
        }
        version = Number(v);
        break;
      }
      case "n": {
        if (!/^[1-9]\d*$/.test(v)) {
          return err({
            code: "MALFORMED_MANIFEST",
            message: `${headerName} invalid chunk count '${v}'`,
          });
        }
        chunkCount = Number(v);
        break;
      }
      case "h": {
        const decoded = base64UrlDecodeNoPad(v);
        if (!decoded.ok || decoded.value.byteLength !== 32) {
          return err({
            code: "MALFORMED_MANIFEST",
            message: `${headerName} manifest h must be base64url encoding of 32 bytes`,
          });
        }
        bundleSha256 = decoded.value;
        break;
      }
      default:
        return err({
          code: "MALFORMED_MANIFEST",
          message: `${headerName} unknown manifest key '${k}'`,
        });
    }
  }

  if (version === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: `${headerName} manifest missing v` });
  }
  if (version !== OWNER_HEADER_VERSION_V1) {
    return err({
      code: "UNSUPPORTED_VERSION",
      message: `${headerName} unsupported version ${version} (expected v=1)`,
    });
  }
  if (chunkCount === undefined || chunkCount < 1 || chunkCount > maxChunks) {
    return err({
      code: "MALFORMED_MANIFEST",
      message: `${headerName} chunk count n=${String(chunkCount)} out of bounds 1..${maxChunks}`,
    });
  }
  if (bundleSha256 === undefined) {
    return err({ code: "MALFORMED_MANIFEST", message: `${headerName} manifest missing h` });
  }

  return ok({
    version: OWNER_HEADER_VERSION_V1,
    chunkCount,
    bundleSha256,
  });
}

async function encodeChunkedOwnerHeaders(
  headerName: string,
  rawBundle: Uint8Array,
  maxRawBytes: number,
  maxChunks: number,
): Promise<Result<EncodedOwnerHeaders, OwnerHeaderError>> {
  if (rawBundle.byteLength === 0 || rawBundle.byteLength > maxRawBytes) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `${headerName} bundle length ${rawBundle.byteLength} out of bounds 1..${maxRawBytes}`,
    });
  }

  const bundleSha256 = await sha256(rawBundle);
  const b64 = base64UrlEncodeNoPad(rawBundle);

  const chunks: string[] = [];
  for (let offset = 0; offset < b64.length; offset += OWNER_HEADER_ENCODE_CHUNK_CHARS) {
    chunks.push(b64.slice(offset, offset + OWNER_HEADER_ENCODE_CHUNK_CHARS));
  }
  if (chunks.length === 0 || chunks.length > maxChunks) {
    return err({
      code: "CHUNK_TOO_LARGE",
      message: `${headerName} chunk count ${chunks.length} exceeds limit ${maxChunks}`,
    });
  }

  const manifestVal = serializeOwnerManifestV1({
    version: OWNER_HEADER_VERSION_V1,
    chunkCount: chunks.length,
    bundleSha256,
  });
  const headers: OrderedHeader[] = [{ name: headerName, value: manifestVal }];
  for (let i = 0; i < chunks.length; i += 1) {
    const chunk = chunks[i];
    if (chunk !== undefined) {
      headers.push({ name: `${headerName}-${i + 1}`, value: chunk });
    }
  }

  // Enforce strict physical line length <= 980 octets (keeping <= 998 B RFC 5322 cap without folding)
  // and Cloudflare per-header value cap <= 2,048 B (P3-4: byte-exact UTF-8 measurement).
  for (const h of headers) {
    const valueBytes = utf8ByteLength(h.value);
    if (valueBytes > CF_MAX_HEADER_VALUE_BYTES) {
      return err({
        code: "CHUNK_TOO_LARGE",
        message: `header '${h.name}' value length ${valueBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} B cap`,
      });
    }
    const physicalLineBytes = utf8ByteLength(h.name) + 2 + valueBytes;
    if (physicalLineBytes > MAX_OWNER_HEADER_LINE_CHARS) {
      return err({
        code: "CHUNK_TOO_LARGE",
        message: `header '${h.name}' physical line length ${physicalLineBytes} octets exceeds ${MAX_OWNER_HEADER_LINE_CHARS} octets`,
      });
    }
  }

  return ok({
    headers: Object.freeze(headers),
    rawBundleBytes: rawBundle.byteLength,
    headerBytes: measureCustomHeadersBytes(headers),
  });
}

async function reassembleChunkedOwnerHeaders(
  rawHeaders: readonly OrderedHeader[],
  headerName: string,
  maxRawBytes: number,
  maxChunks: number,
): Promise<Result<{ readonly rawBundle: Uint8Array; readonly headerBytes: number }, OwnerHeaderError>> {
  const lowerManifestName = asciiLowerCase(headerName);
  const lowerChunkPrefix = `${lowerManifestName}-`;

  let manifestRaw: string | undefined;
  const chunksByIndex = new Map<number, string>();
  const matchedHeaders: OrderedHeader[] = [];

  for (const h of rawHeaders) {
    const lowerName = asciiLowerCase(h.name);
    if (lowerName === lowerManifestName) {
      if (manifestRaw !== undefined) {
        return err({
          code: "DUPLICATE_MANIFEST",
          message: `duplicate ${headerName} manifest header`,
        });
      }
      const valueBytes = utf8ByteLength(h.value);
      if (valueBytes > CF_MAX_HEADER_VALUE_BYTES) {
        return err({
          code: "CHUNK_TOO_LARGE",
          message: `header '${h.name}' UTF-8 length ${valueBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} B`,
        });
      }
      manifestRaw = h.value;
      matchedHeaders.push(h);
    } else if (lowerName.startsWith(lowerChunkPrefix)) {
      const valueBytes = utf8ByteLength(h.value);
      if (valueBytes > CF_MAX_HEADER_VALUE_BYTES) {
        return err({
          code: "CHUNK_TOO_LARGE",
          message: `header '${h.name}' UTF-8 length ${valueBytes} exceeds ${CF_MAX_HEADER_VALUE_BYTES} B`,
        });
      }
      const suffix = h.name.slice(lowerChunkPrefix.length);
      if (!/^[1-9]\d*$/.test(suffix)) {
        return err({
          code: "EXTRA_CHUNK",
          message: `invalid or zero/leading-zero chunk header '${h.name}'`,
        });
      }
      const idx = Number(suffix);
      if (chunksByIndex.has(idx)) {
        return err({
          code: "DUPLICATE_CHUNK",
          message: `duplicate chunk header ${headerName}-${idx}`,
        });
      }
      // Strict RFC 5322 §2.2.3 folding whitespace strip matching X-MM-Proof v4.
      const unfolded = h.value.replace(/\r\n(?=[ \t])/g, "").replace(/[ \t]/g, "");
      chunksByIndex.set(idx, unfolded);
      matchedHeaders.push(h);
    }
  }

  if (manifestRaw === undefined) {
    return err({
      code: "MISSING_MANIFEST",
      message: `missing ${headerName} manifest header`,
    });
  }

  const manifestRes = parseOwnerManifestV1(manifestRaw, maxChunks, headerName);
  if (!manifestRes.ok) {
    return manifestRes;
  }
  const manifest = manifestRes.value;

  for (const idx of chunksByIndex.keys()) {
    if (idx > manifest.chunkCount) {
      return err({
        code: "EXTRA_CHUNK",
        message: `unexpected chunk ${headerName}-${idx} (n=${manifest.chunkCount})`,
      });
    }
  }

  let b64Reassembled = "";
  for (let idx = 1; idx <= manifest.chunkCount; idx += 1) {
    const part = chunksByIndex.get(idx);
    if (part === undefined) {
      return err({
        code: "MISSING_CHUNK",
        message: `missing chunk ${headerName}-${idx}`,
      });
    }
    b64Reassembled += part;
  }

  const rawBundleRes = base64UrlDecodeNoPad(b64Reassembled);
  if (!rawBundleRes.ok) {
    return err({
      code: "INVALID_BASE64",
      message: `invalid base64url in reassembled ${headerName} bundle: ${rawBundleRes.error}`,
    });
  }
  const rawBundle = rawBundleRes.value;
  if (rawBundle.byteLength === 0 || rawBundle.byteLength > maxRawBytes) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `decoded ${headerName} bundle length ${rawBundle.byteLength} exceeds ${maxRawBytes}-byte limit`,
    });
  }

  // Constant-time SHA-256(bundle) == manifest.h BEFORE any CBOR decode!
  const actualHash = await sha256(rawBundle);
  if (!constantTimeEqual(actualHash, manifest.bundleSha256)) {
    return err({
      code: "BUNDLE_HASH_MISMATCH",
      message: `reassembled ${headerName} SHA-256 does not match manifest h=`,
    });
  }

  return ok({
    rawBundle,
    headerBytes: measureCustomHeadersBytes(matchedHeaders),
  });
}

// ---------------------------------------------------------------------------
// Public Encoders & Decoders for `X-MM-Delegation` and `X-MM-Approval`
// ---------------------------------------------------------------------------

/**
 * Encode a validated `layr0-delegation-v1` leaf + optional parent records (`<= 16`)
 * into `X-MM-Delegation` + `X-MM-Delegation-1..n` headers (`<= 980` chars per line).
 */
export async function encodeOwnerDelegationHeadersV1(
  leaf: DelegationRecordV1,
  parents: readonly DelegationRecordV1[] = [],
): Promise<Result<EncodedOwnerHeaders, OwnerHeaderError>> {
  if (parents.length > MAX_PARENT_CANDIDATES_V1) {
    return err({
      code: "TOO_MANY_PARENT_PROOFS",
      message: `owner delegation parents count (${parents.length}) exceeds max ${MAX_PARENT_CANDIDATES_V1}`,
    });
  }

  const leafChecked = validateDelegationV1(leaf);
  if (!leafChecked.ok) {
    return err({ code: "INVALID_RECORD", message: leafChecked.error.message });
  }
  const leafCborRes = encodeCompactRecordCbor(
    canonicalizeDelegationPayloadV1(leafChecked.value),
    leafChecked.value.sig.value,
    leafChecked.value.sig.kid,
    "delegation leaf",
  );
  if (!leafCborRes.ok) {
    return leafCborRes;
  }

  const bundleItems: CborValue[] = [leafCborRes.value];
  for (let i = 0; i < parents.length; i += 1) {
    const parent = parents[i];
    if (parent === undefined) {
      continue;
    }
    const parentChecked = validateDelegationV1(parent);
    if (!parentChecked.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `delegation parent[${i}] invalid: ${parentChecked.error.message}`,
      });
    }
    const parentCborRes = encodeCompactRecordCbor(
      canonicalizeDelegationPayloadV1(parentChecked.value),
      parentChecked.value.sig.value,
      parentChecked.value.sig.kid,
      `delegation parent[${i}]`,
    );
    if (!parentCborRes.ok) {
      return parentCborRes;
    }
    bundleItems.push(parentCborRes.value);
  }

  const rawBundle = encodeCbor(cborArray(bundleItems));
  return encodeChunkedOwnerHeaders(
    OWNER_DELEGATION_HEADER_NAME,
    rawBundle,
    MAX_OWNER_DELEGATION_RAW_BYTES,
    MAX_OWNER_DELEGATION_CHUNKS,
  );
}

/**
 * Reassemble, hash-verify, CBOR-decode, and schema-validate `X-MM-Delegation` +
 * `X-MM-Delegation-1..n` headers into `{ leaf, parents }`.
 */
export async function decodeOwnerDelegationHeadersV1(
  rawHeaders: readonly OrderedHeader[],
): Promise<Result<DecodedOwnerDelegationBundle, OwnerHeaderError>> {
  const reassembled = await reassembleChunkedOwnerHeaders(
    rawHeaders,
    OWNER_DELEGATION_HEADER_NAME,
    MAX_OWNER_DELEGATION_RAW_BYTES,
    MAX_OWNER_DELEGATION_CHUNKS,
  );
  if (!reassembled.ok) {
    return reassembled;
  }

  const decodedCbor = decodeCbor(reassembled.value.rawBundle, {
    maxBytes: MAX_OWNER_DELEGATION_RAW_BYTES,
    canonicalMapKeys: true,
  });
  if (!decodedCbor.ok) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `X-MM-Delegation CBOR decode failed: ${decodedCbor.error.message}`,
    });
  }
  if (decodedCbor.value.kind !== "array" || decodedCbor.value.value.length === 0) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: "X-MM-Delegation bundle must be a non-empty CBOR array [leaf, ...parents]",
    });
  }
  if (decodedCbor.value.value.length > 1 + MAX_PARENT_CANDIDATES_V1) {
    return err({
      code: "TOO_MANY_PARENT_PROOFS",
      message: `X-MM-Delegation bundle contains ${decodedCbor.value.value.length - 1} parents (max ${MAX_PARENT_CANDIDATES_V1})`,
    });
  }

  const leafNode = decodedCbor.value.value[0];
  if (leafNode === undefined) {
    return err({ code: "MALFORMED_BUNDLE", message: "missing delegation leaf entry" });
  }
  const leafObjRes = decodeCompactRecordToPlainObject(leafNode, "X-MM-Delegation leaf");
  if (!leafObjRes.ok) {
    return leafObjRes;
  }
  const leafValidated = validateDelegationV1(leafObjRes.value);
  if (!leafValidated.ok) {
    return err({
      code: "INVALID_RECORD",
      message: `X-MM-Delegation leaf validation failed: ${leafValidated.error.message}`,
    });
  }

  const parents: DelegationRecordV1[] = [];
  for (let i = 1; i < decodedCbor.value.value.length; i += 1) {
    const parentNode = decodedCbor.value.value[i];
    if (parentNode === undefined) {
      continue;
    }
    const parentObjRes = decodeCompactRecordToPlainObject(
      parentNode,
      `X-MM-Delegation parent[${i - 1}]`,
    );
    if (!parentObjRes.ok) {
      return parentObjRes;
    }
    const parentValidated = validateDelegationV1(parentObjRes.value);
    if (!parentValidated.ok) {
      return err({
        code: "INVALID_RECORD",
        message: `X-MM-Delegation parent[${i - 1}] validation failed: ${parentValidated.error.message}`,
      });
    }
    parents.push(parentValidated.value);
  }

  return ok({
    leaf: leafValidated.value,
    parents: Object.freeze(parents),
    rawBundleBytes: reassembled.value.rawBundle.byteLength,
    headerBytes: reassembled.value.headerBytes,
  });
}

/**
 * Encode a validated `layr0-approval-v1` record into `X-MM-Approval` +
 * `X-MM-Approval-1..n` headers (`<= 980` chars per physical line).
 */
export async function encodeOwnerApprovalHeadersV1(
  approval: ApprovalRecordV1,
): Promise<Result<EncodedOwnerHeaders, OwnerHeaderError>> {
  const checked = validateApprovalV1(approval);
  if (!checked.ok) {
    return err({ code: "INVALID_RECORD", message: checked.error.message });
  }
  const cborRes = encodeCompactRecordCbor(
    canonicalizeApprovalPayloadV1(checked.value),
    checked.value.sig.value,
    checked.value.sig.kid,
    "approval",
  );
  if (!cborRes.ok) {
    return cborRes;
  }

  const rawBundle = encodeCbor(cborRes.value);
  return encodeChunkedOwnerHeaders(
    OWNER_APPROVAL_HEADER_NAME,
    rawBundle,
    MAX_OWNER_APPROVAL_RAW_BYTES,
    MAX_OWNER_APPROVAL_CHUNKS,
  );
}

/**
 * Reassemble, hash-verify, CBOR-decode, and schema-validate `X-MM-Approval` +
 * `X-MM-Approval-1..n` headers into a `ApprovalRecordV1`.
 */
export async function decodeOwnerApprovalHeadersV1(
  rawHeaders: readonly OrderedHeader[],
): Promise<Result<DecodedOwnerApprovalBundle, OwnerHeaderError>> {
  const reassembled = await reassembleChunkedOwnerHeaders(
    rawHeaders,
    OWNER_APPROVAL_HEADER_NAME,
    MAX_OWNER_APPROVAL_RAW_BYTES,
    MAX_OWNER_APPROVAL_CHUNKS,
  );
  if (!reassembled.ok) {
    return reassembled;
  }

  const decodedCbor = decodeCbor(reassembled.value.rawBundle, {
    maxBytes: MAX_OWNER_APPROVAL_RAW_BYTES,
    canonicalMapKeys: true,
  });
  if (!decodedCbor.ok) {
    return err({
      code: "MALFORMED_BUNDLE",
      message: `X-MM-Approval CBOR decode failed: ${decodedCbor.error.message}`,
    });
  }

  const objRes = decodeCompactRecordToPlainObject(decodedCbor.value, "X-MM-Approval");
  if (!objRes.ok) {
    return objRes;
  }
  const validated = validateApprovalV1(objRes.value);
  if (!validated.ok) {
    return err({
      code: "INVALID_RECORD",
      message: `X-MM-Approval validation failed: ${validated.error.message}`,
    });
  }

  return ok({
    approval: validated.value,
    rawBundleBytes: reassembled.value.rawBundle.byteLength,
    headerBytes: reassembled.value.headerBytes,
  });
}
