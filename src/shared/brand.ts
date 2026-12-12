/**
 * Branded core types & refinement constructors.
 *
 * Only `src/shared/brand.ts` and `src/shared/sealer.ts` are permitted to perform
 * TypeScript `as` type assertions (enforced by ESLint `consistent-type-assertions`
 * with `linterOptions: { noInlineConfig: true }`).
 */

import { err, ok, type Result } from "./result.ts";

declare const BrandTag: unique symbol;

export type Brand<T, K extends string> = T & { readonly [BrandTag]: K };

export type AddrSpec = Brand<string, "AddrSpec">;
export type MailboxAddr = Brand<string, "MailboxAddr">;
export type Kid = Brand<string, "Kid">;
export type Hex32 = Brand<string, "Hex32">;
export type Ulid = Brand<string, "Ulid">;
export type SafeFilename = Brand<string, "SafeFilename">;
export type QuarantineKey = Brand<string, "QuarantineKey">;
export type RawKey = Brand<string, "RawKey">;
export type ForensicKey = Brand<string, "ForensicKey">;
export type IsoUtc = Brand<string, "IsoUtc">;

export type BrandError = {
  readonly code:
    | "INVALID_ADDR_SPEC"
    | "INVALID_MAILBOX_ADDR"
    | "INVALID_KID"
    | "INVALID_HEX32"
    | "INVALID_ULID"
    | "INVALID_SAFE_FILENAME"
    | "INVALID_QUARANTINE_KEY"
    | "INVALID_RAW_KEY"
    | "INVALID_ISO_UTC";
  readonly message: string;
};

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const CROCKFORD_BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HEX32_RE = /^[0-9a-f]{64}$/;
const ULID_RE = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const ADDR_LOCAL_ASCII_CHAR_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]$/;
const ADDR_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const BRAND_UTF8_ENCODER = new TextEncoder();

function isValidLocalPartSmtpUtf8(local: string): boolean {
  if (local.length === 0 || BRAND_UTF8_ENCODER.encode(local).byteLength > 64) {
    return false;
  }
  if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) {
    return false;
  }
  for (const ch of local) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) {
      return false;
    }
    if (cp <= 0x7f) {
      if (!ADDR_LOCAL_ASCII_CHAR_RE.test(ch)) {
        return false;
      }
    } else {
      // RFC 6531/6532 UTF8-non-ascii: reject surrogates, C1 controls (U+0080..U+009F), and Unicode whitespace.
      if ((cp >= 0x80 && cp <= 0x9f) || (cp >= 0xd800 && cp <= 0xdfff) || /\s/u.test(ch)) {
        return false;
      }
    }
  }
  return true;
}

function isValidNormalizedAddrSpec(normalized: string): boolean {
  if (normalized.length === 0 || BRAND_UTF8_ENCODER.encode(normalized).byteLength > 254) {
    return false;
  }
  if (/[\r\n\0,\s<>]/u.test(normalized)) {
    return false;
  }
  const at = normalized.indexOf("@");
  if (at <= 0 || at !== normalized.lastIndexOf("@")) {
    return false;
  }
  const local = normalized.slice(0, at);
  const domain = normalized.slice(at + 1);
  if (domain.length > 253) {
    return false;
  }
  return isValidLocalPartSmtpUtf8(local) && ADDR_DOMAIN_RE.test(domain);
}

function asciiLowerCaseBrand(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      out += String.fromCharCode(code + 0x20);
    } else {
      out += input[i] ?? "";
    }
  }
  return out;
}

function trimAsciiSpHtabBrand(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && (s.charCodeAt(start) === 0x20 || s.charCodeAt(start) === 0x09)) {
    start += 1;
  }
  while (end > start && (s.charCodeAt(end - 1) === 0x20 || s.charCodeAt(end - 1) === 0x09)) {
    end -= 1;
  }
  return s.slice(start, end);
}

/**
 * Parse and normalize an RFC 5322 addr-spec (`local@domain`).
 * Uses ASCII-only lowercasing and SP/HTAB trimming; rejects display names,
 * angle brackets, CR/LF/NUL, commas, non-ASCII characters, and malformed domains.
 */
export function parseAddrSpec(raw: string): Result<AddrSpec, BrandError> {
  if (/[\r\n\0]/.test(raw)) {
    return err({ code: "INVALID_ADDR_SPEC", message: "addr-spec contains CR/LF/NUL" });
  }
  const normalized = asciiLowerCaseBrand(trimAsciiSpHtabBrand(raw));
  if (!isValidNormalizedAddrSpec(normalized)) {
    return err({ code: "INVALID_ADDR_SPEC", message: `invalid addr-spec: ${raw}` });
  }
  return ok(normalized as AddrSpec);
}

/**
 * Parse a MultiMail mailbox address (strict normalized `AddrSpec`).
 */
export function parseMailboxAddr(raw: string): Result<MailboxAddr, BrandError> {
  const parsed = parseAddrSpec(raw);
  if (!parsed.ok) {
    return err({ code: "INVALID_MAILBOX_ADDR", message: parsed.error.message });
  }
  return ok(parsed.value as string as MailboxAddr);
}

/**
 * Validate a base58btc `sha2-256` multihash key identifier (`kid`, 34 decoded bytes
 * starting with `0x12 0x20`).
 */
export function parseKid(raw: string): Result<Kid, BrandError> {
  if (raw.length < 44 || raw.length > 48) {
    return err({ code: "INVALID_KID", message: "kid base58btc length out of bounds" });
  }
  const digits: number[] = [0];
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === undefined) {
      return err({ code: "INVALID_KID", message: "unexpected end of kid" });
    }
    const val = BASE58_ALPHABET.indexOf(ch);
    if (val < 0) {
      return err({ code: "INVALID_KID", message: `invalid base58btc character '${ch}'` });
    }
    let carry = val;
    for (let j = 0; j < digits.length; j += 1) {
      const cur = digits[j];
      if (cur === undefined) {
        return err({ code: "INVALID_KID", message: "internal base58 decode error" });
      }
      carry += cur * 58;
      digits[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      digits.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  while (leadingZeros < raw.length && raw[leadingZeros] === "1") {
    leadingZeros += 1;
  }
  // Drop trailing zero if digits was only [0] and there were no non-zero chars
  const decodedLen = leadingZeros + (digits.length === 1 && digits[0] === 0 ? 0 : digits.length);
  if (decodedLen !== 34) {
    return err({
      code: "INVALID_KID",
      message: `kid must decode to 34 bytes, got ${decodedLen}`,
    });
  }
  const decoded = new Uint8Array(34);
  for (let i = 0; i < digits.length; i += 1) {
    const d = digits[digits.length - 1 - i];
    if (d !== undefined) {
      decoded[leadingZeros + i] = d;
    }
  }
  if (decoded[0] !== 0x12 || decoded[1] !== 0x20) {
    return err({
      code: "INVALID_KID",
      message: "kid multihash header must be 0x12 0x20 (sha2-256)",
    });
  }
  return ok(raw as Kid);
}

/**
 * Validate a 64-character lowercase hexadecimal SHA-256 digest (`Hex32`).
 */
export function parseHex32(raw: string): Result<Hex32, BrandError> {
  if (!HEX32_RE.test(raw)) {
    return err({ code: "INVALID_HEX32", message: "expected 64-char lowercase hex string" });
  }
  return ok(raw as Hex32);
}

/**
 * Validate a 26-character canonical Crockford Base32 ULID.
 */
export function parseUlid(raw: string): Result<Ulid, BrandError> {
  if (!ULID_RE.test(raw)) {
    return err({ code: "INVALID_ULID", message: `invalid ULID: ${raw}` });
  }
  return ok(raw as Ulid);
}

/**
 * Generate a canonical Crockford Base32 ULID using `crypto.getRandomValues`.
 */
export function generateUlid(timestampMs: number = Date.now()): Ulid {
  const clampedMs = Math.max(0, Math.min(Math.floor(timestampMs), 0xffffffffffff));
  const chars: string[] = new Array<string>(26);
  let t = clampedMs;
  for (let i = 9; i >= 0; i -= 1) {
    chars[i] = CROCKFORD_BASE32[t % 32] ?? "0";
    t = Math.floor(t / 32);
  }
  const rand = new Uint8Array(10);
  crypto.getRandomValues(rand);
  // Encode 80 random bits into 16 5-bit Crockford Base32 characters.
  let bitBuffer = 0;
  let bitCount = 0;
  let outIdx = 10;
  for (let i = 0; i < rand.length; i += 1) {
    bitBuffer = (bitBuffer << 8) | (rand[i] ?? 0);
    bitCount += 8;
    while (bitCount >= 5 && outIdx < 26) {
      bitCount -= 5;
      const val = (bitBuffer >>> bitCount) & 0x1f;
      chars[outIdx] = CROCKFORD_BASE32[val] ?? "0";
      outIdx += 1;
    }
  }
  return chars.join("") as Ulid;
}

/**
 * Validate a strict ISO-8601 UTC timestamp string (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`).
 */
export function parseIsoUtc(raw: string): Result<IsoUtc, BrandError> {
  if (!ISO_UTC_RE.test(raw)) {
    return err({ code: "INVALID_ISO_UTC", message: `invalid ISO UTC timestamp: ${raw}` });
  }
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) {
    return err({ code: "INVALID_ISO_UTC", message: `unparseable ISO UTC timestamp: ${raw}` });
  }
  return ok(raw as IsoUtc);
}

/**
 * Format a Unix millisecond timestamp as a canonical `IsoUtc` string.
 */
export function formatIsoUtc(timestampMs: number): IsoUtc {
  const safeMs = Number.isFinite(timestampMs) ? timestampMs : 0;
  return new Date(safeMs).toISOString() as IsoUtc;
}

/**
 * Validate or sanitize a safe attachment filename:
 * no directory separators, no `..`, no control bytes, no Windows reserved device names,
 * length 1..255.
 */
export function parseSafeFilename(raw: string): Result<SafeFilename, BrandError> {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 255) {
    return err({
      code: "INVALID_SAFE_FILENAME",
      message: "filename must be 1..255 characters",
    });
  }
  if (trimmed === "." || trimmed === ".." || trimmed.includes("..")) {
    return err({
      code: "INVALID_SAFE_FILENAME",
      message: "filename contains path traversal sequence",
    });
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (
      code <= 0x1f ||
      code === 0x7f ||
      code === 0x2f /* / */ ||
      code === 0x5c /* \ */ ||
      code === 0x3a /* : */
    ) {
      return err({
        code: "INVALID_SAFE_FILENAME",
        message: "filename contains forbidden separator or control character",
      });
    }
  }
  if (WINDOWS_RESERVED_RE.test(trimmed)) {
    return err({
      code: "INVALID_SAFE_FILENAME",
      message: `filename '${trimmed}' is a reserved device name`,
    });
  }
  return ok(trimmed as SafeFilename);
}

/**
 * Sanitize an untrusted attachment filename into a guaranteed valid `SafeFilename`.
 * Strips directory components, traversal (`..`), control/separator characters,
 * neutralizes Windows reserved device names (`CON`, `NUL`, `COM1`, ...), and
 * caps length at 255 characters. Never used as an R2 storage key (see `makeQuarantineKey`).
 */
export function sanitizeFilename(raw: string | undefined): SafeFilename {
  const FALLBACK = "attachment.bin" as SafeFilename;
  if (raw === undefined) {
    return FALLBACK;
  }

  // Take only the final path segment after any `/` or `\`.
  const segments = raw.split(/[/\\]/);
  let candidate = segments[segments.length - 1] ?? "";

  // Strip control characters (0x00..0x1f, 0x7f) and colons (`:`).
  let cleaned = "";
  for (let i = 0; i < candidate.length; i += 1) {
    const code = candidate.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x3a /* : */) {
      cleaned += "_";
    } else {
      cleaned += candidate[i] ?? "";
    }
  }
  candidate = cleaned.trim();
  if (candidate.length === 0 || /^[.\s]+$/.test(candidate)) {
    return FALLBACK;
  }

  // Collapse any `..` traversal sequences and trim leading/trailing dots and whitespace.
  while (candidate.includes("..")) {
    candidate = candidate.replace(/\.\./g, "_");
  }
  candidate = candidate.replace(/^[.\s]+|[.\s]+$/g, "");

  if (candidate.length === 0) {
    return FALLBACK;
  }

  if (WINDOWS_RESERVED_RE.test(candidate)) {
    candidate = `_${candidate}`;
  }

  // Enforce 255-character ceiling while preserving a short safe extension if present.
  if (candidate.length > 255) {
    const lastDot = candidate.lastIndexOf(".");
    if (lastDot > 0 && candidate.length - lastDot <= 16) {
      const ext = candidate.slice(lastDot);
      const stem = candidate.slice(0, 255 - ext.length).replace(/[.\s]+$/g, "");
      candidate = stem.length > 0 ? `${stem}${ext}` : candidate.slice(0, 255);
    } else {
      candidate = candidate.slice(0, 255);
    }
    candidate = candidate.replace(/^[.\s]+|[.\s]+$/g, "");
    if (WINDOWS_RESERVED_RE.test(candidate)) {
      candidate = `_${candidate.slice(0, 254)}`;
    }
  }

  const parsed = parseSafeFilename(candidate);
  return parsed.ok ? parsed.value : FALLBACK;
}

/**
 * Construct a content-addressed R2 quarantine key (`quarantine/<mailbox>/<sha256>`).
 */
export function makeQuarantineKey(mailbox: MailboxAddr, sha256: Hex32): QuarantineKey {
  return `quarantine/${mailbox}/${sha256}` as QuarantineKey;
}

/**
 * Construct a raw-message R2 key (`raw/<mailbox>/<ulid>.eml`).
 */
export function makeRawKey(mailbox: MailboxAddr, id: Ulid): RawKey {
  return `raw/${mailbox}/${id}.eml` as RawKey;
}

/**
 * Construct a content-addressed forensic R2 key (`forensic/<mailbox>/<sha256>.eml`)
 * so redelivered malformed messages deduplicate to a single R2 object.
 */
export function makeForensicKey(mailbox: MailboxAddr, sha256: Hex32): ForensicKey {
  return `forensic/${mailbox}/${sha256}.eml` as ForensicKey;
}

// ---------------------------------------------------------------------------
// Private VerifiedProof brand (constructible ONLY by `verifyMmProof`)
// ---------------------------------------------------------------------------

declare const VerifiedProofBrand: unique symbol;

export interface VerifiedProofManifestView {
  readonly version: 4;
  readonly chunkCount: number;
  readonly includesPk: boolean;
  readonly bundleSha256: Hex32;
  readonly svcDid: string;
  readonly agentDid: string;
}

export interface VerifiedServiceClaimView {
  readonly iss: string;
  readonly agent: string;
  readonly from: AddrSpec;
  readonly msg: Hex32;
  readonly dlgHash: Kid;
  readonly iat: number;
  readonly exp: number;
}

export interface VerifiedDelegationView {
  readonly iss: string;
  readonly aud: string;
  readonly sub: string;
  readonly cmd: string;
  readonly fromPolicy: AddrSpec;
  readonly nbf: number | undefined;
  readonly exp: number;
  readonly kid: Kid;
  readonly chainDepth: number;
}

export interface VerifiedProofData {
  readonly manifest: VerifiedProofManifestView;
  readonly serviceClaim: VerifiedServiceClaimView;
  readonly delegation: VerifiedDelegationView;
  readonly boundFrom: AddrSpec;
  readonly boundTo: readonly AddrSpec[];
  readonly boundCc: readonly AddrSpec[];
  readonly agentPkRaw: Uint8Array;
  readonly verifiedOfflinePk: boolean;
}

/**
 * Typestate token proving an email passed every `X-MM-Proof` v4 integrity,
 * ML-DSA-65 cryptographic, message-binding, delegation, and triple-From check.
 *
 * Constructible ONLY inside `src/proof/mm-proof.ts` via `src/shared/sealer.ts`
 * (enforced statically by `.dependency-cruiser.cjs` and at runtime by a one-shot seal).
 */
export type VerifiedProof = Readonly<VerifiedProofData> & {
  readonly [VerifiedProofBrand]: "VerifiedProof";
};
