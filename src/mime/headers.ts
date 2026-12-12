/**
 * Stage 2 of the inbound typestate pipeline (`HeadersParsed`) & strict
 * order-preserving raw-byte RFC 5322 header parser (R-I2).
 *
 * Enforces every R-I2 structural rule fail-closed:
 * - Rejects duplicate RFC 5322 §3.6 max-1 singleton fields (`From`, `Sender`,
 *   `Reply-To`, `To`, `Cc`, `Subject`, `Date`, `Message-ID`, `In-Reply-To`,
 *   `References`) AND duplicate `X-MM-Proof` / `X-MM-Msg-Id` headers.
 * - Rejects NUL (`0x00`), bare CR, bare LF, and illegal control bytes in header block.
 * - Rejects physical header line > 998 octets (excluding CRLF).
 * - Rejects header block > 128 KiB or > 500 fields.
 * - Rejects non-printable field names (`0x21..0x7e` excluding `:`).
 * - Rejects invalid UTF-8 8-bit header bytes (RFC 6532).
 * - Reuses `decodeSubject`, `asciiLowerCase`, `trimAsciiSpHtab` from `src/proof/`
 *   so there is ZERO drift with `X-MM-Proof` v4 canonicalization.
 */

import { makeRejectedMalformed, type MalformedReasonCode, type RejectedMalformed } from "../ingress/rejected.ts";
import { type RawBytes } from "../ingress/stream.ts";
import { asciiLowerCase, trimAsciiSpHtab, utf8DecodeStrict, utf8Encode } from "../proof/bytes.ts";
import { decodeSubject } from "../proof/canon.ts";
import type { OrderedHeader } from "../proof/mm-proof.ts";
import type { AddrSpec } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import { extractAddrSpecs, parseFromHeader, parseMailboxList, type ParsedMailbox } from "./addr.ts";

export const MAX_HEADER_LINE_OCTETS = 998;
export const MAX_HEADER_BLOCK_BYTES = 128 * 1024;
export const MAX_HEADER_FIELDS = 500;

/**
 * RFC 5322 §3.6 max-1 fields plus `X-MM-Proof` and `X-MM-Msg-Id` (R-I2).
 */
export const SINGLETON_HEADER_NAMES: ReadonlySet<string> = new Set<string>([
  "from",
  "sender",
  "reply-to",
  "to",
  "cc",
  "subject",
  "date",
  "message-id",
  "in-reply-to",
  "references",
  "x-mm-proof",
  "x-mm-msg-id",
]);

export interface ParsedHeaderBlock {
  /** Exact wire-ordered headers with unfolded values (CRLF+WSP removed, WSP preserved). */
  readonly headers: readonly OrderedHeader[];
  /** Byte offset into the raw message where the body starts (immediately after `\r\n\r\n`). */
  readonly bodyOffset: number;
  /** Exact byte length of the raw header block (excluding the empty separator line). */
  readonly headerBlockBytes: number;
}

export type HeaderParseError = {
  readonly code: MalformedReasonCode;
  readonly message: string;
};

/**
 * Strict RFC 5322 §2.2.3 header unfolding: remove ONLY `\r\n` immediately followed
 * by SP (`0x20`) or HTAB (`0x09`), preserving the whitespace character.
 * Idempotent: `unfoldHeaderValue(unfoldHeaderValue(x)) === unfoldHeaderValue(x)`.
 */
export function unfoldHeaderValue(raw: string): string {
  let cur = raw;
  for (;;) {
    let next = "";
    let changed = false;
    for (let i = 0; i < cur.length; i += 1) {
      if (
        cur.charCodeAt(i) === 0x0d &&
        i + 2 < cur.length &&
        cur.charCodeAt(i + 1) === 0x0a &&
        (cur.charCodeAt(i + 2) === 0x20 || cur.charCodeAt(i + 2) === 0x09)
      ) {
        i += 1;
        changed = true;
        continue;
      }
      next += cur[i] ?? "";
    }
    if (!changed) {
      return next;
    }
    cur = next;
  }
}

function isValidFieldName(name: string): boolean {
  if (name.length === 0) {
    return false;
  }
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    // RFC 5322 `ftext`: US-ASCII printable 0x21..0x7e excluding `:` (0x3a).
    if (code < 0x21 || code > 0x7e || code === 0x3a) {
      return false;
    }
  }
  return true;
}

/**
 * Strict raw-byte RFC 5322 header block parser (R-I2).
 * Preserves exact wire ordering of all headers (critical for `Authentication-Results`
 * index-0 inspection and `X-MM-Proof` chunk reassembly).
 */
export function parseHeaderBlock(
  rawBytes: Uint8Array,
  options?: { readonly enforceTopLevelSingletons?: boolean | undefined },
): Result<ParsedHeaderBlock, HeaderParseError> {
  const enforceSingletons = options?.enforceTopLevelSingletons ?? true;

  if (rawBytes.byteLength === 0) {
    return err({ code: "EMPTY_HEADER_BLOCK", message: "message is empty" });
  }

  const lines: Uint8Array[] = [];
  let lineStart = 0;
  let pos = 0;
  let headerEndOffset = -1;
  let bodyOffset = rawBytes.byteLength;

  while (pos < rawBytes.byteLength) {
    if (pos >= MAX_HEADER_BLOCK_BYTES) {
      return err({
        code: "HEADER_BLOCK_TOO_LARGE",
        message: `header block exceeds ${MAX_HEADER_BLOCK_BYTES}-byte limit`,
      });
    }

    const b = rawBytes[pos] ?? 0;

    if (b === 0x00) {
      return err({
        code: "HEADER_CONTROL_BYTE",
        message: `NUL byte in header block at offset ${pos}`,
      });
    }

    if (b === 0x0a) {
      // Bare LF (since valid CRLF consumes both bytes below)
      return err({
        code: "HEADER_BARE_CR_OR_LF",
        message: `bare LF in header block at offset ${pos}`,
      });
    }

    if (b === 0x0d) {
      if (pos + 1 >= rawBytes.byteLength || rawBytes[pos + 1] !== 0x0a) {
        return err({
          code: "HEADER_BARE_CR_OR_LF",
          message: `bare CR in header block at offset ${pos}`,
        });
      }
      const lineLen = pos - lineStart;
      if (lineLen > MAX_HEADER_LINE_OCTETS) {
        return err({
          code: "HEADER_LINE_TOO_LONG",
          message: `header line length ${lineLen} exceeds ${MAX_HEADER_LINE_OCTETS}-octet RFC 5322 limit`,
        });
      }
      if (lineLen === 0) {
        // Empty CRLF line terminates the header block!
        headerEndOffset = pos;
        bodyOffset = pos + 2;
        break;
      }
      lines.push(rawBytes.subarray(lineStart, pos));
      pos += 2;
      lineStart = pos;
      continue;
    }

    // Reject illegal ASCII control chars (0x01..0x08, 0x0b, 0x0c, 0x0e..0x1f, 0x7f).
    // HTAB (0x09) and SP (0x20) and valid UTF-8 >= 0x80 are allowed here.
    if ((b < 0x20 && b !== 0x09) || b === 0x7f) {
      return err({
        code: "HEADER_CONTROL_BYTE",
        message: `forbidden control byte 0x${b.toString(16)} in header block at offset ${pos}`,
      });
    }

    pos += 1;
  }

  // Handle header-only message (no empty CRLF separator line, ended cleanly on CRLF or EOF).
  if (headerEndOffset < 0) {
    if (lineStart < rawBytes.byteLength) {
      const lineLen = rawBytes.byteLength - lineStart;
      if (lineLen > MAX_HEADER_LINE_OCTETS) {
        return err({
          code: "HEADER_LINE_TOO_LONG",
          message: `header line length ${lineLen} exceeds ${MAX_HEADER_LINE_OCTETS}-octet RFC 5322 limit`,
        });
      }
      lines.push(rawBytes.subarray(lineStart, rawBytes.byteLength));
    }
    headerEndOffset = rawBytes.byteLength;
    bodyOffset = rawBytes.byteLength;
  }

  if (headerEndOffset > MAX_HEADER_BLOCK_BYTES) {
    return err({
      code: "HEADER_BLOCK_TOO_LARGE",
      message: `header block length ${headerEndOffset} exceeds ${MAX_HEADER_BLOCK_BYTES}-byte limit`,
    });
  }

  if (lines.length === 0) {
    return err({ code: "EMPTY_HEADER_BLOCK", message: "empty header block" });
  }

  // Unfold physical lines into logical header fields (validating UTF-8 on every line).
  const rawFields: { name: string; value: string }[] = [];
  const seenSingletons = new Set<string>();

  for (const lineBytes of lines) {
    const decodedRes = utf8DecodeStrict(lineBytes);
    if (!decodedRes.ok) {
      return err({
        code: "INVALID_UTF8_HEADER",
        message: `invalid UTF-8 bytes in header line: ${decodedRes.error}`,
      });
    }
    const line = decodedRes.value;
    const firstCode = line.charCodeAt(0);
    if (firstCode === 0x20 || firstCode === 0x09) {
      // Continuation line (folding whitespace)
      const prev = rawFields[rawFields.length - 1];
      if (prev === undefined) {
        return err({
          code: "MALFORMED_HEADER_SYNTAX",
          message: "header block begins with continuation whitespace",
        });
      }
      prev.value += line;
      continue;
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) {
      return err({
        code: "MALFORMED_HEADER_SYNTAX",
        message: "header line missing ':' field separator",
      });
    }
    const name = line.slice(0, colonIdx);
    if (!isValidFieldName(name)) {
      return err({
        code: "INVALID_FIELD_NAME",
        message: `invalid header field name '${name}'`,
      });
    }

    if (rawFields.length >= MAX_HEADER_FIELDS) {
      return err({
        code: "TOO_MANY_HEADERS",
        message: `header field count exceeds ${MAX_HEADER_FIELDS}-field limit`,
      });
    }

    const lower = asciiLowerCase(name);
    if (enforceSingletons && SINGLETON_HEADER_NAMES.has(lower)) {
      if (seenSingletons.has(lower)) {
        if (lower === "x-mm-proof") {
          return err({
            code: "DUPLICATE_MM_PROOF_MANIFEST",
            message: "duplicate X-MM-Proof manifest header",
          });
        }
        return err({
          code: "DUPLICATE_SINGLETON_HEADER",
          message: `duplicate RFC 5322 max-1 header '${name}'`,
        });
      }
      seenSingletons.add(lower);
    }

    const valueAfterColon = line.slice(colonIdx + 1);
    rawFields.push({ name, value: valueAfterColon });
  }

  // Strip a single optional leading space/HTAB separator after `:` only via canonical
  // trimming of leading/trailing SP/HTAB for stored header value.
  const headers: OrderedHeader[] = rawFields.map((f) => ({
    name: f.name,
    value: trimAsciiSpHtab(f.value),
  }));

  return ok({
    headers,
    bodyOffset,
    headerBlockBytes: headerEndOffset,
  });
}

/**
 * Serialize ordered headers into canonical CRLF RFC 5322 header block bytes
 * (terminated by `\r\n\r\n`). Used in round-trip property tests and fixture builders.
 */
export function serializeHeaderBlock(headers: readonly OrderedHeader[]): Uint8Array {
  const lines = headers.map((h) => `${h.name}: ${h.value}\r\n`).join("");
  return utf8Encode(`${lines}\r\n`);
}

/**
 * Look up the first header matching `lowerName` (case-insensitive ASCII).
 */
export function findFirstHeader(
  headers: readonly OrderedHeader[],
  lowerName: string,
): OrderedHeader | undefined {
  const target = asciiLowerCase(lowerName);
  for (const h of headers) {
    if (asciiLowerCase(h.name) === target) {
      return h;
    }
  }
  return undefined;
}

/**
 * Return all headers matching `lowerName` in exact wire order.
 */
export function findAllHeaders(
  headers: readonly OrderedHeader[],
  lowerName: string,
): readonly OrderedHeader[] {
  const target = asciiLowerCase(lowerName);
  const out: OrderedHeader[] = [];
  for (const h of headers) {
    if (asciiLowerCase(h.name) === target) {
      out.push(h);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Stage 2 Typestate: `HeadersParsed` (constructible ONLY from `RawBytes`)
// ---------------------------------------------------------------------------

const HEADERS_PARSED_SEAL = Symbol("HeadersParsed");

export interface ParsedEnvelopeHeaders {
  readonly from: AddrSpec;
  readonly fromDisplay?: string | undefined;
  readonly to: readonly AddrSpec[];
  readonly cc: readonly AddrSpec[];
  readonly subject: string;
  readonly subjectRaw: string;
  readonly dateRaw: string;
  readonly messageId: string;
  readonly inReplyTo?: string | undefined;
  readonly references: readonly string[];
  readonly mmMsgId?: string | undefined;
  readonly contentTypeRaw?: string | undefined;
  readonly contentTransferEncodingRaw?: string | undefined;
}

export class HeadersParsed {
  private readonly _stageTag: typeof HEADERS_PARSED_SEAL;
  readonly stage = "HeadersParsed";
  readonly raw: RawBytes;
  readonly orderedHeaders: readonly OrderedHeader[];
  readonly parsedHeaders: ParsedEnvelopeHeaders;
  readonly bodyOffset: number;
  readonly bodyBytes: Uint8Array;
  readonly headerBlockBytes: number;

  constructor(
    seal: typeof HEADERS_PARSED_SEAL,
    raw: RawBytes,
    orderedHeaders: readonly OrderedHeader[],
    parsedHeaders: ParsedEnvelopeHeaders,
    bodyOffset: number,
    headerBlockBytes: number,
  ) {
    if (seal !== HEADERS_PARSED_SEAL) {
      throw new Error("HeadersParsed can only be constructed by parseHeadersStage");
    }
    this._stageTag = seal;
    this.raw = raw;
    this.orderedHeaders = orderedHeaders;
    this.parsedHeaders = parsedHeaders;
    this.bodyOffset = bodyOffset;
    this.bodyBytes = raw.bytes.subarray(bodyOffset);
    this.headerBlockBytes = headerBlockBytes;
  }

  get isSealedHeadersParsed(): boolean {
    return this._stageTag === HEADERS_PARSED_SEAL;
  }
}

/**
 * Typestate transition `RawBytes → HeadersParsed`.
 * Validates raw header block structure, singleton constraints, `From`/`To`/`Cc`
 * addresses, and RFC 2047 `Subject` decoding.
 */
export function parseHeadersStage(raw: RawBytes): Result<HeadersParsed, RejectedMalformed> {
  if (!raw.isSealedRawBytes) {
    return err(makeRejectedMalformed("MALFORMED_HEADER_SYNTAX", "invalid RawBytes typestate"));
  }

  const fail = (code: MalformedReasonCode, message: string): Result<HeadersParsed, RejectedMalformed> =>
    err(
      makeRejectedMalformed(code, message, {
        mailbox: raw.rcptTo,
        envelopeFrom: raw.envelopeFrom,
        rawBytes: raw.bytes,
        rawSha256: raw.rawSha256,
        rawSize: raw.size,
      }),
    );

  const blockRes = parseHeaderBlock(raw.bytes, { enforceTopLevelSingletons: true });
  if (!blockRes.ok) {
    return fail(blockRes.error.code, blockRes.error.message);
  }
  const { headers, bodyOffset, headerBlockBytes } = blockRes.value;

  // Reject duplicate top-level MIME headers (`Content-Type` / `Content-Transfer-Encoding`).
  if (findAllHeaders(headers, "content-type").length > 1) {
    return fail("DUPLICATE_SINGLETON_HEADER", "duplicate Content-Type header");
  }
  if (findAllHeaders(headers, "content-transfer-encoding").length > 1) {
    return fail("DUPLICATE_SINGLETON_HEADER", "duplicate Content-Transfer-Encoding header");
  }

  // `From` is mandatory and must parse to a single strict mailbox (no group syntax, no obs-forms).
  const fromHeader = findFirstHeader(headers, "from");
  if (fromHeader === undefined) {
    return fail("MISSING_REQUIRED_HEADER", "missing required From header");
  }
  const fromRes: Result<ParsedMailbox, { readonly message: string }> = parseFromHeader(
    fromHeader.value,
  );
  if (!fromRes.ok) {
    return fail("INVALID_FROM_ADDRESS", fromRes.error.message);
  }

  // `To` and `Cc` are optional address-lists (group syntax allowed per RFC 5322, obs-forms rejected).
  const toHeader = findFirstHeader(headers, "to");
  let toAddrs: readonly AddrSpec[] = [];
  if (toHeader !== undefined) {
    const toRes = parseMailboxList(toHeader.value, { allowGroup: true, allowEmpty: true });
    if (!toRes.ok) {
      return fail("INVALID_ADDRESS_LIST", `invalid To header: ${toRes.error.message}`);
    }
    toAddrs = extractAddrSpecs(toRes.value);
  }

  const ccHeader = findFirstHeader(headers, "cc");
  let ccAddrs: readonly AddrSpec[] = [];
  if (ccHeader !== undefined) {
    const ccRes = parseMailboxList(ccHeader.value, { allowGroup: true, allowEmpty: true });
    if (!ccRes.ok) {
      return fail("INVALID_ADDRESS_LIST", `invalid Cc header: ${ccRes.error.message}`);
    }
    ccAddrs = extractAddrSpecs(ccRes.value);
  }

  // `Subject`: decoded via the shared `decodeSubject` primitive in `src/proof/canon.ts`.
  const subjectHeader = findFirstHeader(headers, "subject");
  const subjectRaw = subjectHeader?.value ?? "";
  const subjectRes = decodeSubject(subjectRaw);
  if (!subjectRes.ok) {
    return fail("INVALID_SUBJECT", `invalid Subject header: ${subjectRes.error.message}`);
  }

  const dateRaw = findFirstHeader(headers, "date")?.value ?? "";
  const messageId = findFirstHeader(headers, "message-id")?.value ?? "";
  const inReplyToHeader = findFirstHeader(headers, "in-reply-to")?.value;
  const referencesHeader = findFirstHeader(headers, "references")?.value;
  const references =
    referencesHeader !== undefined && referencesHeader.length > 0
      ? referencesHeader.split(/[ \t]+/).filter((s) => s.length > 0)
      : [];
  const mmMsgIdHeader = findFirstHeader(headers, "x-mm-msg-id")?.value;
  const contentTypeRaw = findFirstHeader(headers, "content-type")?.value;
  const contentTransferEncodingRaw = findFirstHeader(headers, "content-transfer-encoding")?.value;

  const parsedHeaders: ParsedEnvelopeHeaders = {
    from: fromRes.value.addr,
    ...(fromRes.value.displayName !== undefined ? { fromDisplay: fromRes.value.displayName } : {}),
    to: toAddrs,
    cc: ccAddrs,
    subject: subjectRes.value,
    subjectRaw,
    dateRaw,
    messageId,
    ...(inReplyToHeader !== undefined && inReplyToHeader.length > 0
      ? { inReplyTo: inReplyToHeader }
      : {}),
    references,
    ...(mmMsgIdHeader !== undefined && mmMsgIdHeader.length > 0 ? { mmMsgId: mmMsgIdHeader } : {}),
    ...(contentTypeRaw !== undefined ? { contentTypeRaw } : {}),
    ...(contentTransferEncodingRaw !== undefined ? { contentTransferEncodingRaw } : {}),
  };

  return ok(
    new HeadersParsed(
      HEADERS_PARSED_SEAL,
      raw,
      Object.freeze([...headers]),
      parsedHeaders,
      bodyOffset,
      headerBlockBytes,
    ),
  );
}
