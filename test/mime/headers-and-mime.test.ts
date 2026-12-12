/**
 * Comprehensive unit & named negative security tests for:
 * - `src/mime/headers.ts` (R-I2 strict raw-byte RFC 5322 header parser)
 * - `src/mime/addr.ts` (strict RFC 5322 addr-spec / mailbox-list parser)
 * - `src/mime/tree.ts` (R-I3 bounded MIME parser)
 * - `src/mime/html.ts` (strict allowlist HTML sanitizer)
 * - `src/shared/brand.ts` (`sanitizeFilename` + `makeQuarantineKey`)
 * - `src/shared/sha256-sync.ts` (FIPS 180-4 sync SHA-256 cross-checked vs WebCrypto)
 */

import { describe, expect, it } from "vitest";
import { parseFromHeader, parseMailboxList, parseSingleMailbox } from "../../src/mime/addr.ts";
import {
  MAX_HEADER_BLOCK_BYTES,
  MAX_HEADER_FIELDS,
  MAX_HEADER_LINE_OCTETS,
  parseHeaderBlock,
  parseHeadersStage,
  serializeHeaderBlock,
  unfoldHeaderValue,
} from "../../src/mime/headers.ts";
import { sanitizeHtml } from "../../src/mime/html.ts";
import {
  MAX_MIME_DEPTH,
  MAX_MIME_LEAF_PARTS,
  parseMimeStage,
  parseMimeTree,
  sniffContentType,
} from "../../src/mime/tree.ts";
import { readRawBytesStage } from "../../src/ingress/stream.ts";
import { concatBytes, hexEncodeLower, sha256, utf8Encode } from "../../src/proof/bytes.ts";
import {
  makeQuarantineKey,
  parseHex32,
  parseMailboxAddr,
  parseSafeFilename,
  sanitizeFilename,
} from "../../src/shared/brand.ts";
import { sha256Sync } from "../../src/shared/sha256-sync.ts";

function bytesToStream(bytes: Uint8Array, chunkSize = 4096): ReadableStream<Uint8Array> {
  let offset = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(offset + chunkSize, bytes.byteLength);
      controller.enqueue(bytes.subarray(offset, end));
      offset = end;
    },
  });
}

async function runHeaderAndMime(rawBytes: Uint8Array) {
  const rcptRes = parseMailboxAddr("bob@agents.multimail.dev");
  if (!rcptRes.ok) throw new Error(rcptRes.error.message);
  const rawRes = await readRawBytesStage({
    stream: bytesToStream(rawBytes),
    rcptTo: rcptRes.value,
    envelopeFrom: "alice@example.com",
    receivedAtMs: 1_796_726_400_000,
  });
  if (!rawRes.ok) return rawRes;
  const hdrRes = parseHeadersStage(rawRes.value);
  if (!hdrRes.ok) return hdrRes;
  return parseMimeStage(hdrRes.value);
}

describe("Strict RFC 5322 raw-byte header parser (R-I2)", () => {
  it("parses valid wire-ordered headers, preserves order, and unfolds CRLF+WSP", () => {
    const raw = utf8Encode(
      "Authentication-Results: mx.cloudflare.net; dmarc=pass\r\n" +
        "From: Alice <alice@example.com>\r\n" +
        "To: bob@agents.multimail.dev\r\n" +
        "Subject: Hello\r\n" +
        " world\r\n" +
        "Authentication-Results: evil.attacker.test; dmarc=pass\r\n" +
        "\r\n" +
        "Body text",
    );
    const res = parseHeaderBlock(raw);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.headers.map((h) => h.name)).toEqual([
      "Authentication-Results",
      "From",
      "To",
      "Subject",
      "Authentication-Results",
    ]);
    expect(res.value.headers[3]?.value).toBe("Hello world");
    expect(new TextDecoder().decode(raw.subarray(res.value.bodyOffset))).toBe("Body text");
  });

  it("rejects duplicate From header (header smuggling)", () => {
    const raw = utf8Encode(
      "From: alice@example.com\r\nFrom: attacker@evil.test\r\nTo: bob@example.com\r\n\r\nhi",
    );
    const res = parseHeaderBlock(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DUPLICATE_SINGLETON_HEADER");
  });

  it("rejects duplicate Subject header", () => {
    const raw = utf8Encode(
      "From: alice@example.com\r\nSubject: First\r\nSubject: Second\r\n\r\nhi",
    );
    const res = parseHeaderBlock(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DUPLICATE_SINGLETON_HEADER");
  });

  it("rejects duplicate X-MM-Proof manifest header", () => {
    const raw = utf8Encode(
      "From: alice@example.com\r\nX-MM-Proof: v=4; n=1\r\nX-MM-Proof: v=4; n=2\r\n\r\nhi",
    );
    const res = parseHeaderBlock(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("DUPLICATE_MM_PROOF_MANIFEST");
  });

  it("rejects duplicate RFC 5322 §3.6 max-1 fields (Sender, Reply-To, To, Cc, Date, Message-ID, In-Reply-To, References)", () => {
    for (const field of [
      "Sender",
      "Reply-To",
      "To",
      "Cc",
      "Date",
      "Message-ID",
      "In-Reply-To",
      "References",
      "X-MM-Msg-Id",
    ]) {
      const raw = utf8Encode(
        `From: alice@example.com\r\n${field}: a@example.com\r\n${field}: b@example.com\r\n\r\nhi`,
      );
      const res = parseHeaderBlock(raw);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("DUPLICATE_SINGLETON_HEADER");
    }
  });

  it("rejects bare LF, bare CR, and NUL bytes in header block", () => {
    const bareLf = utf8Encode("From: alice@example.com\nSubject: hi\r\n\r\nbody");
    const r1 = parseHeaderBlock(bareLf);
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.error.code).toBe("HEADER_BARE_CR_OR_LF");

    const bareCr = utf8Encode("From: alice@example.com\rSubject: hi\r\n\r\nbody");
    const r2 = parseHeaderBlock(bareCr);
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("HEADER_BARE_CR_OR_LF");

    const nul = concatBytes([
      utf8Encode("From: alice@example.com\r\nSubject: hi"),
      Uint8Array.of(0x00),
      utf8Encode("\r\n\r\nbody"),
    ]);
    const r3 = parseHeaderBlock(nul);
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.error.code).toBe("HEADER_CONTROL_BYTE");
  });

  it("accepts 998-byte header line and rejects 999-byte header line", () => {
    const prefix = "X-Pad: ";
    const okLine = `${prefix}${"a".repeat(MAX_HEADER_LINE_OCTETS - prefix.length)}`;
    expect(okLine.length).toBe(998);
    const okRes = parseHeaderBlock(utf8Encode(`From: alice@example.com\r\n${okLine}\r\n\r\nhi`));
    expect(okRes.ok).toBe(true);

    const badLine = `${prefix}${"a".repeat(MAX_HEADER_LINE_OCTETS + 1 - prefix.length)}`;
    expect(badLine.length).toBe(999);
    const badRes = parseHeaderBlock(utf8Encode(`From: alice@example.com\r\n${badLine}\r\n\r\nhi`));
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.error.code).toBe("HEADER_LINE_TOO_LONG");
  });

  it("rejects 129 KiB header block (> 128 KiB limit) and > 500 header fields", () => {
    const chunk = `X-Big: ${"x".repeat(900)}\r\n`;
    const count = Math.ceil((MAX_HEADER_BLOCK_BYTES + 1024) / chunk.length);
    const bigRaw = utf8Encode(`From: alice@example.com\r\n${chunk.repeat(count)}\r\nbody`);
    expect(bigRaw.byteLength).toBeGreaterThan(129 * 1024);
    const resBig = parseHeaderBlock(bigRaw);
    expect(resBig.ok).toBe(false);
    if (!resBig.ok) expect(resBig.error.code).toBe("HEADER_BLOCK_TOO_LARGE");

    const manyHeaders =
      "From: alice@example.com\r\n" +
      Array.from({ length: MAX_HEADER_FIELDS }, (_, i) => `X-H-${i}: v`).join("\r\n") +
      "\r\n\r\nhi";
    const resMany = parseHeaderBlock(utf8Encode(manyHeaders));
    expect(resMany.ok).toBe(false);
    if (!resMany.ok) expect(resMany.error.code).toBe("TOO_MANY_HEADERS");
  });

  it("rejects non-printable field names, space before colon, and invalid UTF-8 header bytes", () => {
    const spaceName = parseHeaderBlock(utf8Encode("From : alice@example.com\r\n\r\nhi"));
    expect(spaceName.ok).toBe(false);
    if (!spaceName.ok) expect(spaceName.error.code).toBe("INVALID_FIELD_NAME");

    const badUtf8 = concatBytes([
      utf8Encode("From: alice@example.com\r\nSubject: "),
      Uint8Array.of(0xff, 0xfe),
      utf8Encode("\r\n\r\nhi"),
    ]);
    const utf8Res = parseHeaderBlock(badUtf8);
    expect(utf8Res.ok).toBe(false);
    if (!utf8Res.ok) expect(utf8Res.error.code).toBe("INVALID_UTF8_HEADER");
  });

  it("unfoldHeaderValue is idempotent and serializeHeaderBlock round-trips cleanly", () => {
    const folded = "Hello\r\n world\r\n\tagain";
    const once = unfoldHeaderValue(folded);
    expect(once).toBe("Hello world\tagain");
    expect(unfoldHeaderValue(once)).toBe(once);

    const headers = [
      { name: "From", value: "alice@example.com" },
      { name: "Subject", value: "Test" },
    ];
    const parsed = parseHeaderBlock(serializeHeaderBlock(headers));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.value.headers).toEqual(headers);
    }
  });
});

describe("Strict RFC 5322 addr-spec / mailbox-list parser", () => {
  it("parses standard display-name, quoted display-name, RFC 2047 display-name, and multi-recipient lists", () => {
    const f1 = parseFromHeader('Alice "The Agent" <Alice@Example.COM>');
    expect(f1.ok).toBe(true);
    if (f1.ok) {
      expect(f1.value.addr).toBe("alice@example.com");
      expect(f1.value.displayName).toBe("Alice The Agent");
    }

    const f2 = parseFromHeader("=?UTF-8?B?Q2Fmw6k=?= <cafe@example.com>");
    expect(f2.ok).toBe(true);
    if (f2.ok) {
      expect(f2.value.addr).toBe("cafe@example.com");
      expect(f2.value.displayName).toBe("Café");
    }

    const toList = parseMailboxList(
      'Bob <bob@example.com>, "Carol, Jr." <carol@example.com>, Team: dave@example.com;',
      { allowGroup: true },
    );
    expect(toList.ok).toBe(true);
    if (toList.ok) {
      expect(toList.value.map((m) => m.addr)).toEqual([
        "bob@example.com",
        "carol@example.com",
        "dave@example.com",
      ]);
    }
  });

  it("rejects group syntax in From and rejects RFC 5322 obs-forms", () => {
    const groupFrom = parseFromHeader("Agents: alice@example.com;");
    expect(groupFrom.ok).toBe(false);
    if (!groupFrom.ok) expect(groupFrom.error.code).toBe("GROUP_SYNTAX_FORBIDDEN");

    const obsRoute = parseSingleMailbox("Alice <@hop.example:alice@example.com>");
    expect(obsRoute.ok).toBe(false);
    if (!obsRoute.ok) expect(obsRoute.error.code).toBe("OBS_FORM_FORBIDDEN");

    const obsLocal = parseSingleMailbox("alice . smith@example.com");
    expect(obsLocal.ok).toBe(false);
    if (!obsLocal.ok) expect(obsLocal.error.code).toBe("OBS_FORM_FORBIDDEN");

    const domainLiteral = parseSingleMailbox("alice@[127.0.0.1]");
    expect(domainLiteral.ok).toBe(false);
    if (!domainLiteral.ok) expect(domainLiteral.error.code).toBe("OBS_FORM_FORBIDDEN");

    const commentAddr = parseSingleMailbox("(comment) alice@example.com");
    expect(commentAddr.ok).toBe(false);
    if (!commentAddr.ok) expect(commentAddr.error.code).toBe("OBS_FORM_FORBIDDEN");

    const doubleComma = parseMailboxList("a@example.com,,b@example.com");
    expect(doubleComma.ok).toBe(false);
    if (!doubleComma.ok) expect(doubleComma.error.code).toBe("OBS_FORM_FORBIDDEN");

    const obsPhraseDot = parseSingleMailbox("Dr. Alice <alice@example.com>");
    expect(obsPhraseDot.ok).toBe(false);
    if (!obsPhraseDot.ok) expect(obsPhraseDot.error.code).toBe("OBS_FORM_FORBIDDEN");
  });
});

describe("Bounded MIME parser (R-I3)", () => {
  function buildNestedMultipart(depth: number): Uint8Array {
    let body = "Content-Type: text/plain; charset=utf-8\r\n\r\nleaf content";
    for (let d = depth; d >= 1; d -= 1) {
      // Unique non-prefix boundaries (padded digit + unique prefix).
      const b = `b${String(d).padStart(2, "0")}_x${"z".repeat(d)}end`;
      body =
        `Content-Type: multipart/mixed; boundary="${b}"\r\n\r\n` +
        `--${b}\r\n${body}\r\n--${b}--\r\n`;
    }
    return utf8Encode(`From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n${body}`);
  }

  it("accepts MIME depth 8 and rejects MIME depth 9", async () => {
    const okRes = await runHeaderAndMime(buildNestedMultipart(MAX_MIME_DEPTH));
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.value.mime.textBody).toBe("leaf content");
      expect(okRes.value.mime.maxObservedDepth).toBe(8);
    }

    const badRes = await runHeaderAndMime(buildNestedMultipart(MAX_MIME_DEPTH + 1));
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.error.code).toBe("MIME_DEPTH_EXCEEDED");
  });

  it("accepts 128 leaf parts and rejects 129 leaf parts", async () => {
    const buildParts = (count: number): Uint8Array => {
      const b = "part-boundary-001";
      const parts = Array.from(
        { length: count },
        (_, i) => `--${b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\np${i}\r\n`,
      ).join("");
      return utf8Encode(
        `From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n` +
          `Content-Type: multipart/mixed; boundary="${b}"\r\n\r\n${parts}--${b}--\r\n`,
      );
    };

    const ok128 = await runHeaderAndMime(buildParts(MAX_MIME_LEAF_PARTS));
    expect(ok128.ok).toBe(true);
    if (ok128.ok) expect(ok128.value.mime.leaves.length).toBe(128);

    const bad129 = await runHeaderAndMime(buildParts(MAX_MIME_LEAF_PARTS + 1));
    expect(bad129.ok).toBe(false);
    if (!bad129.ok) expect(bad129.error.code).toBe("MIME_PART_COUNT_EXCEEDED");
  });

  it("rejects boundary > 70 chars and boundary prefix collision", async () => {
    const longB = "a".repeat(71);
    const longRaw = utf8Encode(
      `From: alice@example.com\r\nContent-Type: multipart/mixed; boundary="${longB}"\r\n\r\n--${longB}\r\n\r\nhi\r\n--${longB}--`,
    );
    const rLong = await runHeaderAndMime(longRaw);
    expect(rLong.ok).toBe(false);
    if (!rLong.ok) expect(rLong.error.code).toBe("MIME_BOUNDARY_INVALID");

    const collisionRaw = utf8Encode(
      `From: alice@example.com\r\nContent-Type: multipart/mixed; boundary="outer"\r\n\r\n` +
        `--outer\r\nContent-Type: multipart/mixed; boundary="outer-inner"\r\n\r\n` +
        `--outer-inner\r\nContent-Type: text/plain\r\n\r\nhi\r\n--outer-inner--\r\n--outer--`,
    );
    const rCol = await runHeaderAndMime(collisionRaw);
    expect(rCol.ok).toBe(false);
    if (!rCol.ok) expect(rCol.error.code).toBe("MIME_BOUNDARY_COLLISION");
  });

  it("rejects unknown Content-Transfer-Encoding and decodes base64 + quoted-printable cleanly", async () => {
    const badCte = utf8Encode(
      "From: alice@example.com\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nhi",
    );
    const rBad = await runHeaderAndMime(badCte);
    expect(rBad.ok).toBe(false);
    if (!rBad.ok) expect(rBad.error.code).toBe("MIME_UNKNOWN_CTE");

    const b64 = utf8Encode(
      "From: alice@example.com\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gV29ybGQ=",
    );
    const rB64 = await runHeaderAndMime(b64);
    expect(rB64.ok).toBe(true);
    if (rB64.ok) expect(rB64.value.mime.textBody).toBe("Hello World");

    const qp = utf8Encode(
      "From: alice@example.com\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9=\r\n!",
    );
    const rQp = await runHeaderAndMime(qp);
    expect(rQp.ok).toBe(true);
    if (rQp.ok) expect(rQp.value.mime.textBody).toBe("Café!");
  });

  it("omits body and adds unsupported_charset taint flag for non-allowlisted charsets", async () => {
    const raw = utf8Encode(
      "From: alice@example.com\r\nContent-Type: text/plain; charset=shift_jis\r\n\r\nhello",
    );
    const res = await runHeaderAndMime(raw);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.mime.textBody).toBeNull();
    expect(res.value.mime.taintFlags).toContain("unsupported_charset");
  });

  it("rejects 5x decode bomb (> 4x raw decoded/sanitized expansion)", async () => {
    // Wire-level expansion bomb: `"` in text/html escapes to `&quot;` (6x expansion > 4x cap!).
    const quotes = '"'.repeat(4096);
    const bombRaw = utf8Encode(
      `From: alice@example.com\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${quotes}`,
    );
    const bombRes = await runHeaderAndMime(bombRaw);
    expect(bombRes.ok).toBe(false);
    if (!bombRes.ok) expect(bombRes.error.code).toBe("MIME_DECODE_BOMB");

    // Also verify explicit maxDecodedBytes ceiling directly on parseMimeTree.
    const directRes = await parseMimeTree(
      [{ name: "Content-Type", value: "text/plain; charset=utf-8" }],
      utf8Encode("A".repeat(500)),
      100,
      { maxDecodedBytes: 400 },
    );
    expect(directRes.ok).toBe(false);
    if (!directRes.ok) expect(directRes.error.code).toBe("MIME_DECODE_BOMB");
  });

  it("treats message/rfc822 and message/global as opaque leaves (matching PR0 §5.4)", async () => {
    const innerMsg = "From: inner@evil.test\r\nSubject: Inner\r\n\r\nsecret inner body";
    const b = "outer-rfc822-b1";
    const raw = utf8Encode(
      `From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n` +
        `Content-Type: multipart/mixed; boundary="${b}"\r\n\r\n` +
        `--${b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOuter text\r\n` +
        `--${b}\r\nContent-Type: message/rfc822\r\n\r\n${innerMsg}\r\n` +
        `--${b}\r\nContent-Type: message/global\r\n\r\n${innerMsg}\r\n` +
        `--${b}--\r\n`,
    );
    const res = await runHeaderAndMime(raw);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    // Exactly 3 leaves: text/plain + opaque message/rfc822 + opaque message/global.
    expect(res.value.mime.leaves.map((l) => l.contentType)).toEqual([
      "text/plain",
      "message/rfc822",
      "message/global",
    ]);
    expect(res.value.mime.textBody).toBe("Outer text");
    expect(res.value.mime.attachments.length).toBe(2);
    expect(res.value.mime.attachments[0]?.declaredType).toBe("message/rfc822");
    expect(res.value.mime.attachments[1]?.declaredType).toBe("message/global");
  });

  it("sniffs binary magic bytes rather than trusting declared Content-Type", () => {
    expect(sniffContentType(utf8Encode("%PDF-1.7\n"))).toBe("application/pdf");
    expect(sniffContentType(Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a))).toBe(
      "image/png",
    );
    expect(sniffContentType(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46, 0x02))).toBe("application/x-elf");
    expect(sniffContentType(utf8Encode("plain text"))).toBe("text/plain");
  });

  it("P2-1: rejects unterminated multipart body missing closing --boundary-- delimiter", async () => {
    const raw = utf8Encode(
      'From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n' +
        'Content-Type: multipart/mixed; boundary="unterm-b"\r\n\r\n' +
        "--unterm-b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVisible part\r\n" +
        "--unterm-b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHidden trailing smuggled part",
    );
    const res = await runHeaderAndMime(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("MIME_BOUNDARY_INVALID");
  });

  it("P2-2: rejects base64 and quoted-printable CTE on multipart/* containers (only 7bit/8bit/binary allowed)", async () => {
    for (const badCte of ["base64", "quoted-printable"]) {
      const raw = utf8Encode(
        `From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n` +
          `Content-Type: multipart/mixed; boundary="cte-b"\r\n` +
          `Content-Transfer-Encoding: ${badCte}\r\n\r\n` +
          `--cte-b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--cte-b--\r\n`,
      );
      const res = await runHeaderAndMime(raw);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("MIME_UNKNOWN_CTE");
    }

    // 7bit/8bit/binary on multipart/* remain accepted
    const okRaw = utf8Encode(
      'From: alice@example.com\r\nTo: bob@agents.multimail.dev\r\n' +
        'Content-Type: multipart/mixed; boundary="cte-ok"\r\n' +
        "Content-Transfer-Encoding: 8bit\r\n\r\n" +
        "--cte-ok\r\nContent-Type: text/plain\r\n\r\nhi\r\n--cte-ok--\r\n",
    );
    expect((await runHeaderAndMime(okRaw)).ok).toBe(true);
  });

  it("P2-3: rejects duplicate boundary, charset, name, and filename MIME parameters fail-closed", async () => {
    const dupBoundary = utf8Encode(
      'From: alice@example.com\r\nContent-Type: multipart/mixed; boundary="a"; boundary="b"\r\n\r\n--a\r\n\r\nhi\r\n--a--\r\n',
    );
    const r1 = await runHeaderAndMime(dupBoundary);
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.error.code).toBe("MIME_INVALID_CONTENT_TYPE");

    const dupCharset = utf8Encode(
      'From: alice@example.com\r\nContent-Type: text/plain; charset=utf-8; charset=iso-8859-1\r\n\r\nhi',
    );
    const r2 = await runHeaderAndMime(dupCharset);
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("MIME_INVALID_CONTENT_TYPE");

    const dupName = utf8Encode(
      'From: alice@example.com\r\nContent-Type: application/octet-stream; name="a.bin"; name="b.bin"\r\n\r\nxyz',
    );
    const r3 = await runHeaderAndMime(dupName);
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.error.code).toBe("MIME_INVALID_CONTENT_TYPE");

    const dupFilename = utf8Encode(
      'From: alice@example.com\r\nContent-Type: application/octet-stream\r\n' +
        'Content-Disposition: attachment; filename="a.bin"; filename="b.bin"\r\n\r\nxyz',
    );
    const r4 = await runHeaderAndMime(dupFilename);
    expect(r4.ok).toBe(false);
    if (!r4.ok) expect(r4.error.code).toBe("MIME_INVALID_CONTENT_TYPE");
  });

  it("P2-4: decodes large base64 and quoted-printable attachments via bounded Uint8Array buffers", async () => {
    // 192 KiB binary payload encoded as base64 with CRLF wrapping every 76 chars
    const rawBin = new Uint8Array(192 * 1024);
    for (let i = 0; i < rawBin.byteLength; i += 1) {
      rawBin[i] = i & 0xff;
    }
    let binStr = "";
    for (let i = 0; i < rawBin.byteLength; i += 1) {
      binStr += String.fromCharCode(rawBin[i] ?? 0);
    }
    const b64 = btoa(binStr);
    const wrapped = b64.replace(/.{1,76}/g, "$&\r\n");
    const b64Eml = utf8Encode(
      "From: alice@example.com\r\nContent-Type: application/octet-stream\r\n" +
        `Content-Transfer-Encoding: base64\r\n\r\n${wrapped}`,
    );
    const rB64 = await runHeaderAndMime(b64Eml);
    expect(rB64.ok).toBe(true);
    if (rB64.ok) {
      expect(rB64.value.mime.attachments[0]?.size).toBe(rawBin.byteLength);
      expect(rB64.value.mime.attachments[0]?.content).toEqual(rawBin);
    }

    // Large quoted-printable payload with soft line breaks & hex escapes
    const qpLine = `${"Hello=20World=3D".repeat(4)}=\r\n`;
    const qpBody = qpLine.repeat(2000);
    const qpEml = utf8Encode(
      "From: alice@example.com\r\nContent-Type: text/plain; charset=utf-8\r\n" +
        `Content-Transfer-Encoding: quoted-printable\r\n\r\n${qpBody}`,
    );
    const rQp = await runHeaderAndMime(qpEml);
    expect(rQp.ok).toBe(true);
    if (rQp.ok) {
      expect(rQp.value.mime.textBody?.length).toBe("Hello World=".length * 4 * 2000);
    }
  });
});

describe("Strict allowlist HTML sanitizer (src/mime/html.ts)", () => {
  it("strips <script>, <style>, <form>, javascript: links, CSS url(), 1x1 remote tracking pixels, and on* handlers", () => {
    const evil =
      `<p onclick="alert(1)" style="background:url(https://exfil.test/leak)">Hello</p>` +
      `<script>fetch("https://evil.test/steal")</script>` +
      `<style>body { background-image: url(https://exfil.test/css); }</style>` +
      `<form action="https://evil.test/phish"><input name="x"></form>` +
      `<a href="javascript:alert(1)" onmouseover="boom()">Bad JS</a>` +
      `<a href="&#106;avascript:alert(2)">Entity JS</a>` +
      `<a href="http://insecure.example/x">HTTP</a>` +
      `<a href="https://safe.example/doc?a=1" onclick="evil()">Safe HTTPS</a>` +
      `<img src="https://tracker.evil.test/pixel.gif" width="1" height="1">` +
      `<svg onload="alert(3)"><script>x</script></svg>` +
      `<!-- secret comment -->` +
      `<ul><li>Item</li></ul><table><tr><td>Cell</td></tr></table>`;

    const res = sanitizeHtml(evil);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const out = res.value;
    expect(out).not.toContain("<script");
    expect(out).not.toContain("fetch(");
    expect(out).not.toContain("<style");
    expect(out).not.toContain("url(");
    expect(out).not.toContain("<form");
    expect(out).not.toContain("javascript:");
    expect(out).not.toContain("onclick");
    expect(out).not.toContain("onmouseover");
    expect(out).not.toContain("onload");
    expect(out).not.toContain("<img");
    expect(out).not.toContain("tracker.evil.test");
    expect(out).not.toContain("<svg");
    expect(out).not.toContain("secret comment");
    expect(out).not.toContain("http://insecure.example");
    // Preserves safe structure & inert HTTPS link
    expect(out).toContain("<p>Hello</p>");
    expect(out).toContain(
      '<a href="https://safe.example/doc?a=1" rel="noopener noreferrer nofollow" data-inert="true">Safe HTTPS</a>',
    );
    expect(out).toContain("<ul><li>Item</li></ul>");
    expect(out).toContain("<table><tr><td>Cell</td></tr></table>");
  });
});

describe("Attachment filename sanitization & R2 quarantine keys + sync SHA-256", () => {
  it("sanitizes ../../x, CON.txt, and 300-char names and keys R2 strictly by sha256", () => {
    const mb = parseMailboxAddr("bob@agents.multimail.dev");
    const h = parseHex32("a".repeat(64));
    if (!mb.ok || !h.ok) throw new Error("setup failed");

    const f1 = sanitizeFilename("../../x");
    expect(f1).toBe("x");
    expect(parseSafeFilename(f1).ok).toBe(true);

    const f2 = sanitizeFilename("CON.txt");
    expect(f2).toBe("_CON.txt");
    expect(parseSafeFilename(f2).ok).toBe(true);

    const longName = `${"a".repeat(300)}.pdf`;
    const f3 = sanitizeFilename(longName);
    expect(f3.length).toBeLessThanOrEqual(255);
    expect(f3.endsWith(".pdf")).toBe(true);
    expect(parseSafeFilename(f3).ok).toBe(true);

    const fEmpty = sanitizeFilename("../../../..");
    expect(fEmpty).toBe("attachment.bin");
    expect(parseSafeFilename(fEmpty).ok).toBe(true);

    const key = makeQuarantineKey(mb.value, h.value);
    expect(key).toBe(`quarantine/bob@agents.multimail.dev/${"a".repeat(64)}`);
    expect(key).not.toContain(f1);
    expect(key).not.toContain("CON");
  });

  it("sha256Sync matches WebCrypto crypto.subtle.digest byte-for-byte", async () => {
    const inputs = [
      new Uint8Array(0),
      utf8Encode("abc"),
      utf8Encode("a".repeat(55)),
      utf8Encode("a".repeat(56)),
      utf8Encode("a".repeat(63)),
      utf8Encode("a".repeat(64)),
      utf8Encode("a".repeat(65)),
      utf8Encode("MultiMail v2 audit hash chain test payload ".repeat(100)),
    ];
    for (const data of inputs) {
      const syncHex = hexEncodeLower(sha256Sync(data));
      const subtleHex = hexEncodeLower(await sha256(data));
      expect(syncHex).toBe(subtleHex);
    }
  });
});
