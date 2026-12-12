/**
 * Tests for `mm-body-v1`, RFC 5322/2047 Subject decoding, `layr0-mm-msg-v2`
 * canonicalization, and branded core types (`src/shared/brand.ts`).
 */

import { describe, expect, it } from "vitest";
import { constantTimeEqual, hexEncodeLower, utf8Encode } from "../../src/proof/bytes.ts";
import {
  buildCanonicalMessagePreimageV4,
  canonicalizeTextBody,
  computeMessageHashV4,
  computeMmBodyV1Hash,
  decodeSubject,
  normalizeEmailAddrSpec,
} from "../../src/proof/canon.ts";
import {
  makeQuarantineKey,
  makeRawKey,
  parseAddrSpec,
  parseHex32,
  parseKid,
  parseMailboxAddr,
  parseSafeFilename,
  parseUlid,
} from "../../src/shared/brand.ts";

function decodeMimeBase64(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "");
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function decodeMimeQuotedPrintable(qp: string): Uint8Array {
  const unwrapped = qp.replace(/=\r?\n/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < unwrapped.length; i += 1) {
    if (unwrapped[i] === "=" && i + 2 < unwrapped.length) {
      bytes.push(Number.parseInt(unwrapped.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(unwrapped.charCodeAt(i));
    }
  }
  return Uint8Array.from(bytes);
}

describe("mm-body-v1 canonical body hashing", () => {
  it("produces identical hash for base64 vs quoted-printable decoded content (CTE parity)", async () => {
    const plain = "Hello Café — 100% ready!\r\nSecond line with trailing spaces   \r\n\r\n";
    const rawUtf8 = utf8Encode(plain);

    // Encode as standard base64 with MIME line wrapping
    let b64 = "";
    for (const byte of rawUtf8) b64 += String.fromCharCode(byte);
    const wrappedBase64 = btoa(b64).replace(/(.{16})/g, "$1\r\n");

    // Encode as quoted-printable with soft line breaks
    const qp = "Hello Caf=C3=A9 =E2=80=94 100% =\r\nready!\r\nSecond line with trailing spaces   \n\n";

    const fromB64 = await computeMmBodyV1Hash([
      { contentType: "text/plain; charset=utf-8", charset: "utf-8", content: decodeMimeBase64(wrappedBase64) },
    ]);
    const fromQp = await computeMmBodyV1Hash([
      { contentType: "TEXT/PLAIN", charset: "UTF-8", content: decodeMimeQuotedPrintable(qp) },
    ]);

    expect(fromB64.ok).toBe(true);
    expect(fromQp.ok).toBe(true);
    if (!fromB64.ok || !fromQp.ok) return;
    expect(hexEncodeLower(fromB64.value)).toBe(hexEncodeLower(fromQp.value));
  });

  it("distinguishes strict iso-8859-1 from windows-1252 on C1 byte 0x80", async () => {
    const bytes = Uint8Array.of(0x80);
    const latin1 = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "iso-8859-1", content: bytes },
    ]);
    const cp1252 = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "windows-1252", content: bytes },
    ]);
    const utf8Euro = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "utf-8", content: utf8Encode("€") },
    ]);
    expect(latin1.ok && cp1252.ok && utf8Euro.ok).toBe(true);
    if (!latin1.ok || !cp1252.ok || !utf8Euro.ok) return;
    expect(constantTimeEqual(cp1252.value, utf8Euro.value)).toBe(true);
    expect(constantTimeEqual(latin1.value, cp1252.value)).toBe(false);
  });

  it("changes hash when leaf order is swapped or attachment added", async () => {
    const a = { contentType: "text/plain", content: utf8Encode("part A") };
    const b = { contentType: "text/html", content: utf8Encode("<p>part B</p>") };
    const att = { contentType: "application/pdf", content: Uint8Array.of(0x25, 0x50, 0x44, 0x46) };

    const ab = await computeMmBodyV1Hash([a, b]);
    const ba = await computeMmBodyV1Hash([b, a]);
    const abAtt = await computeMmBodyV1Hash([a, b, att]);
    expect(ab.ok && ba.ok && abAtt.ok).toBe(true);
    if (!ab.ok || !ba.ok || !abAtt.ok) return;
    expect(hexEncodeLower(ab.value)).not.toBe(hexEncodeLower(ba.value));
    expect(hexEncodeLower(ab.value)).not.toBe(hexEncodeLower(abAtt.value));
  });

  it("rejects empty leaf list, multipart/* leaf, unknown charset, and mislabeled bytes", async () => {
    const empty = await computeMmBodyV1Hash([]);
    expect(empty.ok).toBe(false);
    if (!empty.ok) expect(empty.error.code).toBe("EMPTY_BODY_LEAVES");

    const mp = await computeMmBodyV1Hash([
      { contentType: "multipart/mixed; boundary=abc", content: utf8Encode("x") },
    ]);
    expect(mp.ok).toBe(false);
    if (!mp.ok) expect(mp.error.code).toBe("INVALID_CONTENT_TYPE");

    const badCs = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "shift_jis", content: utf8Encode("hi") },
    ]);
    expect(badCs.ok).toBe(false);
    if (!badCs.ok) expect(badCs.error.code).toBe("UNSUPPORTED_CHARSET");

    const badAscii = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "us-ascii", content: Uint8Array.of(0x80) },
    ]);
    expect(badAscii.ok).toBe(false);
    if (!badAscii.ok) expect(badAscii.error.code).toBe("INVALID_CHARSET_BYTES");

    const badUtf8 = await computeMmBodyV1Hash([
      { contentType: "text/plain", charset: "utf-8", content: Uint8Array.of(0xff, 0xfe) },
    ]);
    expect(badUtf8.ok).toBe(false);
    if (!badUtf8.ok) expect(badUtf8.error.code).toBe("INVALID_CHARSET_BYTES");

    // P2-1: Kelvin-sign U+212A must NOT Unicode-fold to ASCII 'k' in Content-Type!
    const kelvinCt = await computeMmBodyV1Hash([
      { contentType: "text/mar\u212Adown", content: utf8Encode("# heading") },
    ]);
    expect(kelvinCt.ok).toBe(false);
    if (!kelvinCt.ok) expect(kelvinCt.error.code).toBe("INVALID_CONTENT_TYPE");
  });

  it("normalizes empty/whitespace-only text body to empty bytes", () => {
    expect(canonicalizeTextBody("   \t \r\n\n\r")).toEqual(new Uint8Array(0));
    expect(canonicalizeTextBody("a  \nb\t\n\n")).toEqual(utf8Encode("a\r\nb\r\n"));
  });
});

describe("RFC 5322/2047 Subject decoding (§5.5)", () => {
  it("unfolds CRLF+WSP, decodes B/Q encoded-words, collapses adjacent WSP, and trims SP/HTAB", () => {
    // "Hello " + "世界" split across two adjacent B-encoded words with folded whitespace
    const folded = "  =?UTF-8?Q?Caf=C3=A9?=\r\n =?UTF-8?B?5LiW55WM?=  \t";
    const res = decodeSubject(folded);
    expect(res).toEqual({ ok: true, value: "Café世界" });

    // Preserves whitespace between plain text and encoded-word
    const mixed = "Re: =?UTF-8?Q?hello_world?= update";
    expect(decodeSubject(mixed)).toEqual({ ok: true, value: "Re: hello world update" });
  });

  it("rejects encoded-word CRLF, bare CR/LF, and NUL injection fail-closed", () => {
    // Q-encoded CRLF injection
    expect(decodeSubject("=?utf-8?Q?safe=0D=0ABcc:_evil@x.test?=").ok).toBe(false);
    // B-encoded LF injection ("a\nb" -> "YQpi")
    expect(decodeSubject("=?utf-8?B?YQpi?=").ok).toBe(false);
    // B-encoded NUL injection ("a\0b" -> "YQBi")
    expect(decodeSubject("=?utf-8?B?YQBi?=").ok).toBe(false);
    // Raw bare LF / bare CR / NUL
    expect(decodeSubject("hello\nworld").ok).toBe(false);
    expect(decodeSubject("hello\rworld").ok).toBe(false);
    expect(decodeSubject("hello\0world").ok).toBe(false);
    // Unknown charset in encoded-word
    expect(decodeSubject("=?koi8-r?B?YWJj?=").ok).toBe(false);
    // P2-1: `=?€?=` is 5 UTF-16 code units but 7 UTF-8 bytes -> must enter encoded-word parser and fail closed!
    const euroWord = decodeSubject("=?€?=");
    expect(euroWord.ok).toBe(false);
    if (!euroWord.ok) expect(euroWord.error.code).toBe("MALFORMED_SUBJECT");
  });
});

describe("layr0-mm-msg-v2 canonicalization & Brand constructors", () => {
  it("sorts To and Cc deterministically and rejects comma or CR/LF in recipients", async () => {
    const body = new Uint8Array(32).fill(0xab);
    const p1 = buildCanonicalMessagePreimageV4({
      mmMsgId: "id1@agents.multimail.dev",
      from: "Nate@Agents.MultiMail.dev",
      to: ["z@example.com", "a@example.com"],
      cc: ["c2@example.com", "c1@example.com"],
      subject: "Hi",
      iat: 1_796_740_800,
      bodySha256: body,
    });
    const p2 = buildCanonicalMessagePreimageV4({
      mmMsgId: "id1@agents.multimail.dev",
      from: "nate@agents.multimail.dev",
      to: ["a@example.com", "z@example.com"],
      cc: ["c1@example.com", "c2@example.com"],
      subject: "  Hi  ",
      iat: 1_796_740_800,
      bodySha256: body,
    });
    expect(p1).toEqual(p2);

    const commaBad = await computeMessageHashV4({
      mmMsgId: "id1@agents.multimail.dev",
      from: "nate@agents.multimail.dev",
      to: ["a@example.com,b@example.com"],
      cc: [],
      subject: "Hi",
      iat: 1_796_740_800,
      bodySha256: body,
    });
    expect(commaBad.ok).toBe(false);
  });

  it("validates all branded core types strictly", () => {
    const addr = parseAddrSpec("  Alice@Example.COM ");
    expect(addr).toEqual({ ok: true, value: "alice@example.com" });
    expect(parseAddrSpec("bad\n@example.com").ok).toBe(false);
    expect(parseAddrSpec("a@b,c@d.com").ok).toBe(false);
    // P2-1 & RFC 6531/6532 SMTPUTF8: ASCII-only lowercasing preserves non-ASCII uppercase 'Ä'
    // (does NOT fold to 'ä'), while single-label domain `Älice@x` is still rejected!
    expect(parseAddrSpec("Älice@x").ok).toBe(false);
    expect(parseAddrSpec("Älice@X.COM")).toEqual({ ok: true, value: "Älice@x.com" });
    expect(normalizeEmailAddrSpec("Älice@X.COM")).toEqual({ ok: true, value: "Älice@x.com" });

    const mbox = parseMailboxAddr("nate@agents.multimail.dev");
    const hex = parseHex32("a".repeat(64));
    const ulid = parseUlid("01JFMV2TEST000000000000001");
    expect(mbox.ok && hex.ok && ulid.ok).toBe(true);
    if (mbox.ok && hex.ok && ulid.ok) {
      expect(makeQuarantineKey(mbox.value, hex.value)).toBe(
        `quarantine/nate@agents.multimail.dev/${"a".repeat(64)}`,
      );
      expect(makeRawKey(mbox.value, ulid.value)).toBe(
        "raw/nate@agents.multimail.dev/01JFMV2TEST000000000000001.eml",
      );
    }

    expect(parseHex32("A".repeat(64)).ok).toBe(false);
    expect(parseUlid("not-a-ulid").ok).toBe(false);
    expect(parseKid("QmInvalidShort").ok).toBe(false);

    expect(parseSafeFilename("report.pdf")).toEqual({ ok: true, value: "report.pdf" });
    expect(parseSafeFilename("../../etc/passwd").ok).toBe(false);
    expect(parseSafeFilename("CON.txt").ok).toBe(false);
    expect(parseSafeFilename("a".repeat(256)).ok).toBe(false);
  });
});
