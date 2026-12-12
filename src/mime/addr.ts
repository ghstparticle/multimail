/**
 * Strict RFC 5322 `addr-spec`, `mailbox`, `mailbox-list`, and `address-list` parser.
 *
 * Security invariants:
 * - Rejects group syntax (`group: a@b.com;`) in `From` (`allowGroup: false`).
 * - Rejects RFC 5322 obsolete forms (`obs-route` `<@hop:u@d>`, `obs-local-part` /
 *   `obs-domain` with unquoted whitespace around `.`, domain literals `[...]`,
 *   empty list elements `,,` or trailing/leading commas, and comments inside addr-spec).
 * - Decodes RFC 2047 encoded-words in display-names using the shared `decodeSubject`
 *   primitive from `src/proof/canon.ts` (zero duplication, rejects CR/LF/NUL).
 * - Returns exclusively branded `AddrSpec` values validated via `parseAddrSpec`.
 */

import { trimAsciiSpHtab } from "../proof/bytes.ts";
import { decodeSubject } from "../proof/canon.ts";
import { parseAddrSpec, type AddrSpec } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";

export interface ParsedMailbox {
  readonly addr: AddrSpec;
  readonly displayName?: string | undefined;
}

export type AddrParseErrorCode =
  | "INVALID_ADDR_SPEC"
  | "GROUP_SYNTAX_FORBIDDEN"
  | "OBS_FORM_FORBIDDEN"
  | "INVALID_MAILBOX_LIST"
  | "INVALID_DISPLAY_NAME";

export type AddrParseError = {
  readonly code: AddrParseErrorCode;
  readonly message: string;
};

export interface ParseMailboxListOptions {
  /** Allow RFC 5322 `group` syntax (`name: [mailbox-list];`). MUST be `false` for `From`. */
  readonly allowGroup?: boolean | undefined;
  /** Allow an empty header value (e.g. empty `To` / `Cc` or empty group `undisclosed-recipients:;`). */
  readonly allowEmpty?: boolean | undefined;
}

function hasCrLfNulOrCtrl(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c === 0x00 || c === 0x0d || c === 0x0a || (c < 0x20 && c !== 0x09) || c === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Split a string by a single-character ASCII delimiter outside double-quoted strings.
 * Rejects unclosed quotes, comments `(...)` outside quotes, and obsolete quoted-pair control bytes.
 */
function splitOutsideQuotes(
  input: string,
  delimiter: string,
): Result<readonly string[], AddrParseError> {
  const parts: string[] = [];
  let inQuotes = false;
  let start = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === undefined) {
      break;
    }
    if (inQuotes) {
      if (ch === "\\") {
        if (i + 1 >= input.length) {
          return err({
            code: "INVALID_MAILBOX_LIST",
            message: "dangling backslash in quoted display-name",
          });
        }
        const nextCode = input.charCodeAt(i + 1);
        // Reject obs-qp (NUL, CR, LF, other control chars except HTAB/SP/VCHAR).
        if (nextCode < 0x20 && nextCode !== 0x09) {
          return err({
            code: "OBS_FORM_FORBIDDEN",
            message: "obsolete control-char quoted-pair is forbidden",
          });
        }
        if (nextCode === 0x7f) {
          return err({
            code: "OBS_FORM_FORBIDDEN",
            message: "DEL in quoted-pair is forbidden",
          });
        }
        i += 1;
        continue;
      }
      if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === "(" || ch === ")") {
      return err({
        code: "OBS_FORM_FORBIDDEN",
        message: "RFC 5322 comments are forbidden in strict address headers",
      });
    } else if (ch === delimiter) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }

  if (inQuotes) {
    return err({
      code: "INVALID_DISPLAY_NAME",
      message: "unclosed quoted-string in address header",
    });
  }

  parts.push(input.slice(start));
  return ok(parts);
}

/**
 * Locate the first unquoted occurrence of `target` in `input`, or `-1`.
 */
function findUnquotedChar(input: string, target: string): number {
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === target) {
      return i;
    }
  }
  return -1;
}

/**
 * Parse and validate an RFC 5322 `display-name` (atoms, RFC 2047 encoded-words,
 * or quoted-strings). Rejects `obs-phrase` unquoted dots (`.`) and control bytes.
 */
function parseDisplayName(raw: string): Result<string | undefined, AddrParseError> {
  const trimmed = trimAsciiSpHtab(raw);
  if (trimmed.length === 0) {
    return ok(undefined);
  }

  let out = "";
  let i = 0;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === undefined) {
      break;
    }
    if (ch === '"') {
      // Quoted-string
      i += 1;
      let q = "";
      let closed = false;
      while (i < trimmed.length) {
        const qc = trimmed[i];
        if (qc === "\\") {
          const next = trimmed[i + 1];
          if (next === undefined) {
            return err({
              code: "INVALID_DISPLAY_NAME",
              message: "dangling escape in quoted display-name",
            });
          }
          const code = next.charCodeAt(0);
          if ((code < 0x20 && code !== 0x09) || code === 0x7f) {
            return err({
              code: "OBS_FORM_FORBIDDEN",
              message: "obsolete control-char escape in display-name",
            });
          }
          q += next;
          i += 2;
        } else if (qc === '"') {
          closed = true;
          i += 1;
          break;
        } else {
          q += qc ?? "";
          i += 1;
        }
      }
      if (!closed) {
        return err({
          code: "INVALID_DISPLAY_NAME",
          message: "unclosed quoted-string in display-name",
        });
      }
      out += q;
    } else if (ch === " " || ch === "\t") {
      while (i < trimmed.length && (trimmed[i] === " " || trimmed[i] === "\t")) {
        i += 1;
      }
      out += " ";
    } else {
      // Unquoted atom / encoded-word: reject obs-phrase bare `.` and specials `< > [ ] : ; @ ,`
      const start = i;
      while (
        i < trimmed.length &&
        trimmed[i] !== " " &&
        trimmed[i] !== "\t" &&
        trimmed[i] !== '"'
      ) {
        const c = trimmed[i] ?? "";
        if (c === ".") {
          return err({
            code: "OBS_FORM_FORBIDDEN",
            message: "unquoted dot in display-name (obs-phrase) is forbidden",
          });
        }
        if (
          c === "<" ||
          c === ">" ||
          c === "[" ||
          c === "]" ||
          c === ":" ||
          c === ";" ||
          c === "@" ||
          c === "," ||
          c === "\\" ||
          c === "(" ||
          c === ")"
        ) {
          return err({
            code: "INVALID_DISPLAY_NAME",
            message: `forbidden unquoted special '${c}' in display-name`,
          });
        }
        i += 1;
      }
      const token = trimmed.slice(start, i);
      out += token;
    }
  }

  // Decode RFC 2047 encoded-words via the shared canonical subject decoder.
  const decoded = decodeSubject(out);
  if (!decoded.ok) {
    return err({
      code: "INVALID_DISPLAY_NAME",
      message: `invalid RFC 2047 display-name: ${decoded.error.message}`,
    });
  }
  return ok(decoded.value.length > 0 ? decoded.value : undefined);
}

/**
 * Parse a single RFC 5322 `mailbox` (`name-addr` or bare `addr-spec`).
 * Rejects group syntax, obs-route, obs-local-part, obs-domain, domain literals, and comments.
 */
export function parseSingleMailbox(raw: string): Result<ParsedMailbox, AddrParseError> {
  if (hasCrLfNulOrCtrl(raw)) {
    return err({
      code: "INVALID_ADDR_SPEC",
      message: "mailbox contains forbidden control character",
    });
  }

  // Validate quotes & reject comments before inspecting angle brackets.
  const check = splitOutsideQuotes(raw, "\u0000");
  if (!check.ok) {
    return check;
  }

  const trimmed = trimAsciiSpHtab(raw);
  if (trimmed.length === 0) {
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: "empty mailbox entry",
    });
  }

  const ltIdx = findUnquotedChar(trimmed, "<");
  const gtIdx = findUnquotedChar(trimmed, ">");

  if (ltIdx >= 0 || gtIdx >= 0) {
    if (ltIdx < 0 || gtIdx < 0 || gtIdx <= ltIdx) {
      return err({
        code: "INVALID_ADDR_SPEC",
        message: "mismatched angle brackets in mailbox",
      });
    }
    const trailing = trimAsciiSpHtab(trimmed.slice(gtIdx + 1));
    if (trailing.length > 0) {
      return err({
        code: "INVALID_ADDR_SPEC",
        message: "unexpected trailing tokens after angle-addr",
      });
    }
    const displayRaw = trimmed.slice(0, ltIdx);
    // Reject group delimiters (`:` or `;`) outside angle brackets.
    if (findUnquotedChar(displayRaw, ":") >= 0 || findUnquotedChar(displayRaw, ";") >= 0) {
      return err({
        code: "GROUP_SYNTAX_FORBIDDEN",
        message: "group syntax is forbidden in mailbox",
      });
    }
    const innerRaw = trimmed.slice(ltIdx + 1, gtIdx);
    // Reject obs-route (`<@hop.example:user@domain.example>`) and whitespace/nested brackets inside `<...>`.
    if (innerRaw.startsWith("@") || innerRaw.includes(":")) {
      return err({
        code: "OBS_FORM_FORBIDDEN",
        message: "obsolete source route (obs-route) is forbidden",
      });
    }
    if (innerRaw.includes("<") || innerRaw.includes(">") || innerRaw.includes("[") || innerRaw.includes("]")) {
      return err({
        code: "OBS_FORM_FORBIDDEN",
        message: "domain literal or nested angle brackets are forbidden",
      });
    }
    if (/[ \t]/.test(innerRaw)) {
      return err({
        code: "OBS_FORM_FORBIDDEN",
        message: "whitespace inside angle-addr (obs-local-part/obs-domain) is forbidden",
      });
    }

    const addrRes = parseAddrSpec(innerRaw);
    if (!addrRes.ok) {
      return err({
        code: "INVALID_ADDR_SPEC",
        message: addrRes.error.message,
      });
    }

    const displayRes = parseDisplayName(displayRaw);
    if (!displayRes.ok) {
      return displayRes;
    }

    return ok(
      displayRes.value !== undefined
        ? { addr: addrRes.value, displayName: displayRes.value }
        : { addr: addrRes.value },
    );
  }

  // Reject unquoted group delimiters (`:` or `;`) in bare single mailbox.
  if (findUnquotedChar(trimmed, ":") >= 0 || findUnquotedChar(trimmed, ";") >= 0) {
    return err({
      code: "GROUP_SYNTAX_FORBIDDEN",
      message: "group syntax is forbidden in mailbox",
    });
  }

  // Bare addr-spec: reject domain literals, obs whitespace, and quotes.
  if (trimmed.includes("[") || trimmed.includes("]")) {
    return err({
      code: "OBS_FORM_FORBIDDEN",
      message: "domain literal is forbidden",
    });
  }
  if (/[ \t]/.test(trimmed)) {
    return err({
      code: "OBS_FORM_FORBIDDEN",
      message: "whitespace in bare addr-spec (obs-local-part/obs-domain) is forbidden",
    });
  }
  const addrRes = parseAddrSpec(trimmed);
  if (!addrRes.ok) {
    return err({
      code: "INVALID_ADDR_SPEC",
      message: addrRes.error.message,
    });
  }
  return ok({ addr: addrRes.value });
}

/**
 * Parse an RFC 5322 `mailbox-list` (or `address-list` when `allowGroup: true`).
 * Rejects obs-forms, empty list elements (`a@b.com,,c@d.com`), leading/trailing commas,
 * and group syntax unless `allowGroup: true`.
 */
export function parseMailboxList(
  raw: string,
  options?: ParseMailboxListOptions,
): Result<readonly ParsedMailbox[], AddrParseError> {
  const allowGroup = options?.allowGroup ?? false;
  const allowEmpty = options?.allowEmpty ?? false;

  if (hasCrLfNulOrCtrl(raw)) {
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: "address list contains forbidden control character",
    });
  }

  const trimmed = trimAsciiSpHtab(raw);
  if (trimmed.length === 0) {
    if (allowEmpty) {
      return ok([]);
    }
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: "mailbox-list cannot be empty",
    });
  }

  // Walk character-by-character so group semicolons delimit group addresses cleanly.
  const mailboxes: ParsedMailbox[] = [];
  let inQuotes = false;
  let inGroup = false;
  let segStart = 0;

  // First validate quotes & reject comments across the entire input.
  const precheck = splitOutsideQuotes(trimmed, "\u0000");
  if (!precheck.ok) {
    return precheck;
  }

  const pushMailboxSegment = (segment: string): Result<void, AddrParseError> => {
    const parsed = parseSingleMailbox(segment);
    if (!parsed.ok) {
      return parsed;
    }
    mailboxes.push(parsed.value);
    return ok(undefined);
  };

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (inQuotes) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      continue;
    }
    if (ch === ":") {
      if (!allowGroup) {
        return err({
          code: "GROUP_SYNTAX_FORBIDDEN",
          message: "group syntax is forbidden in this header",
        });
      }
      if (inGroup) {
        return err({
          code: "INVALID_MAILBOX_LIST",
          message: "nested group syntax is forbidden",
        });
      }
      const groupName = trimAsciiSpHtab(trimmed.slice(segStart, i));
      if (groupName.length === 0) {
        return err({
          code: "INVALID_MAILBOX_LIST",
          message: "group syntax missing display-name",
        });
      }
      const dnRes = parseDisplayName(groupName);
      if (!dnRes.ok) {
        return dnRes;
      }
      inGroup = true;
      segStart = i + 1;
      continue;
    }
    if (ch === ";") {
      if (!allowGroup || !inGroup) {
        return err({
          code: "GROUP_SYNTAX_FORBIDDEN",
          message: "unexpected ';' outside allowed group syntax",
        });
      }
      const innerTail = trimAsciiSpHtab(trimmed.slice(segStart, i));
      if (innerTail.length > 0) {
        const res = pushMailboxSegment(innerTail);
        if (!res.ok) {
          return res;
        }
      }
      inGroup = false;
      // After `;`, only optional WSP followed by end-of-string or `,` is valid.
      let nextPos = i + 1;
      while (nextPos < trimmed.length && (trimmed[nextPos] === " " || trimmed[nextPos] === "\t")) {
        nextPos += 1;
      }
      if (nextPos < trimmed.length) {
        if (trimmed[nextPos] !== ",") {
          return err({
            code: "INVALID_MAILBOX_LIST",
            message: "expected ',' or end of header after group ';'",
          });
        }
        const afterComma = trimAsciiSpHtab(trimmed.slice(nextPos + 1));
        if (afterComma.length === 0) {
          return err({
            code: "OBS_FORM_FORBIDDEN",
            message: "trailing comma in address-list is forbidden",
          });
        }
        i = nextPos;
        segStart = nextPos + 1;
      } else {
        segStart = trimmed.length;
        i = trimmed.length;
      }
      continue;
    }
    if (ch === ",") {
      const seg = trimmed.slice(segStart, i);
      if (trimAsciiSpHtab(seg).length === 0) {
        return err({
          code: "OBS_FORM_FORBIDDEN",
          message: "empty element or consecutive commas in address-list (obs-mbox-list) is forbidden",
        });
      }
      const res = pushMailboxSegment(seg);
      if (!res.ok) {
        return res;
      }
      segStart = i + 1;
      if (trimAsciiSpHtab(trimmed.slice(segStart)).length === 0) {
        return err({
          code: "OBS_FORM_FORBIDDEN",
          message: "trailing comma in address-list is forbidden",
        });
      }
    }
  }

  if (inGroup) {
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: "unterminated group address (missing ';')",
    });
  }

  if (segStart < trimmed.length) {
    const tail = trimmed.slice(segStart);
    const res = pushMailboxSegment(tail);
    if (!res.ok) {
      return res;
    }
  }

  if (mailboxes.length === 0 && !allowEmpty) {
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: "mailbox-list yielded zero addresses",
    });
  }

  return ok(mailboxes);
}

/**
 * Parse a strict RFC 5322 `From` header: rejects group syntax, rejects obs-forms,
 * and requires exactly one valid mailbox (prevents multi-From spoofing).
 */
export function parseFromHeader(raw: string): Result<ParsedMailbox, AddrParseError> {
  const listRes = parseMailboxList(raw, { allowGroup: false, allowEmpty: false });
  if (!listRes.ok) {
    return listRes;
  }
  const first = listRes.value[0];
  if (listRes.value.length !== 1 || first === undefined) {
    return err({
      code: "INVALID_MAILBOX_LIST",
      message: `From header must contain exactly one mailbox, got ${listRes.value.length}`,
    });
  }
  return ok(first);
}

export function extractAddrSpecs(list: readonly ParsedMailbox[]): readonly AddrSpec[] {
  return list.map((m) => m.addr);
}
