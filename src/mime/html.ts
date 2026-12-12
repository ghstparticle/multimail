/**
 * Strict allowlist HTML sanitizer for inbound email `text/html` parts (R-I8).
 *
 * Security model (fail-closed allowlist):
 * - Allowed tags ONLY: `p`, `br`, `a`, `ul`, `ol`, `li`, `table`, `thead`,
 *   `tbody`, `tfoot`, `tr`, `th`, `td`, `blockquote`, `pre`, `code`, `strong`,
 *   `b`, `em`, `i`, `h1`..`h6`, `hr`, `div`, `span`.
 * - Dropped WITH subtree content: `script`, `style`, `form`, `iframe`, `object`,
 *   `embed`, `svg`, `math`, `template`, `noscript`, `head`, `title`, `textarea`,
 *   `select`, `button`, `input`, `applet`, `frame`, `frameset`.
 * - Dropped void/media/tracking tags: `img`, `picture`, `source`, `video`,
 *   `audio`, `link`, `meta`, `base`, `area`, `track`, `param` (eliminates remote
 *   images and 1×1 tracking pixels).
 * - Attributes: ALL attributes stripped on every element (eliminating all `on*`
 *   event handlers, `style="...url()..."` CSS exfil, `src`, `srcset`, `formaction`,
 *   etc.), EXCEPT `href` on `<a>` which is accepted ONLY when it parses cleanly as
 *   `https:` and is rewritten as an inert link (`href="https://..." rel="noopener noreferrer nofollow" data-inert="true"`).
 * - HTML comments, processing instructions, CDATA, and DOCTYPE are stripped.
 * - Enforces an explicit output byte cap to prevent entity/escaping expansion bombs.
 */

import { asciiLowerCase, utf8ByteLength } from "../proof/bytes.ts";
import { err, ok, type Result } from "../shared/result.ts";

const ALLOWED_TAGS = new Set<string>([
  "p",
  "br",
  "a",
  "ul",
  "ol",
  "li",
  "table",
  "thead",
  "tbody",
  "tfoot",
  "tr",
  "th",
  "td",
  "blockquote",
  "pre",
  "code",
  "strong",
  "b",
  "em",
  "i",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hr",
  "div",
  "span",
]);

const VOID_ALLOWED_TAGS = new Set<string>(["br", "hr"]);

const STRIP_SUBTREE_TAGS = new Set<string>([
  "script",
  "style",
  "form",
  "iframe",
  "object",
  "embed",
  "svg",
  "math",
  "template",
  "noscript",
  "head",
  "title",
  "textarea",
  "select",
  "button",
  "input",
  "applet",
  "frame",
  "frameset",
]);

export type HtmlSanitizeError = {
  readonly code: "HTML_OUTPUT_LIMIT_EXCEEDED";
  readonly message: string;
};

export interface HtmlSanitizeOptions {
  /** Maximum UTF-8 byte length of the sanitized output (defaults to 512 KiB). */
  readonly maxOutputBytes?: number | undefined;
}

const DEFAULT_MAX_HTML_OUTPUT_BYTES = 512 * 1024;

function escapeHtmlText(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    switch (ch) {
      case "&":
        out += "&amp;";
        break;
      case "<":
        out += "&lt;";
        break;
      case ">":
        out += "&gt;";
        break;
      case '"':
        out += "&quot;";
        break;
      case "'":
        out += "&#39;";
        break;
      default:
        out += ch ?? "";
        break;
    }
  }
  return out;
}

function escapeHtmlAttr(value: string): string {
  return escapeHtmlText(value);
}

/**
 * Decode basic HTML character references in attribute values so obfuscated schemes
 * like `&#106;avascript:` or `java&#x09;script:` are resolved BEFORE URL validation.
 */
function decodeBasicEntities(raw: string): string {
  return raw.replace(
    /&(?:#(\d{1,7})|#x([0-9a-fA-F]{1,6})|(amp|lt|gt|quot|apos|colon|tab|newline));?/gi,
    (full, dec: string | undefined, hex: string | undefined, named: string | undefined) => {
      if (dec !== undefined) {
        const cp = Number.parseInt(dec, 10);
        if (cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      if (hex !== undefined) {
        const cp = Number.parseInt(hex, 16);
        if (cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      if (named !== undefined) {
        switch (asciiLowerCase(named)) {
          case "amp":
            return "&";
          case "lt":
            return "<";
          case "gt":
            return ">";
          case "quot":
            return '"';
          case "apos":
            return "'";
          case "colon":
            return ":";
          case "tab":
            return "\t";
          case "newline":
            return "\n";
          default:
            return full;
        }
      }
      return full;
    },
  );
}

/**
 * Validate and normalize an `<a href="...">` value.
 * ONLY `https://` URLs are allowed; `javascript:`, `data:`, `vbscript:`, `http:`,
 * `mailto:`, relative URLs, and control-char-smuggled schemes are rejected.
 */
function sanitizeHttpsHref(rawValue: string): string | undefined {
  const decoded = decodeBasicEntities(rawValue);
  // Strip ASCII whitespace/control characters that browsers ignore inside URL schemes
  // (e.g. "java\tscript:", "\x00javascript:"), then reject if any control chars remain.
  let trimmed = decoded.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return undefined;
    }
  }
  // Must explicitly begin with `https://` (case-insensitive) to reject relative or protocol-relative URLs.
  if (!asciiLowerCase(trimmed).startsWith("https://")) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") {
      return undefined;
    }
    // Reject embedded credentials in href URLs.
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return undefined;
    }
    trimmed = parsed.toString();
    return trimmed;
  } catch {
    return undefined;
  }
}

interface ParsedTagAttrs {
  readonly href?: string | undefined;
}

/**
 * Parse raw attribute slice of an HTML open tag and extract ONLY `href` (for `<a>`).
 * Every other attribute (`on*`, `style`, `src`, `formaction`, etc.) is ignored.
 */
function extractSafeAnchorHref(attrSlice: string): ParsedTagAttrs {
  let i = 0;
  let href: string | undefined;

  while (i < attrSlice.length) {
    // Skip whitespace and `/`
    while (i < attrSlice.length) {
      const c = attrSlice.charCodeAt(i);
      if (c <= 0x20 || c === 0x2f /* / */) {
        i += 1;
      } else {
        break;
      }
    }
    if (i >= attrSlice.length) {
      break;
    }

    // Read attribute name
    const nameStart = i;
    while (i < attrSlice.length) {
      const c = attrSlice.charCodeAt(i);
      if (c <= 0x20 || c === 0x3d /* = */ || c === 0x2f /* / */ || c === 0x3e /* > */) {
        break;
      }
      i += 1;
    }
    const attrName = asciiLowerCase(attrSlice.slice(nameStart, i));

    // Skip whitespace
    while (i < attrSlice.length && attrSlice.charCodeAt(i) <= 0x20) {
      i += 1;
    }

    let attrVal = "";
    if (i < attrSlice.length && attrSlice[i] === "=") {
      i += 1;
      while (i < attrSlice.length && attrSlice.charCodeAt(i) <= 0x20) {
        i += 1;
      }
      if (i < attrSlice.length && (attrSlice[i] === '"' || attrSlice[i] === "'")) {
        const quote = attrSlice[i];
        i += 1;
        const valStart = i;
        while (i < attrSlice.length && attrSlice[i] !== quote) {
          i += 1;
        }
        attrVal = attrSlice.slice(valStart, i);
        if (i < attrSlice.length && attrSlice[i] === quote) {
          i += 1;
        }
      } else {
        const valStart = i;
        while (i < attrSlice.length && attrSlice.charCodeAt(i) > 0x20 && attrSlice[i] !== ">") {
          i += 1;
        }
        attrVal = attrSlice.slice(valStart, i);
      }
    }

    if (attrName === "href" && href === undefined) {
      href = sanitizeHttpsHref(attrVal);
    }
  }

  return href !== undefined ? { href } : {};
}

/**
 * Find the closing `>` of an HTML tag respecting single/double quoted attributes.
 */
function findTagEnd(html: string, startAfterLt: number): number {
  let quote: string | undefined;
  for (let i = startAfterLt; i < html.length; i += 1) {
    const ch = html[i];
    if (quote !== undefined) {
      if (ch === quote) {
        quote = undefined;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      return i;
    }
  }
  return -1;
}

/**
 * Sanitize untrusted HTML strictly against the MultiMail v2 allowlist.
 */
export function sanitizeHtml(
  input: string,
  options?: HtmlSanitizeOptions,
): Result<string, HtmlSanitizeError> {
  const maxOutputBytes = options?.maxOutputBytes ?? DEFAULT_MAX_HTML_OUTPUT_BYTES;
  let out = "";
  let outBytes = 0;

  const append = (chunk: string): Result<void, HtmlSanitizeError> => {
    if (chunk.length === 0) {
      return ok(undefined);
    }
    const chunkBytes = utf8ByteLength(chunk);
    if (outBytes + chunkBytes > maxOutputBytes) {
      return err({
        code: "HTML_OUTPUT_LIMIT_EXCEEDED",
        message: `sanitized HTML exceeded ${maxOutputBytes}-byte output limit`,
      });
    }
    out += chunk;
    outBytes += chunkBytes;
    return ok(undefined);
  };

  const openStack: string[] = [];
  const suppressedStack: string[] = [];

  let i = 0;
  while (i < input.length) {
    const lt = input.indexOf("<", i);
    if (lt < 0) {
      if (suppressedStack.length === 0) {
        const res = append(escapeHtmlText(input.slice(i)));
        if (!res.ok) return res;
      }
      break;
    }

    // Emit text preceding `<`
    if (lt > i && suppressedStack.length === 0) {
      const res = append(escapeHtmlText(input.slice(i, lt)));
      if (!res.ok) return res;
    }

    // Strip HTML comments `<!-- ... -->`
    if (input.startsWith("<!--", lt)) {
      const endComment = input.indexOf("-->", lt + 4);
      i = endComment >= 0 ? endComment + 3 : input.length;
      continue;
    }

    // Strip CDATA `<![CDATA[ ... ]]>`
    if (input.startsWith("<![CDATA[", lt)) {
      const endCdata = input.indexOf("]]>", lt + 9);
      i = endCdata >= 0 ? endCdata + 3 : input.length;
      continue;
    }

    // Strip DOCTYPE / declarations `<!...>` and processing instructions `<?...?>`
    const nextChar = input[lt + 1];
    if (nextChar === "!" || nextChar === "?") {
      const endDecl = input.indexOf(">", lt + 2);
      i = endDecl >= 0 ? endDecl + 1 : input.length;
      continue;
    }

    const gt = findTagEnd(input, lt + 1);
    if (gt < 0) {
      // Unclosed `<` — treat remainder as escaped text if not inside suppressed subtree.
      if (suppressedStack.length === 0) {
        const res = append(escapeHtmlText(input.slice(lt)));
        if (!res.ok) return res;
      }
      break;
    }

    const rawTagInner = input.slice(lt + 1, gt);
    i = gt + 1;

    const trimmedInner = rawTagInner.trim();
    if (trimmedInner.length === 0) {
      continue;
    }

    const isClosing = trimmedInner.startsWith("/");
    const body = isClosing ? trimmedInner.slice(1).trim() : trimmedInner;

    // Extract tag name (`[A-Za-z][A-Za-z0-9-]*`)
    let nameEnd = 0;
    while (nameEnd < body.length) {
      const c = body.charCodeAt(nameEnd);
      const isAlphaNum =
        (c >= 0x41 && c <= 0x5a) ||
        (c >= 0x61 && c <= 0x7a) ||
        (c >= 0x30 && c <= 0x39) ||
        c === 0x2d;
      if (!isAlphaNum) {
        break;
      }
      nameEnd += 1;
    }
    const tagName = asciiLowerCase(body.slice(0, nameEnd));
    if (tagName.length === 0) {
      continue;
    }

    // Handle suppressed subtree tags (e.g. `<script>`, `<style>`, `<form>`, `<svg>`).
    if (suppressedStack.length > 0) {
      if (isClosing) {
        const idx = suppressedStack.lastIndexOf(tagName);
        if (idx >= 0) {
          suppressedStack.length = idx;
        }
      } else if (STRIP_SUBTREE_TAGS.has(tagName) && !body.endsWith("/")) {
        // Void suppressed tags like `<input>` don't push onto stack.
        if (tagName !== "input") {
          suppressedStack.push(tagName);
        }
      }
      continue;
    }

    if (STRIP_SUBTREE_TAGS.has(tagName)) {
      if (!isClosing && !body.endsWith("/") && tagName !== "input") {
        suppressedStack.push(tagName);
      }
      continue;
    }

    if (!ALLOWED_TAGS.has(tagName)) {
      // Unknown or disallowed tag (`img`, `video`, `meta`, `link`, etc.): drop tag cleanly.
      continue;
    }

    if (isClosing) {
      if (VOID_ALLOWED_TAGS.has(tagName)) {
        continue;
      }
      const stackIdx = openStack.lastIndexOf(tagName);
      if (stackIdx >= 0) {
        while (openStack.length > stackIdx) {
          const popped = openStack.pop();
          if (popped !== undefined) {
            const res = append(`</${popped}>`);
            if (!res.ok) return res;
          }
        }
      }
      continue;
    }

    if (VOID_ALLOWED_TAGS.has(tagName)) {
      const res = append(`<${tagName}>`);
      if (!res.ok) return res;
      continue;
    }

    const attrSlice = body.slice(nameEnd);
    let openMarkup: string;
    if (tagName === "a") {
      const attrs = extractSafeAnchorHref(attrSlice);
      if (attrs.href !== undefined) {
        openMarkup = `<a href="${escapeHtmlAttr(attrs.href)}" rel="noopener noreferrer nofollow" data-inert="true">`;
      } else {
        openMarkup = `<a data-inert="true">`;
      }
    } else {
      openMarkup = `<${tagName}>`;
    }

    const res = append(openMarkup);
    if (!res.ok) return res;
    if (!body.endsWith("/")) {
      openStack.push(tagName);
    } else {
      const closeRes = append(`</${tagName}>`);
      if (!closeRes.ok) return closeRes;
    }
  }

  // Close any unclosed allowed tags in LIFO order.
  while (openStack.length > 0) {
    const popped = openStack.pop();
    if (popped !== undefined) {
      const res = append(`</${popped}>`);
      if (!res.ok) return res;
    }
  }

  return ok(out);
}
