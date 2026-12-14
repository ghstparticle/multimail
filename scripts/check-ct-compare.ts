/**
 * Static gate: secrets, MACs, signatures, tokens, kids, nonces, and
 * security-sensitive digests must be compared with `constantTimeEqual` /
 * `constantTimeStringEqual` from `src/proof/bytes.ts`, never `===`, `!==`,
 * `==`, or `!=`.
 *
 * Walks the TypeScript AST of every `.ts` file under `src/` and `scripts/` and
 * flags any equality comparison where either operand names a sensitive value
 * (identifier, property, element key, or call argument whose camelCase /
 * snake_case / SCREAMING_CASE words include a SENSITIVE_WORDS entry or the
 * `api` + `key` pair, unless qualified by a METADATA_WORDS entry such as
 * `_LABEL` or `_VERSION`).
 *
 * Exempt (a type, presence, emptiness, or size check, not a content compare):
 * - either operand is `undefined`, `null`, a boolean, a number, a `typeof`
 *   expression, or the EMPTY string (a non-empty string literal is NOT exempt);
 * - either operand's terminal name is a shape field (`length`, `byteLength`,
 *   `kind`, `code`, `status`, `size`).
 */

import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";

const SENSITIVE_WORDS: ReadonlySet<string> = new Set([
  "secret",
  "token",
  "tok",
  "hmac",
  "mac",
  "digest",
  "hash",
  "signature",
  "sig",
  "kid",
  "keyid",
  "sha256",
  "scid",
  "nonce",
  "password",
  "seed",
  "prf",
  "apikey",
  "bearer",
]);

/**
 * A sensitive word immediately followed by one of these names metadata ABOUT
 * the secret, not the secret itself: `REQUIRED_SIG_LABEL`, `SIG_ALG`,
 * `APPROVAL_TOKEN_VERSION`, `tokenLength`.
 */
const METADATA_WORDS: ReadonlySet<string> = new Set([
  "label",
  "alg",
  "version",
  "len",
  "length",
  "size",
  "kind",
  "type",
  "name",
  "idx",
  "index",
  "count",
]);

const SHAPE_FIELDS: ReadonlySet<string> = new Set([
  "length",
  "byteLength",
  "size",
  "kind",
  "code",
  "status",
]);

const EQUALITY_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
]);

export interface CtCompareViolation {
  readonly file: string;
  readonly line: number;
  readonly text: string;
}

/** Split `preparedDigest`, `raw_sha256`, `HMACKey` into lowercase words. */
export function nameWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter((w) => w.length > 0)
    .map((w) => w.toLowerCase());
}

/**
 * True when `name` holds a SENSITIVE_WORDS entry, or the pair `api` + `key`
 * (`apiKey`, `API_KEY`, `api_key`), that is not immediately qualified by a
 * METADATA_WORDS entry. SCREAMING_CASE names get no blanket pass:
 * `env.WEBHOOK_SECRET`, `ADMIN_TOKEN`, and `SERVICE_MLDSA_SEED` are secrets.
 */
export function isSensitiveName(name: string): boolean {
  const words = nameWords(name);
  return words.some((w, i) => {
    if (SENSITIVE_WORDS.has(w)) {
      return !METADATA_WORDS.has(words[i + 1] ?? "");
    }
    if (w === "api" && words[i + 1] === "key") {
      return !METADATA_WORDS.has(words[i + 2] ?? "");
    }
    return false;
  });
}

function unwrap(expr: ts.Expression): ts.Expression {
  let cur = expr;
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isNonNullExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur)
  ) {
    cur = cur.expression;
  }
  return cur;
}

function terminalName(expr: ts.Expression): string | undefined {
  const e = unwrap(expr);
  if (ts.isIdentifier(e)) {
    return e.text;
  }
  if (ts.isPropertyAccessExpression(e)) {
    return e.name.text;
  }
  if (ts.isElementAccessExpression(e)) {
    const arg = e.argumentExpression;
    if (ts.isStringLiteralLike(arg)) {
      return arg.text;
    }
    return terminalName(e.expression);
  }
  return undefined;
}

/**
 * A comparison against one of these is a type, presence, emptiness, or size
 * check, never a content compare: `null`, `undefined`, booleans, numbers,
 * `typeof x`, the EMPTY string, or a shape field such as `.length`. A
 * non-empty string literal is NOT exempt: `token === "hardcoded"` is a
 * secret compare.
 */
function isExemptOperand(expr: ts.Expression): boolean {
  const e = unwrap(expr);
  if (
    (ts.isStringLiteralLike(e) && e.text.length === 0) ||
    ts.isNumericLiteral(e) ||
    ts.isBigIntLiteral(e) ||
    ts.isTypeOfExpression(e) ||
    e.kind === ts.SyntaxKind.NullKeyword ||
    e.kind === ts.SyntaxKind.TrueKeyword ||
    e.kind === ts.SyntaxKind.FalseKeyword ||
    (ts.isPrefixUnaryExpression(e) && ts.isNumericLiteral(e.operand)) ||
    (ts.isIdentifier(e) && e.text === "undefined")
  ) {
    return true;
  }
  const name = terminalName(e);
  return name !== undefined && SHAPE_FIELDS.has(name);
}

/** Every name an operand exposes: its terminal name, callee name, and call-argument names. */
function operandNames(expr: ts.Expression): string[] {
  const e = unwrap(expr);
  if (ts.isCallExpression(e)) {
    const out: string[] = [];
    const callee = terminalName(e.expression);
    if (callee !== undefined) {
      out.push(callee);
    }
    for (const arg of e.arguments) {
      out.push(...operandNames(arg));
    }
    return out;
  }
  if (ts.isTemplateExpression(e)) {
    return e.templateSpans.flatMap((span) => operandNames(span.expression));
  }
  const name = terminalName(e);
  return name !== undefined ? [name] : [];
}

export function findNonConstantTimeComparisons(file: string, source: string): CtCompareViolation[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const out: CtCompareViolation[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && EQUALITY_OPERATORS.has(node.operatorToken.kind)) {
      const exempt = isExemptOperand(node.left) || isExemptOperand(node.right);
      const sensitive = [...operandNames(node.left), ...operandNames(node.right)].some(isSensitiveName);
      if (!exempt && sensitive) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        out.push({ file, line: line + 1, text: node.getText(sf) });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".d.ts")) {
      out.push(full);
    }
  }
  return out;
}

export function scanRepo(root: string): CtCompareViolation[] {
  const files = ["src", "scripts"].flatMap((d) => collectTsFiles(join(root, d)));
  return files.flatMap((f) => findNonConstantTimeComparisons(relative(root, f), readFileSync(f, "utf8")));
}

const entry = process.argv[1];
if (entry !== undefined && import.meta.url === pathToFileURL(resolve(entry)).href) {
  const violations = scanRepo(process.cwd());
  for (const v of violations) {
    console.error(`${v.file}:${v.line}: non-constant-time comparison: ${v.text}`);
  }
  if (violations.length > 0) {
    console.error(
      `ERROR: ${violations.length} secret/token/MAC/digest comparison(s) use ===/!==; use constantTimeEqual or constantTimeStringEqual from src/proof/bytes.ts.`,
    );
    process.exit(1);
  }
  console.log("CONSTANT-TIME COMPARE CHECK PASSED: zero ===/!== on secrets, tokens, MACs, signatures, kids, nonces, or digests in src/ and scripts/.");
}
