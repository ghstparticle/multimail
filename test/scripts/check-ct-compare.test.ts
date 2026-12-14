/**
 * Regression tests for `scripts/check-ct-compare.ts`, the static gate that
 * forbids `===` / `!==` / `==` / `!=` on secrets, tokens, MACs, signatures,
 * kids, nonces, and security-sensitive digests, plus the publish boundary:
 * this repo is a private Cloudflare Workers deployment with no npm package
 * and no npm publish step, so no npm-pack secret scan is needed.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  findNonConstantTimeComparisons,
  isSensitiveName,
  nameWords,
  scanRepo,
} from "../../scripts/check-ct-compare.ts";
import { constantTimeEqual } from "../../src/proof/bytes.ts";

function flagged(snippet: string): boolean {
  return findNonConstantTimeComparisons("snippet.ts", snippet).length > 0;
}

describe("check-ct-compare static gate", () => {
  it("splits camelCase, snake_case, and acronyms into words", () => {
    expect(nameWords("preparedDigest")).toEqual(["prepared", "digest"]);
    expect(nameWords("raw_sha256")).toEqual(["raw", "sha256"]);
    expect(nameWords("HMACKey")).toEqual(["hmac", "key"]);
  });

  it.each([
    "if (approval.preparedDigest !== expected) {}",
    "if (expectedMac === suppliedMac) {}",
    "const ok = token == provided;",
    "const bad = signature != other;",
    "if (rec['prepared_digest'] !== d) {}",
    "if (hexEncodeLower(computedHash) === entry) {}",
    "if (sha256Hex === lockValue) {}",
    "if (kid === claimed) {}",
    "if ((secret as string) === input) {}",
    "if (nonce === seenNonce) {}",
    "if (x.scid !== y) {}",
    "if (provided === env.WEBHOOK_SECRET) {}",
    "if (tok === env.ADMIN_TOKEN) {}",
    "if (reqKey === env.API_KEY) {}",
    "if (env.APPROVAL_HMAC_SECRET !== candidate) {}",
    "if (seed === SERVICE_MLDSA_SEED) {}",
    "if (apiKey === supplied) {}",
    "if (bearerToken === supplied) {}",
    "if (token === 'abc') {}",
    "if (token === `abc`) {}",
    "if (ADMIN_TOKEN_V2 === x) {}",
  ])("flags non-constant-time comparison: %s", (snippet) => {
    expect(flagged(snippet)).toBe(true);
  });

  it.each([
    "if (constantTimeStringEqual(approval.preparedDigest, expected)) {}",
    "if (token.length === 0) {}",
    "if (mac.byteLength !== 32) {}",
    "if (digest === undefined) {}",
    "if (secret === null) {}",
    "if (typeof token !== 'string') {}",
    "if (ver !== APPROVAL_TOKEN_VERSION) {}",
    "if (tokRes.error.code === 'APPROVAL_SECRET_UNAVAILABLE') {}",
    "if (label === REQUIRED_SIG_LABEL) {}",
    "if (mailbox !== expectedMailbox) {}",
    "if (seq !== expectedSeq) {}",
    "if (hashIdx === -1) {}",
    "if (token === '') {}",
    "if (methodVal !== WEBVH_METHOD_V1) {}",
    "if (actionKind !== EMAIL_SEND_ACTION_KIND_V1) {}",
    "if (label === REQUIRED_SIG_LABEL) {}",
    "if (ver !== APPROVAL_TOKEN_VERSION) {}",
    "if (alg !== REQUIRED_SIG_ALG) {}",
  ])("allows safe comparison: %s", (snippet) => {
    expect(flagged(snippet)).toBe(false);
  });

  it("SCREAMING_CASE secrets are sensitive; qualified protocol tags are not", () => {
    for (const n of ["WEBHOOK_SECRET", "ADMIN_TOKEN", "API_KEY", "SERVICE_MLDSA_SEED", "apiKey", "bearerToken"]) {
      expect(isSensitiveName(n)).toBe(true);
    }
    for (const n of ["WEBVH_METHOD_V1", "EMAIL_SEND_ACTION_KIND_V1", "REQUIRED_SIG_LABEL", "API_KEY_LENGTH"]) {
      expect(isSensitiveName(n)).toBe(false);
    }
  });

  it("reports file and line of each violation", () => {
    const res = findNonConstantTimeComparisons("f.ts", "const a = 1;\nif (hmac === x) {}\n");
    expect(res).toEqual([{ file: "f.ts", line: 2, text: "hmac === x" }]);
  });

  it("the repository's src/ and scripts/ have zero violations", () => {
    expect(scanRepo(process.cwd())).toEqual([]);
  });

  it("check:forbidden runs the constant-time compare gate", () => {
    const forbidden = readFileSync(join(process.cwd(), "scripts", "check-forbidden.sh"), "utf8");
    expect(forbidden).toContain("bun scripts/check-ct-compare.ts");
  });
});

describe("constantTimeEqual portable fallback (Node: no crypto.subtle.timingSafeEqual)", () => {
  it("runs the JS accumulator path and keeps full-length semantics", () => {
    expect("timingSafeEqual" in crypto.subtle).toBe(false);
    const mac = new Uint8Array(32).map((_, i) => i + 1);
    expect(constantTimeEqual(mac, new Uint8Array(mac))).toBe(true);
    expect(constantTimeEqual(new Uint8Array(0), new Uint8Array(0))).toBe(false);
    expect(constantTimeEqual(mac.slice(0, 31), mac)).toBe(false);
    const flipped = new Uint8Array(mac);
    flipped[31] = (flipped[31] ?? 0) ^ 1;
    expect(constantTimeEqual(flipped, mac)).toBe(false);
  });
});

describe("publish boundary (no npm package, no npm-pack secret scan needed)", () => {
  const pkgRaw: unknown = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8"));
  const pkg: Record<string, unknown> =
    typeof pkgRaw === "object" && pkgRaw !== null ? Object.fromEntries(Object.entries(pkgRaw)) : {};

  it("package.json is private: true with no publish surface", () => {
    expect(pkg["private"]).toBe(true);
    expect(pkg["publishConfig"]).toBeUndefined();
    expect(pkg["workspaces"]).toBeUndefined();
    expect(pkg["bin"]).toBeUndefined();
    expect(pkg["files"]).toBeUndefined();
    expect(String(pkg["name"])).not.toMatch(/^@/);
  });

  it("no package script or workflow runs npm/bun publish or npm pack", () => {
    const scripts = pkg["scripts"];
    const scriptText = typeof scripts === "object" && scripts !== null ? JSON.stringify(scripts) : "";
    const wfDir = join(process.cwd(), ".github", "workflows");
    const workflows = readdirSync(wfDir)
      .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
      .map((f) => readFileSync(join(wfDir, f), "utf8"));
    const publishPattern = /\b(npm|bun|pnpm|yarn)\s+(publish|pack)\b|NODE_AUTH_TOKEN|NPM_TOKEN/;
    expect(scriptText).not.toMatch(publishPattern);
    for (const wf of workflows) {
      expect(wf).not.toMatch(publishPattern);
    }
  });
});
