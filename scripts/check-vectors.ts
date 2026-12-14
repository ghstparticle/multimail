/**
 * Verifies every committed golden vector file in `test/vectors/` matches its
 * pinned SHA-256 digest in `test/vectors/layr0-core.lock`.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { constantTimeStringEqual } from "../src/proof/bytes.ts";

interface VectorLock {
  readonly repo: string;
  readonly ref: string;
  readonly commit: string;
  readonly source_dir: string;
  readonly files: Readonly<Record<string, string>>;
}

function isVectorLock(val: unknown): val is VectorLock {
  if (typeof val !== "object" || val === null) {
    return false;
  }
  const obj: Record<string, unknown> = Object.fromEntries(Object.entries(val));
  return (
    typeof obj["repo"] === "string" &&
    typeof obj["commit"] === "string" &&
    /^[0-9a-f]{40}$/.test(obj["commit"]) &&
    typeof obj["files"] === "object" &&
    obj["files"] !== null
  );
}

const vectorsDir = join(process.cwd(), "test", "vectors");
const lockPath = join(vectorsDir, "layr0-core.lock");
const parsed: unknown = JSON.parse(readFileSync(lockPath, "utf8"));

if (!isVectorLock(parsed)) {
  console.error("ERROR: test/vectors/layr0-core.lock has invalid structure or non-40-hex commit SHA");
  process.exit(1);
}

const entries = Object.entries(parsed.files);
if (entries.length === 0) {
  console.error("ERROR: test/vectors/layr0-core.lock lists zero files");
  process.exit(1);
}

const errors: string[] = [];
for (const [filename, expectedSha256] of entries) {
  const filePath = join(vectorsDir, filename);
  const bytes = readFileSync(filePath);
  const actualSha256 = createHash("sha256").update(bytes).digest("hex");
  if (!constantTimeStringEqual(actualSha256, expectedSha256)) {
    errors.push(
      `${filename}: SHA-256 mismatch (expected ${expectedSha256}, actual ${actualSha256})`,
    );
  }
}

if (errors.length > 0) {
  for (const e of errors) {
    console.error(`ERROR: ${e}`);
  }
  process.exit(1);
}

console.log(
  `VECTORS CHECK PASSED: ${entries.length} golden vectors verified against ${parsed.repo}@${parsed.commit.slice(0, 12)}.`,
);
