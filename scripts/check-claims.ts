/**
 * Cross-checks `lean/CLAIMS.md` against both Lean 4 theorem definitions and
 * TypeScript Vitest test names so model claims and tests cannot drift.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd();
const claimsPath = join(root, "lean", "CLAIMS.md");
const claimsMd = readFileSync(claimsPath, "utf8");

function collectTestFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectTestFiles(full));
    } else if (entry.name.endsWith(".test.ts")) {
      out.push(full);
    }
  }
  return out;
}

const testFiles = collectTestFiles(join(root, "test"));
const allTestSource = testFiles.map((f) => readFileSync(f, "utf8")).join("\n");

const rowRegex =
  /^\|\s*`(MultiMailV2\.([A-Za-z0-9_]+))`\s*\|\s*(T[123])\s*\|\s*`(lean\/MultiMailV2\/[A-Za-z0-9_]+\.lean):(\d+)`\s*\|\s*`([^`]+)`\s*\|/gm;

let checked = 0;
const errors: string[] = [];

for (const match of claimsMd.matchAll(rowRegex)) {
  const fullTheorem = match[1];
  const shortTheorem = match[2];
  const leanFile = match[4];
  const lineStr = match[5];
  const testName = match[6];

  if (
    fullTheorem === undefined ||
    shortTheorem === undefined ||
    leanFile === undefined ||
    lineStr === undefined ||
    testName === undefined
  ) {
    continue;
  }
  checked += 1;

  // 1. Check Lean theorem exists at cited file & line.
  const leanSrc = readFileSync(join(root, leanFile), "utf8").split("\n");
  const lineIdx = Number(lineStr) - 1;
  const lineText = leanSrc[lineIdx] ?? "";
  if (!lineText.includes(`theorem ${shortTheorem}`)) {
    errors.push(
      `Lean claim mismatch: expected 'theorem ${shortTheorem}' at ${leanFile}:${lineStr}, found '${lineText.trim()}'`,
    );
  }

  // 2. Check cited TS test name exists in test/**/*.test.ts.
  const quotedDouble = `"${testName}"`;
  const quotedSingle = `'${testName}'`;
  if (!allTestSource.includes(quotedDouble) && !allTestSource.includes(quotedSingle)) {
    errors.push(`TS test missing for ${fullTheorem}: could not find test named "${testName}"`);
  }
}

if (checked < 26) {
  errors.push(`Expected at least 26 verified claims in lean/CLAIMS.md, found ${checked}`);
}

if (errors.length > 0) {
  for (const e of errors) {
    console.error(`ERROR: ${e}`);
  }
  process.exit(1);
}

console.log(`CLAIMS CHECK PASSED: ${checked} Lean theorems matched to source lines and TS tests.`);
