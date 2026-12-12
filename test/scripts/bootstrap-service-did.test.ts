/**
 * CLI regression tests for `scripts/bootstrap-service-did.ts` and
 * `scripts/cf-email-preflight.sh`:
 * - First run creates `0700` new `--out-dir`, `0600` secret files, `0644` `did.jsonl`,
 *   with zero private key material leaked to stdout/stderr.
 * - Second run against the same `--out-dir` fails closed (non-zero exit) and preserves
 *   `service-mldsa-seed.hex` and `webvh-update-key.json` (plus all outputs) byte-for-byte.
 * - Planted symlinks (including dangling symlinks) fail closed without clobbering or
 *   following symlink targets.
 * - Pre-existing `--out-dir` permissions are NOT modified by `chmod`.
 * - `scripts/cf-email-preflight.sh` refuses `http://` `CLOUDFLARE_API_BASE` unless
 *   `CF_PREFLIGHT_ALLOW_INSECURE=1` is explicitly set.
 */

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const tempRoots: string[] = [];

function makeTempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), "mmv2-bootstrap-test-"));
  tempRoots.push(dir);
  return dir;
}

afterEach(() => {
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function runBootstrapCli(outDir: string): {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
} {
  const proc = spawnSync(
    "bun",
    [
      "run",
      "scripts/bootstrap-service-did.ts",
      "--host",
      "directory.layr0.dev",
      "--slug",
      "mmv2-service",
      "--out-dir",
      outDir,
    ],
    {
      encoding: "utf8",
    },
  );
  return {
    status: proc.status,
    stdout: proc.stdout,
    stderr: proc.stderr,
  };
}

describe("scripts/bootstrap-service-did.ts CLI fail-closed guards", () => {
  it("fails closed on a second run against the same --out-dir and preserves existing keys byte-for-byte", () => {
    const root = makeTempRoot();
    const outDir = join(root, "fresh-service-did");

    // 1. First run creates new --out-dir (0700) and all 4 output files with strict modes.
    const first = runBootstrapCli(outDir);
    expect(first.status).toBe(0);
    expect(lstatSync(outDir).mode & 0o777).toBe(0o700);

    const seedPath = join(outDir, "service-mldsa-seed.hex");
    const updateKeyPath = join(outDir, "webvh-update-key.json");
    const hmacPath = join(outDir, "approval-hmac-secret.hex");
    const didJsonlPath = join(outDir, "did.jsonl");

    expect(lstatSync(seedPath).mode & 0o777).toBe(0o600);
    expect(lstatSync(updateKeyPath).mode & 0o777).toBe(0o600);
    expect(lstatSync(hmacPath).mode & 0o777).toBe(0o600);
    expect(lstatSync(didJsonlPath).mode & 0o777).toBe(0o644);

    const originalSeedBytes = readFileSync(seedPath);
    const originalUpdateKeyBytes = readFileSync(updateKeyPath);
    const originalHmacBytes = readFileSync(hmacPath);
    const originalDidJsonlBytes = readFileSync(didJsonlPath);

    // Zero private material in stdout or stderr.
    const combinedOut = `${first.stdout}\n${first.stderr}`;
    expect(combinedOut).not.toContain(originalSeedBytes.toString("utf8").trim());
    expect(combinedOut).not.toContain(originalHmacBytes.toString("utf8").trim());

    // 2. Second run against the SAME --out-dir MUST fail closed and preserve originals byte-for-byte.
    const second = runBootstrapCli(outDir);
    expect(second.status).not.toBe(0);
    expect(second.stderr).toContain("Refusing to overwrite existing file(s)");

    expect(readFileSync(seedPath).equals(originalSeedBytes)).toBe(true);
    expect(readFileSync(updateKeyPath).equals(originalUpdateKeyBytes)).toBe(true);
    expect(readFileSync(hmacPath).equals(originalHmacBytes)).toBe(true);
    expect(readFileSync(didJsonlPath).equals(originalDidJsonlBytes)).toBe(true);
  });

  it("fails closed on planted live or dangling symlinks without following or writing targets", () => {
    const root = makeTempRoot();
    const outDir = join(root, "symlink-dir");
    mkdirSync(outDir, { mode: 0o755 });

    // Plant a dangling symlink at service-mldsa-seed.hex (lstatSync catches it; existsSync would not).
    const danglingTarget = join(root, "never-create-me.txt");
    symlinkSync(danglingTarget, join(outDir, "service-mldsa-seed.hex"));

    const danglingRun = runBootstrapCli(outDir);
    expect(danglingRun.status).not.toBe(0);
    expect(danglingRun.stderr).toContain("Refusing to overwrite existing file(s)");
    expect(() => lstatSync(danglingTarget)).toThrow();

    // Plant a live symlink to an existing 0644 file at webvh-update-key.json.
    const outDir2 = join(root, "live-symlink-dir");
    mkdirSync(outDir2, { mode: 0o755 });
    const victimFile = join(root, "victim.txt");
    writeFileSync(victimFile, "original-victim-content\n", { mode: 0o644 });
    symlinkSync(victimFile, join(outDir2, "webvh-update-key.json"));

    const liveRun = runBootstrapCli(outDir2);
    expect(liveRun.status).not.toBe(0);
    expect(liveRun.stderr).toContain("Refusing to overwrite existing file(s)");
    expect(readFileSync(victimFile, "utf8")).toBe("original-victim-content\n");
  });

  it("does not chmod an already-existing --out-dir", () => {
    const root = makeTempRoot();
    const existingDir = join(root, "preexisting-0755");
    mkdirSync(existingDir, { mode: 0o755 });
    chmodSync(existingDir, 0o755);

    const res = runBootstrapCli(existingDir);
    expect(res.status).toBe(0);
    expect(lstatSync(existingDir).mode & 0o777).toBe(0o755);
    expect(lstatSync(join(existingDir, "service-mldsa-seed.hex")).mode & 0o777).toBe(0o600);
  });
});

describe("scripts/cf-email-preflight.sh HTTPS transport guard", () => {
  it("refuses insecure http:// CLOUDFLARE_API_BASE unless CF_PREFLIGHT_ALLOW_INSECURE=1", () => {
    const proc = spawnSync("bash", ["scripts/cf-email-preflight.sh"], {
      encoding: "utf8",
      env: {
        ...process.env,
        CLOUDFLARE_API_TOKEN: "dummy-test-token",
        CLOUDFLARE_ACCOUNT_ID: "acc_test",
        CLOUDFLARE_API_BASE: "http://127.0.0.1:9",
      },
    });
    expect(proc.status).not.toBe(0);
    expect(proc.stderr).toContain("Refusing insecure HTTP CLOUDFLARE_API_BASE");
  });
});
