#!/usr/bin/env bun
/**
 * MultiMail v2 Service `did:webvh` v1.0 Bootstrap CLI.
 *
 * Usage:
 *   bun run scripts/bootstrap-service-did.ts \
 *     --host directory.layr0.dev \
 *     --slug mmv2-service \
 *     --out-dir ./out/service-did
 *
 * Security properties:
 * - Self-verifies the generated `did.jsonl` inception log with `verifyDidWebvhLog`
 *   BEFORE writing anything to disk.
 * - Refuses (fail-closed) if any of the 4 target paths already exist (including
 *   symlinks / dangling symlinks via `lstatSync`) and opens every output file with
 *   `flag: "wx"` (`O_CREAT | O_EXCL`) + `fchmodSync` so concurrent races or planted
 *   symlinks never clobber existing keys or open pre-existing world-readable files.
 * - Only applies `0700` directory permissions when `--out-dir` is newly created
 *   (never chmods an existing directory such as `.` or `~`).
 * - Writes private material ONLY into `--out-dir` with strict `0600` permissions:
 *     - `service-mldsa-seed.hex`   (32-byte FIPS 204 ML-DSA-65 seed -> `SERVICE_MLDSA_SEED`)
 *     - `webvh-update-key.json`    (pre-rotated Ed25519 next update key for rotation/deactivation)
 *     - `approval-hmac-secret.hex` (32-byte secret -> `APPROVAL_HMAC_SECRET`)
 * - Writes public `did.jsonl` (`0644`) to `--out-dir/did.jsonl`.
 * - NEVER prints private keys or secrets to stdout or stderr.
 */

import {
  chmodSync,
  closeSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  openSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { join, resolve } from "node:path";
import {
  generateServiceDidBootstrap,
  type NextUpdateKeyRecord,
  type ServiceDidBootstrapBundle,
  type ServiceDidBootstrapError,
  type ServiceDidBootstrapOptions,
} from "./service-did-core.ts";

export {
  generateServiceDidBootstrap,
  type NextUpdateKeyRecord,
  type ServiceDidBootstrapBundle,
  type ServiceDidBootstrapError,
  type ServiceDidBootstrapOptions,
};

interface CliArgs {
  readonly host: string;
  readonly slug: string;
  readonly outDir: string;
}

export interface BootstrapOutputPaths {
  readonly outDirAbs: string;
  readonly didJsonlPath: string;
  readonly mldsaSeedPath: string;
  readonly updateKeyPath: string;
  readonly approvalSecretPath: string;
}

function printUsage(): void {
  console.error(
    "Usage: bun run scripts/bootstrap-service-did.ts --host <host> --slug <slug> --out-dir <path>",
  );
}

function parseCliArgs(argv: readonly string[]): CliArgs | null {
  let host: string | undefined;
  let slug: string | undefined;
  let outDir: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      return null;
    }
    const next = argv[i + 1];
    if (arg === "--host" && next !== undefined) {
      host = next;
      i += 1;
    } else if (arg === "--slug" && next !== undefined) {
      slug = next;
      i += 1;
    } else if (arg === "--out-dir" && next !== undefined) {
      outDir = next;
      i += 1;
    } else {
      console.error(`ERROR: Unknown or incomplete argument '${arg ?? ""}'`);
      return null;
    }
  }

  if (host === undefined || slug === undefined || outDir === undefined) {
    console.error("ERROR: --host, --slug, and --out-dir are all required.");
    return null;
  }

  return { host, slug, outDir };
}

function isEnoent(caught: unknown): boolean {
  return (
    typeof caught === "object" &&
    caught !== null &&
    "code" in caught &&
    caught.code === "ENOENT"
  );
}

function lstatOrNull(targetPath: string): Stats | null {
  try {
    return lstatSync(targetPath);
  } catch (caught: unknown) {
    if (isEnoent(caught)) {
      return null;
    }
    throw caught;
  }
}

/**
 * Create a brand-new file exclusively (`flag: "wx"` / `O_CREAT | O_EXCL`), enforce
 * exact permissions on the open FD before writing any bytes, and fail closed with
 * `EEXIST` if any regular file, directory, or symlink already exists at `filePath`.
 */
function writeExclusiveFile(filePath: string, content: string, mode: number): void {
  const fd = openSync(filePath, "wx", mode);
  try {
    fchmodSync(fd, mode);
    writeFileSync(fd, content, { encoding: "utf8" });
  } finally {
    closeSync(fd);
  }
}

/**
 * Write all 4 bootstrap output files to `outDir`, failing closed before writing
 * anything if any target path already exists (including symlinks).
 */
export function writeBootstrapFilesExclusive(
  outDir: string,
  bundle: ServiceDidBootstrapBundle,
): BootstrapOutputPaths {
  const outDirAbs = resolve(outDir);
  const existingOutDir = lstatOrNull(outDirAbs);
  if (existingOutDir !== null) {
    if (existingOutDir.isSymbolicLink() || !existingOutDir.isDirectory()) {
      throw new Error(
        `Refusing to write to --out-dir '${outDirAbs}': path exists and is not a real directory`,
      );
    }
  }

  const mldsaSeedPath = join(outDirAbs, "service-mldsa-seed.hex");
  const updateKeyPath = join(outDirAbs, "webvh-update-key.json");
  const approvalSecretPath = join(outDirAbs, "approval-hmac-secret.hex");
  const didJsonlPath = join(outDirAbs, "did.jsonl");

  const targetPaths = [mldsaSeedPath, updateKeyPath, approvalSecretPath, didJsonlPath];
  const existingTargets = targetPaths.filter((p) => lstatOrNull(p) !== null);
  if (existingTargets.length > 0) {
    throw new Error(
      `Refusing to overwrite existing file(s) in '${outDirAbs}': ${existingTargets.join(", ")}`,
    );
  }

  // Only create and chmod 0700 when `--out-dir` did not already exist (never chmod `.` or `~`).
  if (existingOutDir === null) {
    mkdirSync(outDirAbs, { recursive: true, mode: 0o700 });
    chmodSync(outDirAbs, 0o700);
  }

  // Private material written exclusively (O_CREAT | O_EXCL) with strict 0600 permissions.
  writeExclusiveFile(mldsaSeedPath, `${bundle.serviceMldsaSeedHex}\n`, 0o600);
  writeExclusiveFile(
    updateKeyPath,
    `${JSON.stringify(bundle.webvhUpdateKeyRecord, null, 2)}\n`,
    0o600,
  );
  writeExclusiveFile(approvalSecretPath, `${bundle.approvalHmacSecretHex}\n`, 0o600);

  // Public did.jsonl inception log written exclusively (O_CREAT | O_EXCL) with 0644 permissions.
  writeExclusiveFile(didJsonlPath, bundle.didJsonl, 0o644);

  return {
    outDirAbs,
    didJsonlPath,
    mldsaSeedPath,
    updateKeyPath,
    approvalSecretPath,
  };
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));
  if (args === null) {
    printUsage();
    process.exit(1);
  }

  const res = await generateServiceDidBootstrap({
    host: args.host,
    slug: args.slug,
  });
  if (!res.ok) {
    console.error(`ERROR [${res.error.code}]: ${res.error.message}`);
    process.exit(1);
  }

  const bundle = res.value;
  const paths = writeBootstrapFilesExclusive(args.outDir, bundle);

  // Print ONLY public identifiers and paths (ZERO private material to stdout!).
  console.log(`SERVICE_DID=${bundle.serviceDid}`);
  console.log(`KID=${bundle.kid}`);
  console.log(`DID_JSONL=${paths.didJsonlPath}`);
  console.log(`LOG_URL=${bundle.logUrl}`);
}

const isDirectExecution =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  typeof process.argv[1] === "string" &&
  process.argv[1].endsWith("bootstrap-service-did.ts");

if (isDirectExecution) {
  main().catch((caught: unknown) => {
    const detail = caught instanceof Error ? caught.message : String(caught);
    console.error(`ERROR: ${detail}`);
    process.exit(1);
  });
}
