/**
 * Stage 1 of the inbound typestate pipeline (`RawBytes`).
 *
 * Reads the single-use `ReadableStream<Uint8Array>` from Cloudflare Email Routing
 * through a strict byte-counting reader that aborts immediately at `MAX_RAW_BYTES`
 * (10 MiB) regardless of any lying `message.rawSize` value (R-I1).
 */

import { concatBytes, hexEncodeLower, sha256 } from "../proof/bytes.ts";
import { parseHex32, type Hex32, type MailboxAddr } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import { makeRejectedMalformed, type RejectedMalformed } from "./rejected.ts";

/** Hard inbound raw message cap (10 MiB, strictly below Cloudflare's 25 MiB cap). */
export const MAX_RAW_BYTES = 10 * 1024 * 1024;

const RAW_BYTES_SEAL = Symbol("RawBytes");

/**
 * Read a `ReadableStream<Uint8Array>` up to `maxBytes`, aborting and canceling
 * the stream immediately if the cumulative byte count exceeds `maxBytes`.
 */
export async function readCappedRawStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number = MAX_RAW_BYTES,
): Promise<Result<Uint8Array, RejectedMalformed>> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    return err(
      makeRejectedMalformed("RAW_STREAM_ERROR", `invalid maxBytes cap: ${maxBytes}`),
    );
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      const chunk = next.value;
      if (chunk.byteLength === 0) {
        continue;
      }
      if (total + chunk.byteLength > maxBytes) {
        await reader.cancel("RAW_SIZE_EXCEEDED").catch(() => undefined);
        return err(
          makeRejectedMalformed(
            "RAW_SIZE_EXCEEDED",
            `inbound raw stream exceeded ${maxBytes}-byte cap (aborted at ${total + chunk.byteLength} bytes)`,
          ),
        );
      }
      // Copy slice so detached/reused buffers from the stream cannot mutate retained bytes.
      const copy = new Uint8Array(chunk.byteLength);
      copy.set(chunk);
      chunks.push(copy);
      total += copy.byteLength;
    }
  } catch (e: unknown) {
    const detail = e instanceof Error ? e.message : String(e);
    return err(
      makeRejectedMalformed("RAW_STREAM_ERROR", `failed to read raw email stream: ${detail}`),
    );
  } finally {
    reader.releaseLock();
  }

  return ok(concatBytes(chunks));
}

export interface RawBytesInput {
  readonly stream: ReadableStream<Uint8Array>;
  readonly rcptTo: MailboxAddr;
  readonly envelopeFrom: string;
  readonly receivedAtMs: number;
  readonly maxBytes?: number | undefined;
}

/**
 * Typestate stage 1: capped, content-hashed raw inbound email bytes.
 * Constructible ONLY via `readRawBytesStage` (`RAW_BYTES_SEAL` is module-private).
 */
export class RawBytes {
  private readonly _stageTag: typeof RAW_BYTES_SEAL;
  readonly stage = "RawBytes";
  readonly bytes: Uint8Array;
  readonly rawSha256: Hex32;
  readonly rawSha256Bytes: Uint8Array;
  readonly size: number;
  readonly rcptTo: MailboxAddr;
  readonly envelopeFrom: string;
  readonly receivedAtMs: number;

  constructor(
    seal: typeof RAW_BYTES_SEAL,
    bytes: Uint8Array,
    rawSha256: Hex32,
    rawSha256Bytes: Uint8Array,
    rcptTo: MailboxAddr,
    envelopeFrom: string,
    receivedAtMs: number,
  ) {
    if (seal !== RAW_BYTES_SEAL) {
      throw new Error("RawBytes can only be constructed by readRawBytesStage");
    }
    this._stageTag = seal;
    this.bytes = bytes;
    this.rawSha256 = rawSha256;
    this.rawSha256Bytes = rawSha256Bytes;
    this.size = bytes.byteLength;
    this.rcptTo = rcptTo;
    this.envelopeFrom = envelopeFrom;
    this.receivedAtMs = receivedAtMs;
  }

  /** Runtime brand witness used internally by downstream stage transitions. */
  get isSealedRawBytes(): boolean {
    return this._stageTag === RAW_BYTES_SEAL;
  }
}

/**
 * Entry transition `ReadableStream → RawBytes`.
 * Always reads through the capped stream reader regardless of `rawSize`.
 */
export async function readRawBytesStage(
  input: RawBytesInput,
): Promise<Result<RawBytes, RejectedMalformed>> {
  const bytesRes = await readCappedRawStream(input.stream, input.maxBytes ?? MAX_RAW_BYTES);
  if (!bytesRes.ok) {
    return err(
      makeRejectedMalformed(bytesRes.error.code, bytesRes.error.message, {
        mailbox: input.rcptTo,
        envelopeFrom: input.envelopeFrom,
      }),
    );
  }

  const rawBytes = bytesRes.value;
  const digestBytes = await sha256(rawBytes);
  const digestHexRes = parseHex32(hexEncodeLower(digestBytes));
  if (!digestHexRes.ok) {
    return err(
      makeRejectedMalformed("RAW_STREAM_ERROR", "failed to brand raw SHA-256 digest", {
        mailbox: input.rcptTo,
        envelopeFrom: input.envelopeFrom,
      }),
    );
  }

  return ok(
    new RawBytes(
      RAW_BYTES_SEAL,
      rawBytes,
      digestHexRes.value,
      digestBytes,
      input.rcptTo,
      input.envelopeFrom,
      input.receivedAtMs,
    ),
  );
}
