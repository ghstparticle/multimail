/**
 * Pure ML-DSA-65 `COSE_Sign1` (RFC 9052 tag 18, RFC 9964 `alg = -49`, RFC 9596 `typ = 16`).
 *
 * Security invariants:
 * - INV-3: `Sig_structure` is ALWAYS computed over the VERBATIM received
 *   `protected` and `payload` bstrs — never re-encoded from parsed maps.
 * - INV-4 (strict greenfield v2): `COSE_Sign` (tag 98), Ed25519 (`alg = -19`),
 *   deprecated EdDSA (`alg = -8`), and `pq-companion` (`-65537`) are UNCONDITIONALLY
 *   rejected. MultiMail v2 accepts pure ML-DSA-65 `COSE_Sign1` ONLY.
 * - INV-5: Whenever `kid` (header 4) is present, `H(pk) == kid` is verified in
 *   constant time before accepting the signature.
 * - Fail-closed `crit` header validation and zero protected/unprotected label overlap.
 */

import { type Kid } from "../shared/brand.ts";
import { err, ok, type Result } from "../shared/result.ts";
import {
  cborArray,
  cborBytes,
  cborInt,
  cborMap,
  cborTag,
  cborText,
  decodeCbor,
  encodeCbor,
  type CborValue,
} from "./cbor.ts";
import {
  computeMlDsa65Kid,
  computeMlDsa65KidBytes,
  kidBytesToBrand,
  kidMatchesMlDsa65PublicKey,
  validateKidBytes,
} from "./kid.ts";
import { MLDSA65_SIG_BYTES, signMlDsa65, verifyMlDsa65Raw } from "./mldsa.ts";

export const COSE_TAG_SIGN1 = 18;
export const COSE_TAG_SIGN = 98;
export const COSE_ALG_ML_DSA_65 = -49;
export const COSE_ALG_ED25519 = -19;
export const COSE_ALG_DEPRECATED_EDDSA = -8;

export const COSE_HDR_ALG = 1;
export const COSE_HDR_CRIT = 2;
export const COSE_HDR_CONTENT_TYPE = 3;
export const COSE_HDR_KID = 4;
export const COSE_HDR_TYP = 16;
export const COSE_HDR_PQ_COMPANION = -65537;

export const TYP_LAYR0_DELEGATION = "application/layr0-dlg+cbor";
export const TYP_LAYR0_MM_SERVICE = "application/layr0-mm-svc+cbor";

export const MAX_COSE_SIZE = 65_536;

export type CoseError = {
  readonly code:
    | "COSE_TOO_LARGE"
    | "INVALID_CBOR"
    | "COSE_SIGN_FORBIDDEN"
    | "UNSUPPORTED_TAG"
    | "MALFORMED_STRUCTURE"
    | "UNSUPPORTED_ALG"
    | "PQ_COMPANION_FORBIDDEN"
    | "INVALID_PROTECTED_HEADER"
    | "HEADER_OVERLAP"
    | "INVALID_CRIT"
    | "TYP_MISMATCH"
    | "KID_MISMATCH"
    | "SIGNATURE_INVALID"
    | "CRYPTO_ERROR";
  readonly message: string;
};

export interface ParsedProtectedHeader {
  readonly alg: typeof COSE_ALG_ML_DSA_65;
  readonly kid: Uint8Array | undefined;
  readonly typ: string | undefined;
  readonly contentType: string | undefined;
}

export interface ParsedCoseSign1 {
  readonly protectedRaw: Uint8Array;
  readonly protectedHeader: ParsedProtectedHeader;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
}

export interface VerifiedCoseSign1 {
  readonly payload: Uint8Array;
  readonly typ: string | undefined;
  readonly kid: Kid;
  readonly kidBytes: Uint8Array;
}

/**
 * Build RFC 9052 §4.4 `Sig_structure` for `COSE_Sign1`:
 * `["Signature1", body_protected, external_aad, payload]`.
 *
 * MUST be called with the VERBATIM received `protectedRaw` and `payload` bytes.
 */
export function buildSig1Structure(
  protectedRaw: Uint8Array,
  externalAad: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  return encodeCbor(
    cborArray([
      cborText("Signature1"),
      cborBytes(protectedRaw),
      cborBytes(externalAad),
      cborBytes(payload),
    ]),
  );
}

function parseProtectedHeader(
  protectedRaw: Uint8Array,
): Result<{ readonly header: ParsedProtectedHeader; readonly labels: ReadonlySet<number> }, CoseError> {
  if (protectedRaw.byteLength === 0) {
    return err({
      code: "INVALID_PROTECTED_HEADER",
      message: "COSE_Sign1 protected header cannot be empty (alg = -49 required)",
    });
  }

  const decoded = decodeCbor(protectedRaw, { maxBytes: MAX_COSE_SIZE });
  if (!decoded.ok) {
    return err({
      code: "INVALID_PROTECTED_HEADER",
      message: `invalid protected header CBOR: ${decoded.error.message}`,
    });
  }
  if (decoded.value.kind !== "map") {
    return err({
      code: "INVALID_PROTECTED_HEADER",
      message: "COSE protected header must be a CBOR map",
    });
  }

  const labels = new Set<number>();
  let alg: number | undefined;
  let kid: Uint8Array | undefined;
  let typ: string | undefined;
  let contentType: string | undefined;
  let critItems: readonly CborValue[] | undefined;

  for (const [key, val] of decoded.value.entries) {
    if (key.kind !== "int") {
      return err({
        code: "INVALID_PROTECTED_HEADER",
        message: "COSE protected header keys must be integers",
      });
    }
    const label = key.value;
    if (labels.has(label)) {
      return err({
        code: "INVALID_PROTECTED_HEADER",
        message: `duplicate COSE protected header label ${label}`,
      });
    }
    labels.add(label);

    switch (label) {
      case COSE_HDR_ALG: {
        if (val.kind !== "int") {
          return err({
            code: "INVALID_PROTECTED_HEADER",
            message: "COSE alg header (1) must be an integer",
          });
        }
        alg = val.value;
        break;
      }
      case COSE_HDR_CRIT: {
        if (val.kind !== "array" || val.value.length === 0) {
          return err({
            code: "INVALID_CRIT",
            message: "COSE crit header (2) must be a non-empty array",
          });
        }
        critItems = val.value;
        break;
      }
      case COSE_HDR_CONTENT_TYPE: {
        if (val.kind === "text") {
          contentType = val.value;
        } else if (val.kind === "int" && val.value >= 0) {
          contentType = String(val.value);
        } else {
          return err({
            code: "INVALID_PROTECTED_HEADER",
            message: "COSE content_type (3) must be text or uint",
          });
        }
        break;
      }
      case COSE_HDR_KID: {
        if (val.kind !== "bytes") {
          return err({
            code: "INVALID_PROTECTED_HEADER",
            message: "COSE kid (4) must be a byte string",
          });
        }
        const validKid = validateKidBytes(val.value);
        if (!validKid.ok) {
          return err({
            code: "KID_MISMATCH",
            message: `COSE kid (4) is not a valid 34-byte sha2-256 multihash: ${validKid.error.message}`,
          });
        }
        kid = validKid.value;
        break;
      }
      case COSE_HDR_TYP: {
        if (val.kind !== "text") {
          return err({
            code: "INVALID_PROTECTED_HEADER",
            message: "COSE typ (16) must be a text string",
          });
        }
        typ = val.value;
        break;
      }
      case COSE_HDR_PQ_COMPANION: {
        return err({
          code: "PQ_COMPANION_FORBIDDEN",
          message: "COSE pq-companion (-65537) is forbidden in pure ML-DSA-65 MultiMail v2",
        });
      }
      default:
        // Unknown non-critical header label; rejected if referenced in `crit`.
        break;
    }
  }

  if (alg === undefined) {
    return err({
      code: "UNSUPPORTED_ALG",
      message: "COSE_Sign1 missing required protected alg (-49)",
    });
  }
  if (alg !== COSE_ALG_ML_DSA_65) {
    return err({
      code: "UNSUPPORTED_ALG",
      message: `COSE alg ${alg} is rejected; MultiMail v2 requires pure ML-DSA-65 (-49)`,
    });
  }

  if (critItems !== undefined) {
    const understood = new Set<number>([
      COSE_HDR_ALG,
      COSE_HDR_CRIT,
      COSE_HDR_CONTENT_TYPE,
      COSE_HDR_KID,
      COSE_HDR_TYP,
    ]);
    for (const item of critItems) {
      if (item.kind !== "int") {
        return err({
          code: "INVALID_CRIT",
          message: "COSE crit entries must be integers",
        });
      }
      if (!understood.has(item.value)) {
        return err({
          code: "INVALID_CRIT",
          message: `unsupported critical COSE header label ${item.value}`,
        });
      }
      if (!labels.has(item.value)) {
        return err({
          code: "INVALID_CRIT",
          message: `critical COSE header label ${item.value} absent from protected map`,
        });
      }
    }
  }

  return ok({
    header: {
      alg: COSE_ALG_ML_DSA_65,
      kid,
      typ,
      contentType,
    },
    labels,
  });
}

/**
 * Parse an unverified `COSE_Sign1` preserving exact received `protectedRaw` and `payload` bytes.
 */
export function parseCoseSign1(bytes: Uint8Array): Result<ParsedCoseSign1, CoseError> {
  if (bytes.byteLength > MAX_COSE_SIZE) {
    return err({
      code: "COSE_TOO_LARGE",
      message: `COSE message length ${bytes.byteLength} exceeds ${MAX_COSE_SIZE} bytes`,
    });
  }

  const decoded = decodeCbor(bytes, { maxBytes: MAX_COSE_SIZE });
  if (!decoded.ok) {
    if (decoded.error.code === "UNSUPPORTED_TAG" && decoded.error.tag === COSE_TAG_SIGN) {
      return err({
        code: "COSE_SIGN_FORBIDDEN",
        message: "COSE_Sign (tag 98 / Ed25519 overlap) is forbidden in MultiMail v2; pure ML-DSA-65 COSE_Sign1 (tag 18) required",
      });
    }
    if (decoded.error.code === "UNSUPPORTED_TAG") {
      return err({
        code: "UNSUPPORTED_TAG",
        message: decoded.error.message,
      });
    }
    return err({
      code: "INVALID_CBOR",
      message: `COSE CBOR decode failed: ${decoded.error.message}`,
    });
  }

  if (decoded.value.kind !== "tag" || decoded.value.tag !== COSE_TAG_SIGN1) {
    return err({
      code: "UNSUPPORTED_TAG",
      message: "COSE message must carry CBOR tag 18 (COSE_Sign1)",
    });
  }

  const inner = decoded.value.inner;
  if (inner.kind !== "array" || inner.value.length !== 4) {
    return err({
      code: "MALFORMED_STRUCTURE",
      message: "COSE_Sign1 must be a 4-element CBOR array",
    });
  }

  const [protNode, unprotNode, payloadNode, sigNode] = inner.value;
  if (
    protNode?.kind !== "bytes" ||
    unprotNode?.kind !== "map" ||
    payloadNode?.kind !== "bytes" ||
    sigNode?.kind !== "bytes"
  ) {
    return err({
      code: "MALFORMED_STRUCTURE",
      message: "COSE_Sign1 elements must be [bstr, map, bstr, bstr]",
    });
  }

  const protRes = parseProtectedHeader(protNode.value);
  if (!protRes.ok) {
    return protRes;
  }

  // RFC 9052 §3: No header label may overlap between protected and unprotected maps.
  for (const [uKey] of unprotNode.entries) {
    if (uKey.kind === "int") {
      if (protRes.value.labels.has(uKey.value)) {
        return err({
          code: "HEADER_OVERLAP",
          message: `COSE header label ${uKey.value} appears in both protected and unprotected maps`,
        });
      }
      if (uKey.value === COSE_HDR_PQ_COMPANION) {
        return err({
          code: "PQ_COMPANION_FORBIDDEN",
          message: "pq-companion header is forbidden in MultiMail v2",
        });
      }
    }
  }

  return ok({
    protectedRaw: protNode.value,
    protectedHeader: protRes.value.header,
    payload: payloadNode.value,
    signature: sigNode.value,
  });
}

/**
 * Verify a pure ML-DSA-65 `COSE_Sign1` over verbatim received bytes.
 */
export async function verifyCoseSign1MlDsa65(
  bytes: Uint8Array,
  publicKeyRaw: Uint8Array,
  expectedTyp?: string,
  externalAad: Uint8Array = new Uint8Array(0),
): Promise<Result<VerifiedCoseSign1, CoseError>> {
  const parsedRes = parseCoseSign1(bytes);
  if (!parsedRes.ok) {
    return parsedRes;
  }
  const parsed = parsedRes.value;

  if (expectedTyp !== undefined && parsed.protectedHeader.typ !== expectedTyp) {
    return err({
      code: "TYP_MISMATCH",
      message: `COSE typ mismatch: expected '${expectedTyp}', got '${String(parsed.protectedHeader.typ)}'`,
    });
  }

  const expectedKidBytesRes = await computeMlDsa65KidBytes(publicKeyRaw);
  if (!expectedKidBytesRes.ok) {
    return err({ code: "KID_MISMATCH", message: expectedKidBytesRes.error.message });
  }
  const expectedKidBrandRes = kidBytesToBrand(expectedKidBytesRes.value);
  if (!expectedKidBrandRes.ok) {
    return err({ code: "KID_MISMATCH", message: expectedKidBrandRes.error.message });
  }

  if (parsed.protectedHeader.kid !== undefined) {
    const matches = await kidMatchesMlDsa65PublicKey(parsed.protectedHeader.kid, publicKeyRaw);
    if (!matches) {
      return err({
        code: "KID_MISMATCH",
        message: "COSE protected kid does not match H(publicKey)",
      });
    }
  }

  // INV-3: Sig_structure uses verbatim received `protectedRaw` and `payload` bytes.
  const sigStructure = buildSig1Structure(parsed.protectedRaw, externalAad, parsed.payload);
  const verified = await verifyMlDsa65Raw(publicKeyRaw, sigStructure, parsed.signature);
  if (!verified.ok) {
    if (verified.error.code === "INVALID_SIGNATURE_LENGTH") {
      return err({ code: "SIGNATURE_INVALID", message: verified.error.message });
    }
    return err({ code: "CRYPTO_ERROR", message: verified.error.message });
  }
  if (!verified.value) {
    return err({
      code: "SIGNATURE_INVALID",
      message: "ML-DSA-65 COSE_Sign1 signature verification failed",
    });
  }

  return ok({
    payload: parsed.payload,
    typ: parsed.protectedHeader.typ,
    kid: expectedKidBrandRes.value,
    kidBytes: expectedKidBytesRes.value,
  });
}

function encodeProtectedHeaderMlDsa65(kidBytes: Uint8Array, typ: string): Uint8Array {
  return encodeCbor(
    cborMap([
      [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ML_DSA_65)],
      [cborInt(COSE_HDR_KID), cborBytes(kidBytes)],
      [cborInt(COSE_HDR_TYP), cborText(typ)],
    ]),
  );
}

function encodeTaggedCoseSign1(
  protectedRaw: Uint8Array,
  payload: Uint8Array,
  signature: Uint8Array,
): Uint8Array {
  return encodeCbor(
    cborTag(
      COSE_TAG_SIGN1,
      cborArray([
        cborBytes(protectedRaw),
        cborMap([]),
        cborBytes(payload),
        cborBytes(signature),
      ]),
    ),
  );
}

/**
 * Sign a payload as a tagged `COSE_Sign1` (tag 18) with ML-DSA-65 (`alg = -49`),
 * protected `kid` (header 4), and `typ` (header 16).
 */
export async function signCoseSign1MlDsa65(
  privateKey: CryptoKey,
  publicKeyRaw: Uint8Array,
  typ: string,
  payload: Uint8Array,
  externalAad: Uint8Array = new Uint8Array(0),
): Promise<Result<Uint8Array, CoseError>> {
  const kidBytesRes = await computeMlDsa65KidBytes(publicKeyRaw);
  if (!kidBytesRes.ok) {
    return err({ code: "KID_MISMATCH", message: kidBytesRes.error.message });
  }
  const kidCheck = await computeMlDsa65Kid(publicKeyRaw);
  if (!kidCheck.ok) {
    return err({ code: "KID_MISMATCH", message: kidCheck.error.message });
  }

  const protectedRaw = encodeProtectedHeaderMlDsa65(kidBytesRes.value, typ);
  const sigStructure = buildSig1Structure(protectedRaw, externalAad, payload);
  const sigRes = await signMlDsa65(privateKey, sigStructure);
  if (!sigRes.ok) {
    return err({ code: "CRYPTO_ERROR", message: sigRes.error.message });
  }
  return ok(encodeTaggedCoseSign1(protectedRaw, payload, sigRes.value));
}

/**
 * Exact encoded byte length of the tagged `COSE_Sign1` that `signCoseSign1MlDsa65`
 * would produce for `(publicKeyRaw, typ, payload)`, computed WITHOUT signing.
 *
 * ML-DSA-65 signatures are always exactly `MLDSA65_SIG_BYTES` (3,309 B, FIPS 204;
 * `signMlDsa65` rejects any other length) and CBOR `bstr` framing depends only on
 * length, so encoding the same structure around a zero-filled 3,309 B placeholder
 * yields the byte-identical length. The placeholder never leaves this function.
 */
export async function measureCoseSign1MlDsa65Bytes(
  publicKeyRaw: Uint8Array,
  typ: string,
  payload: Uint8Array,
): Promise<Result<number, CoseError>> {
  const kidBytesRes = await computeMlDsa65KidBytes(publicKeyRaw);
  if (!kidBytesRes.ok) {
    return err({ code: "KID_MISMATCH", message: kidBytesRes.error.message });
  }
  const protectedRaw = encodeProtectedHeaderMlDsa65(kidBytesRes.value, typ);
  return ok(
    encodeTaggedCoseSign1(protectedRaw, payload, new Uint8Array(MLDSA65_SIG_BYTES)).byteLength,
  );
}
