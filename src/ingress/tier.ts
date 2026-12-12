/**
 * Stage 6 of the inbound typestate pipeline (`Tiered`) & pure `computeTier`
 * classifier mirroring `lean/MultiMailV2/Tier.lean` 1-to-1 (R-I7).
 *
 * Security invariants (proved in `lean/MultiMailV2/Tier.lean`):
 * - `verified_agent_mldsa65`: proof valid ∧ ¬replay ∧ `now <= exp + 300` ∧
 *   envelope `RCPT TO` ∈ bound `(To ∪ Cc)`.
 * - `verified_domain_dkim`: ¬proofPresent ∧ CF first-AR (`mx.cloudflare.net`)
 *   `dmarc=pass` aligned to `From` domain.
 * - `unverified_external`: everything else — including ANY present-but-invalid
 *   proof (NEVER falls through to DKIM!), valid proof with `RCPT TO` outside
 *   bound recipients (`proof_valid_not_addressed`), expired proof (`proof_expired`),
 *   or replay (`proof_replay`).
 * - Valid proof + DMARC fail stays `verified_agent_mldsa65` + `dmarc_fail` flag!
 */

import type { MimeTaintFlag } from "../mime/tree.ts";
import { CLOCK_SKEW_SECS } from "../proof/delegation.ts";
import type { AddrSpec, MailboxAddr } from "../shared/brand.ts";
import type { CfAuthResults } from "./auth-results.ts";
import type { ProofChecked, ProofInvalidCode } from "./proof-stage.ts";

export type TrustTier =
  | "verified_agent_mldsa65"
  | "verified_domain_dkim"
  | "unverified_external";

export type TaintFlag =
  | MimeTaintFlag
  | "dmarc_fail"
  | "cf_auth_unavailable"
  | "proof_replay"
  | "proof_valid_not_addressed"
  | "proof_expired"
  | `proof_invalid:${ProofInvalidCode}`;

export interface ComputeTierInputs {
  readonly proofPresent: boolean;
  readonly proofValid: boolean;
  readonly proofExpired: boolean;
  readonly proofInvalidReason?: ProofInvalidCode | undefined;
  readonly isReplay: boolean;
  readonly nowUnixSecs: number;
  readonly proofExpUnixSecs?: number | undefined;
  readonly rcptTo: MailboxAddr;
  readonly boundRecipients: readonly AddrSpec[];
  readonly cfFirstAr: CfAuthResults | "unavailable";
  readonly mimeTaintFlags?: readonly MimeTaintFlag[] | undefined;
}

export interface ComputedTier {
  readonly tier: TrustTier;
  readonly taintFlags: readonly TaintFlag[];
}

function isCfDmarcPassAligned(cf: CfAuthResults | "unavailable"): boolean {
  if (cf === "unavailable") {
    return false;
  }
  return cf.dmarc !== null && cf.dmarc.result === "pass" && cf.dmarc.aligned_with_from;
}

function isCfDmarcFailed(cf: CfAuthResults | "unavailable"): boolean {
  if (cf === "unavailable") {
    return false;
  }
  if (cf.dmarc === null) {
    return false;
  }
  return cf.dmarc.result !== "pass" || !cf.dmarc.aligned_with_from;
}

function isRcptBound(rcptTo: MailboxAddr, boundRecipients: readonly AddrSpec[]): boolean {
  const rcptStr: string = rcptTo;
  for (const addr of boundRecipients) {
    const addrStr: string = addr;
    if (addrStr === rcptStr) {
      return true;
    }
  }
  return false;
}

/**
 * Pure trust-tier & taint-flag classifier mirroring `lean/MultiMailV2/Tier.lean` 1-to-1.
 */
export function computeTier(inputs: ComputeTierInputs): ComputedTier {
  const flags: TaintFlag[] = [];
  const addFlag = (f: TaintFlag): void => {
    if (!flags.includes(f)) {
      flags.push(f);
    }
  };

  if (inputs.mimeTaintFlags !== undefined) {
    for (const mf of inputs.mimeTaintFlags) {
      addFlag(mf);
    }
  }

  // Transport-layer CF DMARC / auth availability flags are recorded independently
  // of cryptographic agent proof validity (R-I7: DMARC failure never downgrades a valid proof).
  if (inputs.cfFirstAr === "unavailable") {
    addFlag("cf_auth_unavailable");
  } else if (isCfDmarcFailed(inputs.cfFirstAr)) {
    addFlag("dmarc_fail");
  }

  if (inputs.proofPresent) {
    if (!inputs.proofValid) {
      // Present-but-invalid (or expired during verification) proof NEVER falls through to DKIM!
      if (inputs.proofExpired) {
        addFlag("proof_expired");
      } else {
        const reason: ProofInvalidCode = inputs.proofInvalidReason ?? "MALFORMED_BUNDLE";
        addFlag(`proof_invalid:${reason}`);
      }
      return {
        tier: "unverified_external",
        taintFlags: Object.freeze(flags),
      };
    }

    // Proof cryptographically verified: enforce replay, expiry (+300s skew), and RCPT addressing.
    const expiredByClock =
      inputs.proofExpired ||
      inputs.proofExpUnixSecs === undefined ||
      inputs.nowUnixSecs > inputs.proofExpUnixSecs + CLOCK_SKEW_SECS;
    const rcptAddressed = isRcptBound(inputs.rcptTo, inputs.boundRecipients);

    if (inputs.isReplay) {
      addFlag("proof_replay");
    }
    if (expiredByClock) {
      addFlag("proof_expired");
    }
    if (!rcptAddressed) {
      addFlag("proof_valid_not_addressed");
    }

    if (!inputs.isReplay && !expiredByClock && rcptAddressed) {
      return {
        tier: "verified_agent_mldsa65",
        taintFlags: Object.freeze(flags),
      };
    }

    return {
      tier: "unverified_external",
      taintFlags: Object.freeze(flags),
    };
  }

  // No X-MM-Proof header present: grant `verified_domain_dkim` iff CF first-AR
  // (`mx.cloudflare.net`) reports `dmarc=pass` aligned with `From` domain.
  if (isCfDmarcPassAligned(inputs.cfFirstAr)) {
    return {
      tier: "verified_domain_dkim",
      taintFlags: Object.freeze(flags),
    };
  }

  return {
    tier: "unverified_external",
    taintFlags: Object.freeze(flags),
  };
}

// ---------------------------------------------------------------------------
// Stage 6 Typestate: `Tiered` (constructible ONLY from `ProofChecked`)
// ---------------------------------------------------------------------------

const TIERED_SEAL = Symbol("Tiered");

export class Tiered {
  private readonly _stageTag: typeof TIERED_SEAL;
  readonly stage = "Tiered";
  readonly proofStage: ProofChecked;
  readonly tier: TrustTier;
  readonly taintFlags: readonly TaintFlag[];
  readonly isReplay: boolean;

  constructor(
    seal: typeof TIERED_SEAL,
    proofStage: ProofChecked,
    tier: TrustTier,
    taintFlags: readonly TaintFlag[],
    isReplay: boolean,
  ) {
    if (seal !== TIERED_SEAL) {
      throw new Error("Tiered can only be constructed by computeTierStage");
    }
    this._stageTag = seal;
    this.proofStage = proofStage;
    this.tier = tier;
    this.taintFlags = taintFlags;
    this.isReplay = isReplay;
  }

  get isSealedTiered(): boolean {
    return this._stageTag === TIERED_SEAL;
  }
}

/**
 * Typestate transition `ProofChecked → Tiered`.
 */
export function computeTierStage(
  proofStage: ProofChecked,
  options: { readonly isReplay: boolean },
): Tiered {
  if (!proofStage.isSealedProofChecked) {
    throw new Error("invalid ProofChecked typestate");
  }

  const raw = proofStage.authStage.mimeStage.headersStage.raw;
  const mime = proofStage.authStage.mimeStage.mime;
  const status = proofStage.proofStatus;

  let inputs: ComputeTierInputs;
  if (status.kind === "verified") {
    const boundRecipients: readonly AddrSpec[] = [
      ...status.proof.boundTo,
      ...status.proof.boundCc,
    ];
    inputs = {
      proofPresent: true,
      proofValid: true,
      proofExpired: false,
      isReplay: options.isReplay,
      nowUnixSecs: proofStage.checkedAtUnixSecs,
      proofExpUnixSecs: status.proof.serviceClaim.exp,
      rcptTo: raw.rcptTo,
      boundRecipients,
      cfFirstAr: proofStage.authStage.cfAuth,
      mimeTaintFlags: mime.taintFlags,
    };
  } else if (status.kind === "expired") {
    inputs = {
      proofPresent: true,
      proofValid: false,
      proofExpired: true,
      proofInvalidReason: status.code,
      isReplay: options.isReplay,
      nowUnixSecs: proofStage.checkedAtUnixSecs,
      rcptTo: raw.rcptTo,
      boundRecipients: [],
      cfFirstAr: proofStage.authStage.cfAuth,
      mimeTaintFlags: mime.taintFlags,
    };
  } else if (status.kind === "invalid") {
    inputs = {
      proofPresent: true,
      proofValid: false,
      proofExpired: false,
      proofInvalidReason: status.code,
      isReplay: options.isReplay,
      nowUnixSecs: proofStage.checkedAtUnixSecs,
      rcptTo: raw.rcptTo,
      boundRecipients: [],
      cfFirstAr: proofStage.authStage.cfAuth,
      mimeTaintFlags: mime.taintFlags,
    };
  } else {
    inputs = {
      proofPresent: false,
      proofValid: false,
      proofExpired: false,
      isReplay: false,
      nowUnixSecs: proofStage.checkedAtUnixSecs,
      rcptTo: raw.rcptTo,
      boundRecipients: [],
      cfFirstAr: proofStage.authStage.cfAuth,
      mimeTaintFlags: mime.taintFlags,
    };
  }

  const computed = computeTier(inputs);
  return new Tiered(TIERED_SEAL, proofStage, computed.tier, computed.taintFlags, options.isReplay);
}
