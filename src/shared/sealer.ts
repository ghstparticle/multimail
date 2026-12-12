/**
 * Isolated one-shot `VerifiedProof` sealer capability.
 *
 * Security boundary (P2-5):
 * `.dependency-cruiser.cjs` restricts imports of this module EXCLUSIVELY to
 * `src/proof/mm-proof.ts` (even `test/**` and other `src/**` files are forbidden
 * from importing it). Combined with `linterOptions: { noInlineConfig: true }` and
 * the `check:forbidden` gate, no other module can forge a `VerifiedProof`.
 */

import type { VerifiedProof, VerifiedProofData } from "./brand.ts";

export type VerifiedProofSealer = (data: VerifiedProofData) => VerifiedProof;

let verifiedProofSealerClaimed = false;

/**
 * One-shot capability claim invoked once at module init by `src/proof/mm-proof.ts`.
 */
export function claimVerifiedProofSealer(): VerifiedProofSealer {
  if (verifiedProofSealerClaimed) {
    throw new Error("VerifiedProof sealer capability has already been claimed");
  }
  verifiedProofSealerClaimed = true;
  return (data: VerifiedProofData): VerifiedProof =>
    Object.freeze({
      ...data,
      boundTo: Object.freeze([...data.boundTo]),
      boundCc: Object.freeze([...data.boundCc]),
      agentPkRaw: new Uint8Array(data.agentPkRaw),
    }) as VerifiedProof;
}
