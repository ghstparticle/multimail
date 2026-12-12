import MultiMailV2.Canon
import MultiMailV2.Chunks

/-!
# MultiMail v2 `X-MM-Proof` v4 Verifier & Trust-Tier Safety Invariants

Models the pure ML-DSA-65 `COSE_Sign1` verifier and inbound trust-tier classifier
and proves:
1. `verify_implies_triple_from` (T1): Accepted proof implies `Header.from = Claim.from = pol.from`.
2. `verify_implies_bounded_ttl` (T1): Accepted proof implies bounded 24h TTL for BOTH
   `nbf = some t` (`t ≤ exp ∧ exp - t ≤ 86,400`) and `nbf = none` (`exp - nowSecs ≤ 86,400`).
3. `verified_implies_cmd_ttl` (T1): Accepted proof implies capability authorization and bounded TTL.
4. `verify_implies_dlg_binding` (T1): Accepted proof implies `claim.dlgHash = hash dlgBytes`.
5. `verified_implies_kid_binding` (T1): When embedded pk is present, `kidOf pk = dlg.kid`.
6. `no_cose_sign_accepted` (T1): Pure ML-DSA-65 strip resistance — any non-`COSE_Sign1(-49)`
   envelope (including `COSE_Sign` tag 98 / Ed25519 overlap) is unconditionally rejected.
7. `verify_implies_rcpt_addressed` (T1): `verifiedAgentMlDsa65` tier implies `rcpt ∈ boundTo ++ boundCc`.
8. `invalid_proof_never_dkim_tier` (T1): A present-but-invalid proof NEVER falls through to
   `verifiedDomainDkim` (it always yields `unverifiedExternal`).
9. `signature_unforgeable_binding` (T3 reduction): Accepted service claim was either genuinely
   issued by the trusted service key over the exact structured `(protectedRaw, payloadRaw)` pair
   OR yields a concrete `IsForgery` witness against the signature verifier.
-/

namespace MultiMailV2

/-- Allowed COSE envelope tags in the model: MultiMail v2 accepts ONLY `sign1MlDsa65`. -/
inductive CoseEnvelopeKind where
  | sign1MlDsa65    -- tag 18, alg = -49 (ML-DSA-65, ctx = "")
  | signDualOverlap -- tag 98, COSE_Sign (forbidden in v2)
  | sign1Classical  -- tag 18, alg = -8 or -19 (forbidden in v2)
  deriving DecidableEq, Repr

/-- Inbound trust tiers (R-I7). -/
inductive TrustTier where
  | verifiedAgentMlDsa65
  | verifiedDomainDkim
  | unverifiedExternal
  deriving DecidableEq, Repr

/--
Structured RFC 9052 `Sig_structure` input binding the exact split between verbatim
`protectedRaw` and `payloadRaw` byte strings (avoiding raw-concatenation boundary ambiguity).
-/
structure VerbatimSigInput where
  protectedRaw : List Char
  payloadRaw   : List Char
  deriving DecidableEq, Repr

/-- Abstract signature verifier and issuance predicate (no vacuous EUF assumption baked in). -/
structure SigVerifier (Pk Msg Sig : Type) where
  verify   : Pk → Msg → Sig → Bool
  issuedBy : Pk → Msg → Prop

/-- Explicit EUF-CMA forgery witness: `verify` accepted a message not issued by `pk`. -/
def IsForgery {Pk Msg Sig : Type} (S : SigVerifier Pk Msg Sig)
    (pk : Pk) (msg : Msg) (sig : Sig) : Prop :=
  S.verify pk msg sig = true ∧ ¬ S.issuedBy pk msg

/-- Capability hierarchy predicate (`child ⊆ parent`, mirroring `isCapabilitySubsetOf`). -/
def capAuthorizes (required granted : List Char) : Bool :=
  granted == ['/'] ||
  required == granted ||
  (granted.isPrefixOf required && required[granted.length]? == some '/')

/-- Abstract service claim model. -/
structure ServiceClaimModel (Digest : Type) where
  iss      : List Char
  agent    : List Char
  fromAddr : List Char
  msgHash  : Digest
  dlgHash  : Digest
  iat      : Nat
  exp      : Nat

/-- Abstract delegation model with optional `nbf : Option Nat` (mirroring UCAN-v1 `nbf?`). -/
structure DelegationModel (Kid : Type) where
  envelopeKind : CoseEnvelopeKind
  iss          : List Char
  aud          : List Char
  cmd          : List Char
  polFrom      : Option (List Char)
  nbf          : Option Nat
  exp          : Nat
  kid          : Kid
  rawBytes     : List Char

/-- Full inputs to the `X-MM-Proof` v4 verifier model. -/
structure ProofVerifyInput (Pk Digest Kid Sig : Type) where
  serviceEnvelopeKind : CoseEnvelopeKind
  serviceProtectedRaw : List Char
  servicePayloadRaw   : List Char
  serviceSig          : Sig
  servicePk           : Pk
  manifestSvcDid      : List Char
  manifestAgentDid    : List Char
  trustedSvcDids      : List (List Char)
  claim               : ServiceClaimModel Digest
  dlg                 : DelegationModel Kid
  embeddedPk          : Option Pk
  email               : CanonEmail
  requiredCmd         : List Char
  nowSecs             : Nat

/-- Verified proof output produced ONLY by `verifyProof`. -/
structure VerifiedProofModel (Digest Kid : Type) where
  fromAddr   : List Char
  claimFrom  : List Char
  polFrom    : List Char
  boundTo    : List (List Char)
  boundCc    : List (List Char)
  cmd        : List Char
  dlgNbf     : Option Nat
  dlgExp     : Nat
  dlgHash    : Digest
  dlgBytes   : List Char
  dlgKid     : Kid
  claimExp   : Nat

def clockSkewSecs : Nat := 300
def maxEmailTtlSecs : Nat := 86400

/-- Structured RFC 9052 `Sig_structure` input preserving exact `(protectedRaw, payloadRaw)` boundary. -/
def verbatimSigInput (protectedRaw payloadRaw : List Char) : VerbatimSigInput :=
  { protectedRaw := protectedRaw, payloadRaw := payloadRaw }

/--
Bounded delegation TTL predicate covering BOTH `nbf = some t` (`t ≤ exp ∧ exp - t ≤ 86,400`)
and `nbf = none` (`exp - nowSecs ≤ 86,400`), mirroring `src/proof/delegation.ts` and `mm-proof.ts`.
-/
def BoundedDelegationTtl (nbf : Option Nat) (exp nowSecs : Nat) : Prop :=
  match nbf with
  | some t => t ≤ exp ∧ exp - t ≤ maxEmailTtlSecs
  | none   => exp - nowSecs ≤ maxEmailTtlSecs

instance (nbf : Option Nat) (exp nowSecs : Nat) : Decidable (BoundedDelegationTtl nbf exp nowSecs) := by
  unfold BoundedDelegationTtl
  cases nbf <;> exact inferInstance

/-- Time window guard covering `nbf : Option Nat` (`±300 s` skew) and `exp` bounds. -/
def ValidDelegationTime (nbf : Option Nat) (exp nowSecs : Nat) : Prop :=
  nowSecs ≤ exp + clockSkewSecs ∧
  BoundedDelegationTtl nbf exp nowSecs ∧
  match nbf with
  | some t => nowSecs + clockSkewSecs ≥ t
  | none   => True

instance (nbf : Option Nat) (exp nowSecs : Nat) : Decidable (ValidDelegationTime nbf exp nowSecs) := by
  unfold ValidDelegationTime
  cases nbf <;> exact inferInstance

/-- Boolean-decidable guard summarizing all pre-policy verification checks in `verifyProof`. -/
def verifyGuards {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    (hash : List Char → Digest)
    (S : SigVerifier Pk VerbatimSigInput Sig)
    (kidOf : Pk → Kid)
    (inp : ProofVerifyInput Pk Digest Kid Sig) : Prop :=
  inp.serviceEnvelopeKind = CoseEnvelopeKind.sign1MlDsa65 ∧
  inp.dlg.envelopeKind = CoseEnvelopeKind.sign1MlDsa65 ∧
  inp.manifestSvcDid ∈ inp.trustedSvcDids ∧
  S.verify inp.servicePk (verbatimSigInput inp.serviceProtectedRaw inp.servicePayloadRaw) inp.serviceSig = true ∧
  inp.claim.iss = inp.manifestSvcDid ∧
  inp.claim.agent = inp.manifestAgentDid ∧
  inp.claim.msgHash = hash (canonMsg inp.email) ∧
  inp.claim.dlgHash = hash inp.dlg.rawBytes ∧
  (match inp.embeddedPk with | some pk => kidOf pk = inp.dlg.kid | none => True) ∧
  inp.dlg.iss = inp.manifestAgentDid ∧
  inp.dlg.aud = inp.manifestSvcDid ∧
  capAuthorizes inp.requiredCmd inp.dlg.cmd = true ∧
  ValidDelegationTime inp.dlg.nbf inp.dlg.exp inp.nowSecs ∧
  inp.claim.iat ≤ inp.claim.exp ∧
  inp.nowSecs ≤ inp.claim.exp + clockSkewSecs

instance {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    (hash : List Char → Digest) (S : SigVerifier Pk VerbatimSigInput Sig) (kidOf : Pk → Kid)
    (inp : ProofVerifyInput Pk Digest Kid Sig) :
    Decidable (verifyGuards hash S kidOf inp) := by
  unfold verifyGuards
  cases inp.embeddedPk <;> exact inferInstance

/-- Pure `X-MM-Proof` v4 verification model mirroring `src/proof/mm-proof.ts`. -/
def verifyProof {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    (hash : List Char → Digest)
    (S : SigVerifier Pk VerbatimSigInput Sig)
    (kidOf : Pk → Kid)
    (inp : ProofVerifyInput Pk Digest Kid Sig) : Option (VerifiedProofModel Digest Kid) :=
  if verifyGuards hash S kidOf inp then
    match inp.dlg.polFrom with
    | none => none
    | some pf =>
      if inp.email.fromAddr = inp.claim.fromAddr ∧ pf = inp.email.fromAddr then
        some {
          fromAddr  := inp.email.fromAddr
          claimFrom := inp.claim.fromAddr
          polFrom   := pf
          boundTo   := inp.email.toList
          boundCc   := inp.email.ccList
          cmd       := inp.dlg.cmd
          dlgNbf    := inp.dlg.nbf
          dlgExp    := inp.dlg.exp
          dlgHash   := inp.claim.dlgHash
          dlgBytes  := inp.dlg.rawBytes
          dlgKid    := inp.dlg.kid
          claimExp  := inp.claim.exp
        }
      else
        none
  else
    none

/-- Helper lemma extracting all conjuncts from `verifyProof = some v`. -/
private theorem verifyProof_some_inv {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    inp.serviceEnvelopeKind = CoseEnvelopeKind.sign1MlDsa65 ∧
    inp.dlg.envelopeKind = CoseEnvelopeKind.sign1MlDsa65 ∧
    S.verify inp.servicePk (verbatimSigInput inp.serviceProtectedRaw inp.servicePayloadRaw) inp.serviceSig = true ∧
    inp.claim.dlgHash = hash inp.dlg.rawBytes ∧
    (∀ pk, inp.embeddedPk = some pk → kidOf pk = inp.dlg.kid) ∧
    capAuthorizes inp.requiredCmd inp.dlg.cmd = true ∧
    BoundedDelegationTtl inp.dlg.nbf inp.dlg.exp inp.nowSecs ∧
    v.fromAddr = inp.email.fromAddr ∧
    v.claimFrom = inp.claim.fromAddr ∧
    v.fromAddr = v.claimFrom ∧
    v.claimFrom = v.polFrom ∧
    v.cmd = inp.dlg.cmd ∧
    v.dlgNbf = inp.dlg.nbf ∧
    v.dlgExp = inp.dlg.exp ∧
    v.dlgHash = inp.claim.dlgHash ∧
    v.dlgBytes = inp.dlg.rawBytes ∧
    v.dlgKid = inp.dlg.kid := by
  unfold verifyProof at hv
  by_cases hG : verifyGuards hash S kidOf inp
  · rw [if_pos hG] at hv
    cases hPol : inp.dlg.polFrom with
    | none => rw [hPol] at hv; cases hv
    | some pf =>
      rw [hPol] at hv
      dsimp only at hv
      by_cases hFrom : inp.email.fromAddr = inp.claim.fromAddr ∧ pf = inp.email.fromAddr
      · rw [if_pos hFrom] at hv
        simp only [Option.some.injEq] at hv
        subst hv
        rcases hG with ⟨hSvc, hDlg, _, hSig, _, _, _, hDlgHash, hEmb, _, _, hCap, hTime, _⟩
        have hEmbFn : ∀ pk, inp.embeddedPk = some pk → kidOf pk = inp.dlg.kid := by
          intro pk hpk
          rw [hpk] at hEmb
          exact hEmb
        exact ⟨hSvc, hDlg, hSig, hDlgHash, hEmbFn, hCap, hTime.2.1,
               rfl, rfl, hFrom.1, hFrom.1.symm.trans hFrom.2.symm,
               rfl, rfl, rfl, rfl, rfl, rfl⟩
      · rw [if_neg hFrom] at hv; cases hv
  · rw [if_neg hG] at hv; cases hv

/-- **T1 Theorem (`verify_implies_triple_from`):** Verified proof guarantees `From = claim.from = pol.from`. -/
theorem verify_implies_triple_from {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    v.fromAddr = v.claimFrom ∧ v.claimFrom = v.polFrom := by
  have inv := verifyProof_some_inv hv
  exact ⟨inv.2.2.2.2.2.2.2.2.2.1, inv.2.2.2.2.2.2.2.2.2.2.1⟩

/--
**T1 Theorem (`verify_implies_bounded_ttl`):**
Verified proof guarantees bounded 24h delegation TTL for BOTH `nbf = some t`
(`t ≤ exp ∧ exp - t ≤ 86,400`) and `nbf = none` (`exp - nowSecs ≤ 86,400`).
-/
theorem verify_implies_bounded_ttl {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    BoundedDelegationTtl v.dlgNbf v.dlgExp inp.nowSecs := by
  have inv := verifyProof_some_inv hv
  rw [inv.2.2.2.2.2.2.2.2.2.2.2.2.1, inv.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  exact inv.2.2.2.2.2.2.1

/-- **T1 Theorem (`verified_implies_cmd_ttl`):** Verified proof guarantees capability authorization & bounded TTL. -/
theorem verified_implies_cmd_ttl {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    capAuthorizes inp.requiredCmd v.cmd = true ∧
    BoundedDelegationTtl v.dlgNbf v.dlgExp inp.nowSecs := by
  have inv := verifyProof_some_inv hv
  rw [inv.2.2.2.2.2.2.2.2.2.2.2.1,
      inv.2.2.2.2.2.2.2.2.2.2.2.2.1,
      inv.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  exact ⟨inv.2.2.2.2.2.1, inv.2.2.2.2.2.2.1⟩

/-- **T1 Theorem (`verify_implies_dlg_binding`):** Verified proof binds `dlg_hash = hash delegation_cose`. -/
theorem verify_implies_dlg_binding {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    v.dlgHash = hash v.dlgBytes := by
  have inv := verifyProof_some_inv hv
  rw [inv.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1, inv.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  exact inv.2.2.2.1

/-- **T1 Theorem (`verified_implies_kid_binding`):** Embedded pk satisfies `kidOf pk = v.dlgKid` (INV-5). -/
theorem verified_implies_kid_binding {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    {pk : Pk}
    (hv : verifyProof hash S kidOf inp = some v)
    (hemb : inp.embeddedPk = some pk) :
    kidOf pk = v.dlgKid := by
  have inv := verifyProof_some_inv hv
  rw [inv.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2]
  exact inv.2.2.2.2.1 pk hemb

/-- **T1 Theorem (`no_cose_sign_accepted`):** `COSE_Sign` (tag 98 / Ed25519 overlap) is NEVER accepted. -/
theorem no_cose_sign_accepted {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    (inp : ProofVerifyInput Pk Digest Kid Sig)
    (hOverlap : inp.dlg.envelopeKind = CoseEnvelopeKind.signDualOverlap ∨
                inp.serviceEnvelopeKind = CoseEnvelopeKind.signDualOverlap) :
    verifyProof hash S kidOf inp = none := by
  cases h : verifyProof hash S kidOf inp with
  | none => rfl
  | some v =>
    have inv := verifyProof_some_inv h
    cases hOverlap with
    | inl hd => rw [hd] at inv; cases inv.2.1
    | inr hs => rw [hs] at inv; cases inv.1

/--
**T3 Forgery Reduction (`signature_unforgeable_binding`):**
For ANY signature verifier `S` (without assuming an unconstrained `True` EUF inhabitant),
any accepted `X-MM-Proof` v4 bundle was either genuinely issued by `servicePk` over the
structured `(protectedRaw, payloadRaw)` pair OR yields a concrete `IsForgery` witness
`(servicePk, verbatimSigInput protectedRaw payloadRaw, serviceSig)`. Computational
EUF-CMA unforgeability of FIPS 204 ML-DSA-65 is documented as a T3 boundary in `CLAIMS.md`.
-/
theorem signature_unforgeable_binding {Pk Digest Kid Sig : Type} [DecidableEq Digest] [DecidableEq Kid]
    {hash : List Char → Digest} {S : SigVerifier Pk VerbatimSigInput Sig} {kidOf : Pk → Kid}
    {inp : ProofVerifyInput Pk Digest Kid Sig} {v : VerifiedProofModel Digest Kid}
    (hv : verifyProof hash S kidOf inp = some v) :
    S.issuedBy inp.servicePk (verbatimSigInput inp.serviceProtectedRaw inp.servicePayloadRaw) ∨
    IsForgery S inp.servicePk (verbatimSigInput inp.serviceProtectedRaw inp.servicePayloadRaw) inp.serviceSig := by
  have inv := verifyProof_some_inv hv
  by_cases hIss : S.issuedBy inp.servicePk (verbatimSigInput inp.serviceProtectedRaw inp.servicePayloadRaw)
  · exact Or.inl hIss
  · exact Or.inr ⟨inv.2.2.1, hIss⟩

-- ---------------------------------------------------------------------------
-- Inbound trust-tier state machine (R-I7)
-- ---------------------------------------------------------------------------

/-- Inputs to the inbound trust-tier classifier (R-I7). -/
structure TierInput (Digest Kid : Type) where
  proofHeaderPresent : Bool
  verifiedProof      : Option (VerifiedProofModel Digest Kid)
  isReplay           : Bool
  rcptTo             : List Char
  nowSecs            : Nat
  cfFirstArDmarcPass : Bool
  fromDomainAligned  : Bool

/-- Pure trust-tier classifier mirroring R-I7. -/
def classifyTier {Digest Kid : Type} (i : TierInput Digest Kid) : TrustTier :=
  if i.proofHeaderPresent = true then
    match i.verifiedProof with
    | some v =>
      if i.isReplay = false ∧
         i.nowSecs ≤ v.claimExp + clockSkewSecs ∧
         i.rcptTo ∈ v.boundTo ++ v.boundCc then
        TrustTier.verifiedAgentMlDsa65
      else
        TrustTier.unverifiedExternal
    | none =>
      -- Present-but-invalid proof NEVER falls through to DKIM tier!
      TrustTier.unverifiedExternal
  else if i.cfFirstArDmarcPass = true ∧ i.fromDomainAligned = true then
    TrustTier.verifiedDomainDkim
  else
    TrustTier.unverifiedExternal

/--
**T1 Theorem (`verify_implies_rcpt_addressed`):**
Achieving `verifiedAgentMlDsa65` guarantees a valid `VerifiedProof` exists and the
envelope `RCPT TO` is in the cryptographically bound recipient set (`To ++ Cc`),
preventing cross-recipient forwarding / Bcc spoofing (R-I7).
-/
theorem verify_implies_rcpt_addressed {Digest Kid : Type} (i : TierInput Digest Kid)
    (htier : classifyTier i = TrustTier.verifiedAgentMlDsa65) :
    ∃ v, i.verifiedProof = some v ∧
         i.isReplay = false ∧
         i.nowSecs ≤ v.claimExp + clockSkewSecs ∧
         i.rcptTo ∈ v.boundTo ++ v.boundCc := by
  unfold classifyTier at htier
  by_cases hp : i.proofHeaderPresent = true
  · rw [if_pos hp] at htier
    cases hvp : i.verifiedProof with
    | none => rw [hvp] at htier; cases htier
    | some v =>
      rw [hvp] at htier
      dsimp only at htier
      by_cases hcond :
          i.isReplay = false ∧
          i.nowSecs ≤ v.claimExp + clockSkewSecs ∧
          i.rcptTo ∈ v.boundTo ++ v.boundCc
      · exact ⟨v, rfl, hcond.1, hcond.2.1, hcond.2.2⟩
      · rw [if_neg hcond] at htier; cases htier
  · rw [if_neg hp] at htier
    by_cases hdkim : i.cfFirstArDmarcPass = true ∧ i.fromDomainAligned = true
    · rw [if_pos hdkim] at htier; cases htier
    · rw [if_neg hdkim] at htier; cases htier

/--
**T1 Theorem (`invalid_proof_never_dkim_tier`):**
If an `X-MM-Proof` header is present (`proofHeaderPresent = true`) and verification
fails (`verifiedProof = none`), the classifier ALWAYS returns `unverifiedExternal` and
NEVER falls through to `verifiedDomainDkim` — even when Cloudflare DMARC passes and is aligned.
-/
theorem invalid_proof_never_dkim_tier {Digest Kid : Type} (i : TierInput Digest Kid)
    (hpresent : i.proofHeaderPresent = true)
    (hinvalid : i.verifiedProof = none) :
    classifyTier i = TrustTier.unverifiedExternal ∧
    classifyTier i ≠ TrustTier.verifiedDomainDkim := by
  unfold classifyTier
  rw [hpresent, hinvalid]
  simp

end MultiMailV2
