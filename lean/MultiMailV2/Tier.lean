import MultiMailV2.Proof

/-!
# MultiMail v2 Inbound Trust-Tier Model (`Tier.lean`, PR2 / R-I4 / R-I7)

Exact 1-to-1 formalization of `src/ingress/tier.ts` (`computeTier`) and
`src/ingress/auth-results.ts` (index-0-only `Authentication-Results` parsing):

1. `verified_agent_requires_all` (T1):
   `computeTier i = verifiedAgentMlDsa65 →` proof present ∧ proof valid ∧ ¬replay ∧
   `rcpt ∈ bound` ∧ `now ≤ exp + 300`.
2. `invalid_proof_never_upgrades` (T1):
   `proofPresent ∧ ¬proofValid → computeTier i = unverifiedExternal`
   (present-but-invalid proof NEVER falls through to `verifiedDomainDkim`).
3. `dkim_tier_requires_first_ar` (T1):
   `computeTier i = verifiedDomainDkim →` index-0 AR exists with `authserv = cf`,
   `dmarc = pass`, `aligned = true`, and `¬proofPresent`.
4. `later_ar_irrelevant` (T1):
   `computeTier` is completely invariant under any change to `Authentication-Results`
   headers after index 0 (proving sender-injected lower AR headers cannot affect tier).
5. `tier_total_unique` (T1):
   `computeTier` is a total function mapping every input to exactly one `TrustTier`.
6. `dmarc_fail_never_downgrades_valid_proof` (T1):
   A valid, fresh, unexpired, addressed proof stays `verifiedAgentMlDsa65` regardless
   of DMARC / `Authentication-Results` outcomes.
-/

namespace MultiMailV2

/-- `authserv-id` of an RFC 8601 `Authentication-Results` header. -/
inductive AuthServId where
  | cf
  | other (name : String)
  deriving DecidableEq, Repr

/-- DMARC evaluation outcome in an RFC 8601 `Authentication-Results` header. -/
inductive DmarcResult where
  | pass
  | fail
  | none
  deriving DecidableEq, Repr

/-- Parsed single `Authentication-Results` header field. -/
structure ArField where
  authserv : AuthServId
  dmarc    : DmarcResult
  aligned  : Bool
  deriving DecidableEq, Repr

/-- Inputs to the PR2 inbound trust-tier classifier (`src/ingress/tier.ts`). -/
structure TierInputs where
  proofPresent : Bool
  proofValid   : Bool
  replay       : Bool
  rcpt         : String
  bound        : List String
  now          : Nat
  exp          : Nat
  /-- Wire-ordered `Authentication-Results` headers (index 0 = Cloudflare-prepended). -/
  arFields     : List ArField
  deriving DecidableEq, Repr

/-- Extract ONLY index 0 of the wire-ordered `Authentication-Results` headers (R-I4). -/
def firstAR (arFields : List ArField) : Option ArField :=
  arFields.head?

/-- Check whether the index-0 `Authentication-Results` field is a passing aligned CF DMARC. -/
def firstArIsCfDmarcPass (arFields : List ArField) : Bool :=
  match firstAR arFields with
  | some ar => ar.authserv == AuthServId.cf && ar.dmarc == DmarcResult.pass && ar.aligned
  | Option.none => false

/--
Pure inbound trust-tier classifier mirroring `computeTier` in `src/ingress/tier.ts` 1-to-1.
-/
def computeTier (i : TierInputs) : TrustTier :=
  if i.proofPresent = true then
    if i.proofValid = true ∧
       i.replay = false ∧
       i.rcpt ∈ i.bound ∧
       i.now ≤ i.exp + clockSkewSecs then
      TrustTier.verifiedAgentMlDsa65
    else
      TrustTier.unverifiedExternal
  else if firstArIsCfDmarcPass i.arFields = true then
    TrustTier.verifiedDomainDkim
  else
    TrustTier.unverifiedExternal

/--
**T1 Theorem (`verified_agent_requires_all`):**
Achieving `verifiedAgentMlDsa65` requires ALL five cryptographic and addressing conditions:
proof present, proof valid, not a replay, `rcpt ∈ bound`, and `now ≤ exp + 300`.
-/
theorem verified_agent_requires_all (i : TierInputs)
    (htier : computeTier i = TrustTier.verifiedAgentMlDsa65) :
    i.proofPresent = true ∧
    i.proofValid = true ∧
    i.replay = false ∧
    i.rcpt ∈ i.bound ∧
    i.now ≤ i.exp + clockSkewSecs := by
  unfold computeTier at htier
  by_cases hp : i.proofPresent = true
  · rw [if_pos hp] at htier
    by_cases hcond :
        i.proofValid = true ∧
        i.replay = false ∧
        i.rcpt ∈ i.bound ∧
        i.now ≤ i.exp + clockSkewSecs
    · exact ⟨hp, hcond.1, hcond.2.1, hcond.2.2.1, hcond.2.2.2⟩
    · rw [if_neg hcond] at htier
      cases htier
  · rw [if_neg hp] at htier
    by_cases hdkim : firstArIsCfDmarcPass i.arFields = true
    · rw [if_pos hdkim] at htier
      cases htier
    · rw [if_neg hdkim] at htier
      cases htier

/--
**T1 Theorem (`invalid_proof_never_upgrades`):**
If any `X-MM-Proof` header is present (`proofPresent = true`) and verification fails
(`proofValid = false`), `computeTier` ALWAYS returns `unverifiedExternal` and NEVER
upgrades/falls through to `verifiedDomainDkim` or `verifiedAgentMlDsa65`.
-/
theorem invalid_proof_never_upgrades (i : TierInputs)
    (hpresent : i.proofPresent = true)
    (hinvalid : i.proofValid = false) :
    computeTier i = TrustTier.unverifiedExternal := by
  unfold computeTier
  rw [if_pos hpresent]
  have hnot : ¬ (i.proofValid = true ∧ i.replay = false ∧ i.rcpt ∈ i.bound ∧ i.now ≤ i.exp + clockSkewSecs) := by
    intro h
    rw [hinvalid] at h
    cases h.1
  rw [if_neg hnot]

/--
**T1 Theorem (`dkim_tier_requires_first_ar`):**
Achieving `verifiedDomainDkim` requires that no proof header was present AND the
index-0 `Authentication-Results` field has `authserv = cf`, `dmarc = pass`, and
`aligned = true`.
-/
theorem dkim_tier_requires_first_ar (i : TierInputs)
    (htier : computeTier i = TrustTier.verifiedDomainDkim) :
    ∃ ar, firstAR i.arFields = some ar ∧
          ar.authserv = AuthServId.cf ∧
          ar.dmarc = DmarcResult.pass ∧
          ar.aligned = true ∧
          i.proofPresent = false := by
  unfold computeTier at htier
  by_cases hp : i.proofPresent = true
  · rw [if_pos hp] at htier
    by_cases hcond :
        i.proofValid = true ∧
        i.replay = false ∧
        i.rcpt ∈ i.bound ∧
        i.now ≤ i.exp + clockSkewSecs
    · rw [if_pos hcond] at htier; cases htier
    · rw [if_neg hcond] at htier; cases htier
  · rw [if_neg hp] at htier
    have hpf : i.proofPresent = false := by
      cases h : i.proofPresent
      · rfl
      · exact False.elim (hp h)
    by_cases hdkim : firstArIsCfDmarcPass i.arFields = true
    · unfold firstArIsCfDmarcPass at hdkim
      cases hfirst : firstAR i.arFields with
      | none =>
        rw [hfirst] at hdkim
        cases hdkim
      | some ar =>
        rw [hfirst] at hdkim
        simp only [Bool.and_eq_true, beq_iff_eq] at hdkim
        exact ⟨ar, rfl, hdkim.1.1, hdkim.1.2, hdkim.2, hpf⟩
    · rw [if_neg hdkim] at htier
      cases htier

/--
**T1 Theorem (`later_ar_irrelevant`):**
`computeTier` is strictly invariant under any modification, injection, or removal
of `Authentication-Results` fields after index 0.
-/
theorem later_ar_irrelevant (i : TierInputs) (ar0 : ArField) (rest1 rest2 : List ArField) :
    computeTier { i with arFields := ar0 :: rest1 } =
    computeTier { i with arFields := ar0 :: rest2 } := by
  unfold computeTier firstArIsCfDmarcPass firstAR
  rfl

/--
**T1 Theorem (`tier_total_unique`):**
`computeTier` is a total function mapping every `TierInputs` to a unique `TrustTier`.
-/
theorem tier_total_unique (i : TierInputs) :
    ∃ t : TrustTier, computeTier i = t ∧ ∀ t' : TrustTier, computeTier i = t' → t' = t := by
  exact ⟨computeTier i, rfl, fun _ ht => ht.symm⟩

/--
**T1 Theorem (`dmarc_fail_never_downgrades_valid_proof`):**
A valid, non-replayed, addressed, unexpired proof yields `verifiedAgentMlDsa65`
even when Cloudflare DMARC fails or `Authentication-Results` is absent (R-I7).
-/
theorem dmarc_fail_never_downgrades_valid_proof (i : TierInputs)
    (hp : i.proofPresent = true)
    (hv : i.proofValid = true)
    (hr : i.replay = false)
    (hb : i.rcpt ∈ i.bound)
    (ht : i.now ≤ i.exp + clockSkewSecs) :
    computeTier i = TrustTier.verifiedAgentMlDsa65 := by
  unfold computeTier
  rw [if_pos hp, if_pos ⟨hv, hr, hb, ht⟩]

end MultiMailV2
