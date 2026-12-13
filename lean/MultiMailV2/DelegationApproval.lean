/-!
# Unified ML-DSA-65 Owner Delegation & Approval Proofs (`DelegationApproval.lean`)

Formally models and proves the core structural invariants of `layr0-delegation-v1`
and `layr0-approval-v1` over **executable** verifiers (`walkPrfChain`,
`verifyApprovalBool`, `consumeApprovalNonce`) mirroring `src/proof/delegation-v1.ts`:

Every theorem is proved completely inside the Lean 4 kernel with zero incomplete proofs,
zero kernel-bypassing reflection, and standard axioms only (`propext`, `Classical.choice`, `Quot.sound`):

1. `scope_attenuates_trans` (T1): Monotonic scope attenuation (capability,
   `requires_approval`, monetary ceiling/currency, hourly/daily rate limits) is transitive.
2. `chain_scope_attenuation_monotone` (T1): Any valid multi-hop delegation chain
   implies non-empty `leaf.scopes ⊆ root.scopes` (effective authority never widens).
3. `chain_window_attenuation_monotone` (T1): Any valid multi-hop delegation chain
   implies `root.notBefore ≤ leaf.notBefore` and `leaf.expiresAt ≤ root.expiresAt`.
4. `chain_bounded_depth_and_acyclic` (T1): Any valid delegation chain has
   `1 ≤ chain.length ≤ 4` and strictly duplicate-free (acyclic) `prf` digests.
5. `prf_walk_rejects_cycle_and_overflow` (T1): Executable `walkPrfChain` over multi-root
   `trustedRoots` and `now ± skew` terminates within 4 steps, rejects cycles / depth > 4,
   and only returns valid acyclic chains of depth `≤ 4`.
6. `approval_digest_binding_sound` (T1): Over executable `verifyApprovalBool`, an
   approval accepted for `action_digest_1` is ALWAYS rejected for `action_digest_2 ≠ action_digest_1`.
7. `approval_agent_binding_sound` (T1): Over executable `verifyApprovalBool`, an
   approval accepted for `agent_1` is ALWAYS rejected for `agent_2 ≠ agent_1` and binds `leafDlg.subject`.
8. `approval_root_owner_and_no_escalation` (T1): Over executable `verifyApprovalBool`
   with multi-root `trustedRoots`, an accepted approval binds `a.ownerDid = root.issuer ∈ trustedRoots`
   (rejecting any other trusted root `owner_2 ≠ root.issuer`), binds `a.actionKind ↔ reqCap`,
   enforces active delegation window at `now ± skew`, and NEVER escalates capability or
   monetary authority beyond the root owner's delegated scopes.
9. `approval_nonce_replay_rejected` (T1): After executable `consumeApprovalNonce` succeeds
   and transitions `usedNonces → usedNonces'`, both `verifyApprovalBool` and
   `consumeApprovalNonce` unconditionally reject any replay of the same approval.
10. `approval_expired_delegation_rejected` (T1): Over executable `verifyApprovalBool`,
    any delegation whose window is inactive at `now ± skew` is unconditionally rejected
    even when the approval's own window is active.
11. `four_mldsa65_signatures_exceed_cf_header_budget` (T1): Any custom header set whose
    separately base64url-encoded bundles carry at least four 3,309-byte ML-DSA-65 signatures
    measures more than Cloudflare's 16,384 B budget (`4 * ceil(3309 * 4 / 3) = 17,648`).
12. `preflight_failure_preserves_nonce_and_tokens` (T1): In the executable owner-approved
    send admission model, a failed deterministic pre-send check (header budget, transport)
    leaves the used-nonce set, rate tokens, and send count unchanged.
13. `preflight_failure_retry_delivers` (T1): After a failed pre-send check, retrying the
    same fresh approval nonce with a passing check and an available token delivers.
14. `owner_approved_send_at_most_once` (T1): Once an approval nonce has delivered, no later
    admission with that nonce ever delivers again or changes the send count.
-/

namespace MultiMailV2

abbrev DidV1 := String
abbrev DigestV1 := String
abbrev NonceV1 := String
abbrev CurrencyV1 := String

/-- Maximum delegation chain length (1..4 records). -/
def maxDelegationDepthV1 : Nat := 4

-- ============================================================================
-- Part 1: Structured Capabilities, Time Windows & Monotonic Attenuation Preorder
-- ============================================================================

/-- Structured capability `<domain>:<action>[:<resource>]`.
    `action = none` represents wildcard `*`; `resource = none` represents unconstrained / `*`. -/
structure CapabilityV1 where
  domain   : String
  action   : Option String
  resource : Option String
  deriving DecidableEq, Repr

/-- Structured delegation scope matching `DelegationScopeV1` in `src/proof/delegation-v1.ts`. -/
structure ScopeV1 where
  cap              : CapabilityV1
  requiresApproval : Bool
  maxAmountMinor   : Option Nat
  currency         : Option CurrencyV1
  maxPerHour       : Option Nat
  maxPerDay        : Option Nat
  deriving DecidableEq, Repr

/-- Overflow-safe time-window check mirroring `not_before - now <= skew && now - exp <= skew`. -/
def windowActiveAt (nbf exp now skew : Nat) : Bool :=
  decide (nbf ≤ exp) && decide (nbf - now ≤ skew) && decide (now - exp ≤ skew)

/-- Concrete `action_kind` (`<domain>:<action>`, no wildcard) matching `reqCap`. -/
def actionKindMatchesCap (actionKind : String) (reqCap : CapabilityV1) : Bool :=
  match reqCap.action with
  | none => false
  | some act => (reqCap.domain ++ ":" ++ act) == actionKind

/-- Capability attenuation preorder (`child ⊆ parent`). -/
def capAttenuates (child parent : CapabilityV1) : Prop :=
  child.domain = parent.domain ∧
  (parent.action = none ∨ child.action = parent.action) ∧
  (parent.resource = none ∨ child.resource = parent.resource)

/-- Decidable boolean version of `capAttenuates`. -/
def capAttenuatesBool (child parent : CapabilityV1) : Bool :=
  (child.domain == parent.domain) &&
  (parent.action.isNone || child.action == parent.action) &&
  (parent.resource.isNone || child.resource == parent.resource)

/-- Optional upper-bound attenuation: if parent sets a bound, child must set a bound `≤` parent's. -/
def boundAttenuates (child parent : Option Nat) : Prop :=
  match parent with
  | none => True
  | some p => ∃ c, child = some c ∧ c ≤ p

/-- Decidable boolean version of `boundAttenuates`. -/
def boundAttenuatesBool (child parent : Option Nat) : Bool :=
  match parent, child with
  | none, _ => true
  | some p, some c => decide (c ≤ p)
  | some _, none => false

/-- Optional currency constraint: if parent pins a currency, child must preserve it. -/
def currencyAttenuates (child parent : Option CurrencyV1) : Prop :=
  match parent with
  | none => True
  | some p => child = some p

/-- Decidable boolean version of `currencyAttenuates`. -/
def currencyAttenuatesBool (child parent : Option CurrencyV1) : Bool :=
  match parent, child with
  | none, _ => true
  | some p, some c => c == p
  | some _, none => false

/-- Full scope attenuation preorder (`child ⊆ parent`). -/
def scopeAttenuates (child parent : ScopeV1) : Prop :=
  capAttenuates child.cap parent.cap ∧
  (parent.requiresApproval = true → child.requiresApproval = true) ∧
  boundAttenuates child.maxAmountMinor parent.maxAmountMinor ∧
  currencyAttenuates child.currency parent.currency ∧
  boundAttenuates child.maxPerHour parent.maxPerHour ∧
  boundAttenuates child.maxPerDay parent.maxPerDay

/-- Decidable boolean version of `scopeAttenuates`. -/
def scopeAttenuatesBool (child parent : ScopeV1) : Bool :=
  capAttenuatesBool child.cap parent.cap &&
  (!parent.requiresApproval || child.requiresApproval) &&
  boundAttenuatesBool child.maxAmountMinor parent.maxAmountMinor &&
  currencyAttenuatesBool child.currency parent.currency &&
  boundAttenuatesBool child.maxPerHour parent.maxPerHour &&
  boundAttenuatesBool child.maxPerDay parent.maxPerDay

/-- List-level scope containment requiring non-empty `child` and `parent` (matching TS). -/
def scopesSubset (child parent : List ScopeV1) : Prop :=
  child ≠ [] ∧ parent ≠ [] ∧ ∀ cs ∈ child, ∃ ps ∈ parent, scopeAttenuates cs ps

/-- Decidable boolean version of `scopesSubset` (rejects empty lists). -/
def scopesSubsetBool (child parent : List ScopeV1) : Bool :=
  !child.isEmpty && !parent.isEmpty &&
  child.all (fun cs => parent.any (fun ps => scopeAttenuatesBool cs ps))

/-- Whether a concrete scope authorizes a concrete action request `(reqCap, reqAmt, reqCur)`. -/
def scopeAuthorizes (s : ScopeV1) (reqCap : CapabilityV1)
    (reqAmt : Option Nat) (reqCur : Option CurrencyV1) : Prop :=
  capAttenuates reqCap s.cap ∧
  boundAttenuates reqAmt s.maxAmountMinor ∧
  currencyAttenuates reqCur s.currency

/-- Decidable boolean version of `scopeAuthorizes`. -/
def scopeAuthorizesBool (s : ScopeV1) (reqCap : CapabilityV1)
    (reqAmt : Option Nat) (reqCur : Option CurrencyV1) : Bool :=
  capAttenuatesBool reqCap s.cap &&
  boundAttenuatesBool reqAmt s.maxAmountMinor &&
  currencyAttenuatesBool reqCur s.currency

-- Preorder & reflection lemmas

theorem cap_attenuates_trans {a b c : CapabilityV1}
    (hab : capAttenuates a b) (hbc : capAttenuates b c) :
    capAttenuates a c := by
  rcases hab with ⟨hd1, ha1, hr1⟩
  rcases hbc with ⟨hd2, ha2, hr2⟩
  refine ⟨hd1.trans hd2, ?_, ?_⟩
  · cases ha2 with
    | inl hcNone => exact Or.inl hcNone
    | inr hbcAct =>
      cases ha1 with
      | inl hbNone => exact Or.inl (by rw [← hbcAct, hbNone])
      | inr habAct => exact Or.inr (habAct.trans hbcAct)
  · cases hr2 with
    | inl hcNone => exact Or.inl hcNone
    | inr hbcRes =>
      cases hr1 with
      | inl hbNone => exact Or.inl (by rw [← hbcRes, hbNone])
      | inr habRes => exact Or.inr (habRes.trans hbcRes)

theorem bound_attenuates_trans {a b c : Option Nat}
    (hab : boundAttenuates a b) (hbc : boundAttenuates b c) :
    boundAttenuates a c := by
  cases c with
  | none => trivial
  | some vc =>
    rcases hbc with ⟨vb, rfl, hbcLe⟩
    rcases hab with ⟨va, rfl, habLe⟩
    exact ⟨va, rfl, Nat.le_trans habLe hbcLe⟩

theorem currency_attenuates_trans {a b c : Option CurrencyV1}
    (hab : currencyAttenuates a b) (hbc : currencyAttenuates b c) :
    currencyAttenuates a c := by
  cases c with
  | none => trivial
  | some vc =>
    rw [hbc] at hab
    exact hab

/--
Theorem 1 (`scope_attenuates_trans`, T1):
Scope attenuation is transitive across capability narrowing, `requires_approval`
monotonicity, monetary ceilings, currencies, and hourly/daily rate ceilings.
-/
theorem scope_attenuates_trans {a b c : ScopeV1}
    (hab : scopeAttenuates a b) (hbc : scopeAttenuates b c) :
    scopeAttenuates a c := by
  rcases hab with ⟨hc1, ha1, hm1, hcur1, hh1, hd1⟩
  rcases hbc with ⟨hc2, ha2, hm2, hcur2, hh2, hd2⟩
  exact ⟨
    cap_attenuates_trans hc1 hc2,
    fun h => ha1 (ha2 h),
    bound_attenuates_trans hm1 hm2,
    currency_attenuates_trans hcur1 hcur2,
    bound_attenuates_trans hh1 hh2,
    bound_attenuates_trans hd1 hd2
  ⟩

theorem scopes_subset_trans {a b c : List ScopeV1}
    (hab : scopesSubset a b) (hbc : scopesSubset b c) :
    scopesSubset a c := by
  rcases hab with ⟨haNe, _, habAll⟩
  rcases hbc with ⟨_, hcNe, hbcAll⟩
  refine ⟨haNe, hcNe, ?_⟩
  intro sa hsa
  rcases habAll sa hsa with ⟨sb, hsb, h1⟩
  rcases hbcAll sb hsb with ⟨sc, hsc, h2⟩
  exact ⟨sc, hsc, scope_attenuates_trans h1 h2⟩

theorem scope_authorizes_upward {child parent : ScopeV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    (hAuth : scopeAuthorizes child reqCap reqAmt reqCur)
    (hAtt : scopeAttenuates child parent) :
    scopeAuthorizes parent reqCap reqAmt reqCur := by
  rcases hAuth with ⟨hc, hm, hcur⟩
  rcases hAtt with ⟨hc2, _, hm2, hcur2, _, _⟩
  exact ⟨
    cap_attenuates_trans hc hc2,
    bound_attenuates_trans hm hm2,
    currency_attenuates_trans hcur hcur2
  ⟩

private theorem cap_attenuates_of_bool {child parent : CapabilityV1}
    (h : capAttenuatesBool child parent = true) :
    capAttenuates child parent := by
  simp only [capAttenuatesBool, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with ⟨⟨hd, ha⟩, hr⟩
  refine ⟨hd, ?_, ?_⟩
  · cases ha with
    | inl hNone =>
      cases hpa : parent.action with
      | none => exact Or.inl rfl
      | some _ => simp [hpa] at hNone
    | inr hEq => exact Or.inr hEq
  · cases hr with
    | inl hNone =>
      cases hpr : parent.resource with
      | none => exact Or.inl rfl
      | some _ => simp [hpr] at hNone
    | inr hEq => exact Or.inr hEq

private theorem bound_attenuates_of_bool {child parent : Option Nat}
    (h : boundAttenuatesBool child parent = true) :
    boundAttenuates child parent := by
  cases parent with
  | none => trivial
  | some p =>
    cases child with
    | none => simp [boundAttenuatesBool] at h
    | some c =>
      simp [boundAttenuatesBool] at h
      exact ⟨c, rfl, h⟩

private theorem currency_attenuates_of_bool {child parent : Option CurrencyV1}
    (h : currencyAttenuatesBool child parent = true) :
    currencyAttenuates child parent := by
  cases parent with
  | none => trivial
  | some p =>
    cases child with
    | none => simp [currencyAttenuatesBool] at h
    | some c =>
      simp [currencyAttenuatesBool] at h
      exact congrArg some h

private theorem scope_attenuates_of_bool {child parent : ScopeV1}
    (h : scopeAttenuatesBool child parent = true) :
    scopeAttenuates child parent := by
  simp only [scopeAttenuatesBool, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at h
  rcases h with ⟨⟨⟨⟨⟨hc, ha⟩, hm⟩, hcur⟩, hh⟩, hd⟩
  refine ⟨
    cap_attenuates_of_bool hc,
    ?_,
    bound_attenuates_of_bool hm,
    currency_attenuates_of_bool hcur,
    bound_attenuates_of_bool hh,
    bound_attenuates_of_bool hd
  ⟩
  intro hp
  cases ha with
  | inl hFalse => rw [hp] at hFalse; cases hFalse
  | inr hTrue => exact hTrue

private theorem scopes_subset_of_bool {child parent : List ScopeV1}
    (h : scopesSubsetBool child parent = true) :
    scopesSubset child parent := by
  simp only [scopesSubsetBool, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
    List.all_eq_true, List.any_eq_true] at h
  rcases h with ⟨⟨hChildNe, hParentNe⟩, hAll⟩
  refine ⟨hChildNe, hParentNe, ?_⟩
  intro cs hcs
  rcases hAll cs hcs with ⟨ps, hps, hAtt⟩
  exact ⟨ps, hps, scope_attenuates_of_bool hAtt⟩

private theorem scope_authorizes_of_bool {s : ScopeV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    (h : scopeAuthorizesBool s reqCap reqAmt reqCur = true) :
    scopeAuthorizes s reqCap reqAmt reqCur := by
  simp only [scopeAuthorizesBool, Bool.and_eq_true] at h
  rcases h with ⟨⟨hc, hm⟩, hcur⟩
  exact ⟨cap_attenuates_of_bool hc, bound_attenuates_of_bool hm, currency_attenuates_of_bool hcur⟩

-- ============================================================================
-- Part 2: Delegation Records & Multi-Root Chain Invariants
-- ============================================================================

/-- Modeled `layr0-delegation-v1` record (after ML-DSA-65 verification). -/
structure DelegationV1 where
  id        : String
  digest    : DigestV1
  issuer    : DidV1
  subject   : DidV1
  scopes    : List ScopeV1
  notBefore : Nat
  expiresAt : Nat
  prf       : Option DigestV1
  deriving DecidableEq, Repr

/--
Inductive specification of a valid, acyclic, monotonically attenuated delegation
chain `[leaf, ..., root]` rooted at some owner in multi-root `trustedRoots`,
active at `now ± skew`, with non-empty scopes and depth `1 ≤ length ≤ 4`.
-/
inductive ValidDelegationChain (trustedRoots : List DidV1) (now skew : Nat) :
    List DelegationV1 → Prop where
  | root (r : DelegationV1)
      (hPrf : r.prf = none)
      (hTrusted : r.issuer ∈ trustedRoots)
      (hScopesNe : r.scopes ≠ [])
      (hWinActive : windowActiveAt r.notBefore r.expiresAt now skew = true) :
      ValidDelegationChain trustedRoots now skew [r]
  | step (child parent : DelegationV1) (rest : List DelegationV1)
      (hTail : ValidDelegationChain trustedRoots now skew (parent :: rest))
      (hDepth : (child :: parent :: rest).length ≤ maxDelegationDepthV1)
      (hFresh : child.digest ∉ (parent :: rest).map (·.digest))
      (hPrf : child.prf = some parent.digest)
      (hLink : child.issuer = parent.subject)
      (hScopesNe : child.scopes ≠ [])
      (hWinActive : windowActiveAt child.notBefore child.expiresAt now skew = true)
      (hNbf : parent.notBefore ≤ child.notBefore)
      (hExp : child.expiresAt ≤ parent.expiresAt)
      (hScope : scopesSubset child.scopes parent.scopes) :
      ValidDelegationChain trustedRoots now skew (child :: parent :: rest)

private theorem valid_chain_root_trusted
    {trustedRoots : List DidV1} {now skew : Nat} {chain : List DelegationV1}
    (hValid : ValidDelegationChain trustedRoots now skew chain)
    (hne : chain ≠ []) :
    (chain.getLast hne).issuer ∈ trustedRoots := by
  induction hValid with
  | root r _ hTrusted _ _ =>
    simpa using hTrusted
  | step child parent rest _ _ _ _ _ _ _ _ _ _ ih =>
    simpa using ih (by simp)

/--
Theorem 2 (`chain_scope_attenuation_monotone`, T1):
For any valid multi-hop delegation chain, `leaf.scopes` and `root.scopes` are non-empty
and every scope in `leaf.scopes` is monotonically attenuated under some scope in `root.scopes`.
-/
theorem chain_scope_attenuation_monotone
    {trustedRoots : List DidV1} {now skew : Nat} {chain : List DelegationV1}
    (hValid : ValidDelegationChain trustedRoots now skew chain)
    (hne : chain ≠ []) :
    scopesSubset (chain.head hne).scopes (chain.getLast hne).scopes := by
  induction hValid with
  | root r _ _ hScopesNe _ =>
    refine ⟨hScopesNe, hScopesNe, ?_⟩
    intro s hs
    refine ⟨s, hs, ?_⟩
    refine ⟨⟨rfl, Or.inr rfl, Or.inr rfl⟩, fun h => h, ?_, ?_, ?_, ?_⟩
    · cases s.maxAmountMinor with
      | none => trivial
      | some v => exact ⟨v, rfl, Nat.le_refl v⟩
    · cases s.currency with
      | none => trivial
      | some _ => rfl
    · cases s.maxPerHour with
      | none => trivial
      | some v => exact ⟨v, rfl, Nat.le_refl v⟩
    · cases s.maxPerDay with
      | none => trivial
      | some v => exact ⟨v, rfl, Nat.le_refl v⟩
  | step child parent rest _ _ _ _ _ _ _ _ _ hScope ih =>
    have hTailSub : scopesSubset parent.scopes ((parent :: rest).getLast (by simp)).scopes :=
      ih (by simp)
    simpa using scopes_subset_trans hScope hTailSub

/--
Theorem 3 (`chain_window_attenuation_monotone`, T1):
For any valid multi-hop delegation chain, the leaf delegation's validity window
`[leaf.notBefore, leaf.expiresAt]` is contained within the root owner's validity window.
-/
theorem chain_window_attenuation_monotone
    {trustedRoots : List DidV1} {now skew : Nat} {chain : List DelegationV1}
    (hValid : ValidDelegationChain trustedRoots now skew chain)
    (hne : chain ≠ []) :
    (chain.getLast hne).notBefore ≤ (chain.head hne).notBefore ∧
    (chain.head hne).expiresAt ≤ (chain.getLast hne).expiresAt := by
  induction hValid with
  | root r _ _ _ _ =>
    exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | step child parent rest _ _ _ _ _ _ _ hNbf hExp _ ih =>
    rcases ih (by simp) with ⟨hRootNbf, hRootExp⟩
    exact ⟨Nat.le_trans hRootNbf hNbf, Nat.le_trans hExp hRootExp⟩

/--
Theorem 4 (`chain_bounded_depth_and_acyclic`, T1):
Any valid delegation chain has depth in `[1, 4]` and strictly duplicate-free
(acyclic) `prf` digests.
-/
theorem chain_bounded_depth_and_acyclic
    {trustedRoots : List DidV1} {now skew : Nat} {chain : List DelegationV1}
    (hValid : ValidDelegationChain trustedRoots now skew chain) :
    1 ≤ chain.length ∧
    chain.length ≤ maxDelegationDepthV1 ∧
    (chain.map (·.digest)).Nodup := by
  induction hValid with
  | root r _ _ _ _ =>
    refine ⟨by simp, by simp [maxDelegationDepthV1], ?_⟩
    simp
  | step child parent rest _ hDepth hFresh _ _ _ _ _ _ _ ih =>
    rcases ih with ⟨_, _, hNodup⟩
    refine ⟨by simp, hDepth, ?_⟩
    exact List.nodup_cons.mpr ⟨hFresh, hNodup⟩

-- ============================================================================
-- Part 3: Executable Bounded-Fuel `prf` Walker (Termination & Cycle Rejection)
-- ============================================================================

/--
Executable recursive `prf` chain walker mirroring `verifyDelegationChain` in
`src/proof/delegation-v1.ts`: enforces visited-set acyclicity, bounded depth `fuel`,
non-empty scopes, time window at `now ± skew`, multi-root trust,
`child.issuer = parent.subject`, window containment, and scope attenuation.
-/
def walkPrfChain (store : DigestV1 → Option DelegationV1)
    (trustedRoots : List DidV1) (now skew : Nat) :
    Nat → List DigestV1 → DelegationV1 → Option (List DelegationV1)
  | 0, _, _ => none
  | fuel + 1, visited, cur =>
    if cur.digest ∈ visited then
      none
    else if cur.scopes.isEmpty then
      none
    else if !windowActiveAt cur.notBefore cur.expiresAt now skew then
      none
    else
      match cur.prf with
      | none =>
        if trustedRoots.contains cur.issuer then some [cur] else none
      | some pDigest =>
        let visited' := cur.digest :: visited
        if pDigest ∈ visited' then
          none
        else
          match store pDigest with
          | none => none
          | some parent =>
            if (parent.digest == pDigest) &&
               (cur.issuer == parent.subject) &&
               decide (parent.notBefore ≤ cur.notBefore) &&
               decide (cur.expiresAt ≤ parent.expiresAt) &&
               scopesSubsetBool cur.scopes parent.scopes then
              match walkPrfChain store trustedRoots now skew fuel visited' parent with
              | none => none
              | some tail => some (cur :: tail)
            else
              none

private theorem walk_prf_chain_sound
    (store : DigestV1 → Option DelegationV1)
    (trustedRoots : List DidV1) (now skew : Nat) :
    ∀ (fuel : Nat) (visited : List DigestV1) (cur : DelegationV1) (chain : List DelegationV1),
      fuel + visited.length ≤ maxDelegationDepthV1 →
      walkPrfChain store trustedRoots now skew fuel visited cur = some chain →
      ValidDelegationChain trustedRoots now skew chain ∧
      chain.length ≤ fuel ∧
      (∀ d ∈ chain.map (·.digest), d ∉ visited) ∧
      ∃ rest, chain = cur :: rest := by
  intro fuel
  induction fuel with
  | zero =>
    intro visited cur chain _ hWalk
    simp [walkPrfChain] at hWalk
  | succ f ih =>
    intro visited cur chain hBudget hWalk
    unfold walkPrfChain at hWalk
    by_cases hVis : cur.digest ∈ visited
    · simp [hVis] at hWalk
    · simp only [hVis, ↓reduceIte] at hWalk
      cases hEmpty : cur.scopes.isEmpty with
      | true =>
        simp [hEmpty] at hWalk
      | false =>
        simp only [hEmpty, Bool.false_eq_true, ↓reduceIte] at hWalk
        have hScopesNe : cur.scopes ≠ [] := List.isEmpty_eq_false_iff.mp hEmpty
        cases hWin : windowActiveAt cur.notBefore cur.expiresAt now skew with
        | false =>
          simp [hWin] at hWalk
        | true =>
          simp only [hWin, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hWalk
          cases hPrf : cur.prf with
          | none =>
            rw [hPrf] at hWalk
            dsimp only at hWalk
            cases hRoot : trustedRoots.contains cur.issuer with
            | false =>
              rw [hRoot] at hWalk
              simp at hWalk
            | true =>
              rw [hRoot] at hWalk
              simp only [↓reduceIte, Option.some.injEq] at hWalk
              subst hWalk
              have hMem : cur.issuer ∈ trustedRoots := List.elem_iff.mp hRoot
              refine ⟨ValidDelegationChain.root cur hPrf hMem hScopesNe hWin, ?_, ?_, ⟨[], rfl⟩⟩
              · simp
              · intro d hd
                simp at hd
                rw [hd]
                exact hVis
          | some pDigest =>
            rw [hPrf] at hWalk
            dsimp only at hWalk
            by_cases hParVis : pDigest ∈ cur.digest :: visited
            · simp [hParVis] at hWalk
            · simp only [hParVis, ↓reduceIte] at hWalk
              cases hStore : store pDigest with
              | none =>
                rw [hStore] at hWalk
                cases hWalk
              | some parent =>
                rw [hStore] at hWalk
                dsimp only at hWalk
                cases hEdge : ((parent.digest == pDigest) &&
                    (cur.issuer == parent.subject) &&
                    decide (parent.notBefore ≤ cur.notBefore) &&
                    decide (cur.expiresAt ≤ parent.expiresAt) &&
                    scopesSubsetBool cur.scopes parent.scopes) with
                | false =>
                  simp [hEdge] at hWalk
                | true =>
                  simp only [hEdge, ↓reduceIte] at hWalk
                  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hEdge
                  rcases hEdge with ⟨⟨⟨⟨hParDigest, hLink⟩, hNbf⟩, hExp⟩, hScopeBool⟩
                  cases hRec : walkPrfChain store trustedRoots now skew f (cur.digest :: visited) parent with
                  | none =>
                    rw [hRec] at hWalk
                    cases hWalk
                  | some tail =>
                    rw [hRec] at hWalk
                    injection hWalk with hEq
                    subst hEq
                    have hBudget' : f + (cur.digest :: visited).length ≤ maxDelegationDepthV1 := by
                      simp only [List.length_cons]
                      omega
                    rcases ih (cur.digest :: visited) parent tail hBudget' hRec with
                      ⟨hTailValid, hTailLen, hTailDisj, ⟨tailRest, rfl⟩⟩
                    have hDepth : (cur :: parent :: tailRest).length ≤ maxDelegationDepthV1 := by
                      simp only [List.length_cons] at hTailLen ⊢
                      omega
                    have hFresh : cur.digest ∉ (parent :: tailRest).map (·.digest) := by
                      intro hIn
                      exact hTailDisj cur.digest hIn (by simp)
                    have hPrfEq : cur.prf = some parent.digest := by
                      rw [hPrf, hParDigest]
                    have hStepValid :
                        ValidDelegationChain trustedRoots now skew (cur :: parent :: tailRest) :=
                      ValidDelegationChain.step cur parent tailRest hTailValid hDepth hFresh
                        hPrfEq hLink hScopesNe hWin hNbf hExp (scopes_subset_of_bool hScopeBool)
                    refine ⟨hStepValid, ?_, ?_, ⟨parent :: tailRest, rfl⟩⟩
                    · simp only [List.length_cons] at hTailLen ⊢
                      omega
                    · intro d hd
                      simp only [List.map_cons, List.mem_cons] at hd
                      cases hd with
                      | inl hEqD =>
                        rw [hEqD]
                        exact hVis
                      | inr hInTail =>
                        intro hInVis
                        exact hTailDisj d (by simpa using hInTail) (List.mem_cons_of_mem _ hInVis)

/--
Theorem 5 (`prf_walk_rejects_cycle_and_overflow`, T1):
The executable bounded-fuel `prf` chain walker terminates within `maxDelegationDepthV1 = 4`
steps, rejects any cycle or depth overflow, and every accepted walk yields a valid,
acyclic delegation chain of length `≤ 4`.
-/
theorem prf_walk_rejects_cycle_and_overflow
    (store : DigestV1 → Option DelegationV1)
    (trustedRoots : List DidV1) (now skew : Nat)
    (cur : DelegationV1) (chain : List DelegationV1)
    (hWalk : walkPrfChain store trustedRoots now skew maxDelegationDepthV1 [] cur = some chain) :
    ValidDelegationChain trustedRoots now skew chain ∧
    chain.length ≤ maxDelegationDepthV1 ∧
    (chain.map (·.digest)).Nodup := by
  rcases walk_prf_chain_sound store trustedRoots now skew maxDelegationDepthV1 [] cur chain
    (by simp [maxDelegationDepthV1]) hWalk with ⟨hValid, hLen, _, _⟩
  rcases chain_bounded_depth_and_acyclic hValid with ⟨_, _, hNodup⟩
  exact ⟨hValid, hLen, hNodup⟩

-- ============================================================================
-- Part 4: Executable Human-Owner Approval Verifier & Nonce State Transition
-- ============================================================================

/-- Modeled `layr0-approval-v1` record (after ML-DSA-65 verification). -/
structure ApprovalV1 where
  id               : String
  ownerDid         : DidV1
  agentDid         : DidV1
  delegationDigest : DigestV1
  actionKind       : String
  actionDigest     : DigestV1
  issuedAt         : Nat
  expiresAt        : Nat
  nonce            : NonceV1
  deriving DecidableEq, Repr

/--
Executable approval verifier mirroring `verifyOwnerApproval` in `src/proof/delegation-v1.ts`:
- Verifies the delegation chain via `walkPrfChain` against multi-root `trustedRoots` at `now ± skew`.
- Checks leaf delegation validity window at `now ± skew` (P1-2).
- Binds `ownerDid = root.issuer`, `agentDid = leaf.subject = expectedAgent`, `delegationDigest = leaf.digest`.
- Binds `actionKind = expectedActionKind`, `actionKindMatchesCap a.actionKind reqCap`, and `actionDigest = expectedDigest`.
- Verifies `leaf.scopes` authorizes `(reqCap, reqAmt, reqCur)`.
- Checks approval validity window at `now ± skew` and nonce freshness against `usedNonces`.
-/
def verifyApprovalBool
    (store : DigestV1 → Option DelegationV1) (trustedRoots : List DidV1)
    (usedNonces : List NonceV1)
    (expectedActionKind : String) (expectedDigest : DigestV1) (expectedAgent : DidV1)
    (reqCap : CapabilityV1) (reqAmt : Option Nat) (reqCur : Option CurrencyV1)
    (now skew : Nat)
    (leafDlg : DelegationV1) (a : ApprovalV1) : Bool :=
  match walkPrfChain store trustedRoots now skew maxDelegationDepthV1 [] leafDlg with
  | none => false
  | some chain =>
    match chain.head?, chain.getLast? with
    | some leaf, some root =>
      windowActiveAt leaf.notBefore leaf.expiresAt now skew &&
      (a.ownerDid == root.issuer) &&
      (a.agentDid == leaf.subject) &&
      (a.agentDid == expectedAgent) &&
      (a.delegationDigest == leaf.digest) &&
      (a.actionKind == expectedActionKind) &&
      actionKindMatchesCap a.actionKind reqCap &&
      (a.actionDigest == expectedDigest) &&
      leaf.scopes.any (fun s => scopeAuthorizesBool s reqCap reqAmt reqCur) &&
      windowActiveAt a.issuedAt a.expiresAt now skew &&
      !(usedNonces.contains a.nonce)
    | _, _ => false

/--
Executable single-use approval nonce state transition: succeeds iff `verifyApprovalBool`
returns `true`, atomically recording `a.nonce` into `usedNonces`.
-/
def consumeApprovalNonce
    (store : DigestV1 → Option DelegationV1) (trustedRoots : List DidV1)
    (usedNonces : List NonceV1)
    (expectedActionKind : String) (expectedDigest : DigestV1) (expectedAgent : DidV1)
    (reqCap : CapabilityV1) (reqAmt : Option Nat) (reqCur : Option CurrencyV1)
    (now skew : Nat)
    (leafDlg : DelegationV1) (a : ApprovalV1) : Option (List NonceV1) :=
  if verifyApprovalBool store trustedRoots usedNonces expectedActionKind expectedDigest
       expectedAgent reqCap reqAmt reqCur now skew leafDlg a then
    some (a.nonce :: usedNonces)
  else
    none

private theorem verify_approval_bool_elim
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces : List NonceV1}
    {expectedActionKind : String} {expectedDigest : DigestV1} {expectedAgent : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hOk : verifyApprovalBool store trustedRoots usedNonces expectedActionKind expectedDigest
             expectedAgent reqCap reqAmt reqCur now skew leafDlg a = true) :
    ∃ chain,
      walkPrfChain store trustedRoots now skew maxDelegationDepthV1 [] leafDlg = some chain ∧
      ∃ (hne : chain ≠ []),
        chain.head hne = leafDlg ∧
        windowActiveAt leafDlg.notBefore leafDlg.expiresAt now skew = true ∧
        a.ownerDid = (chain.getLast hne).issuer ∧
        a.agentDid = leafDlg.subject ∧
        a.agentDid = expectedAgent ∧
        a.delegationDigest = leafDlg.digest ∧
        a.actionKind = expectedActionKind ∧
        actionKindMatchesCap a.actionKind reqCap = true ∧
        a.actionDigest = expectedDigest ∧
        (∃ s ∈ leafDlg.scopes, scopeAuthorizes s reqCap reqAmt reqCur) ∧
        windowActiveAt a.issuedAt a.expiresAt now skew = true ∧
        a.nonce ∉ usedNonces := by
  unfold verifyApprovalBool at hOk
  cases hWalk : walkPrfChain store trustedRoots now skew maxDelegationDepthV1 [] leafDlg with
  | none =>
    rw [hWalk] at hOk
    cases hOk
  | some chain =>
    rw [hWalk] at hOk
    dsimp only at hOk
    rcases walk_prf_chain_sound store trustedRoots now skew maxDelegationDepthV1 [] leafDlg chain
      (by simp [maxDelegationDepthV1]) hWalk with ⟨_, _, _, ⟨rest, hChainEq⟩⟩
    have hne : chain ≠ [] := by rw [hChainEq]; simp
    have hHead : chain.head hne = leafDlg := by simp [hChainEq]
    have hHeadOpt : chain.head? = some (chain.head hne) := by
      cases chain with
      | nil => exact absurd rfl hne
      | cons _ _ => rfl
    have hLastOpt : chain.getLast? = some (chain.getLast hne) :=
      List.getLast?_eq_some_getLast hne
    rw [hHeadOpt, hLastOpt, hHead] at hOk
    dsimp only at hOk
    simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true', List.any_eq_true] at hOk
    rcases hOk with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hLeafWin, hOwner⟩, hAgLeaf⟩, hAgReq⟩, hDlgDig⟩, hKind⟩, hKindCap⟩, hActDig⟩,
      ⟨s, hsMem, hsAuthBool⟩⟩, hApprWin⟩, hNotUsed⟩
    have hNonceFresh : a.nonce ∉ usedNonces := by
      intro hIn
      have hCont : usedNonces.contains a.nonce = true := List.elem_iff.mpr hIn
      rw [hCont] at hNotUsed
      cases hNotUsed
    exact ⟨chain, rfl, hne, hHead, hLeafWin, hOwner, hAgLeaf, hAgReq, hDlgDig, hKind, hKindCap,
      hActDig, ⟨s, hsMem, scope_authorizes_of_bool hsAuthBool⟩, hApprWin, hNonceFresh⟩

/--
Theorem 6 (`approval_digest_binding_sound`, T1):
Over executable `verifyApprovalBool`, an approval accepted for `action_digest_1`
is ALWAYS rejected for any distinct `action_digest_2 ≠ action_digest_1`.
-/
theorem approval_digest_binding_sound
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces : List NonceV1}
    {expectedActionKind : String} {d1 d2 : DigestV1} {agent : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hValid : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d1 agent
                reqCap reqAmt reqCur now skew leafDlg a = true)
    (hNe : d2 ≠ d1) :
    verifyApprovalBool store trustedRoots usedNonces expectedActionKind d2 agent
      reqCap reqAmt reqCur now skew leafDlg a = false := by
  cases h2 : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d2 agent
      reqCap reqAmt reqCur now skew leafDlg a with
  | false => rfl
  | true =>
    rcases verify_approval_bool_elim hValid with ⟨_, _, _, _, _, _, _, _, _, _, _, hEq1, _, _, _⟩
    rcases verify_approval_bool_elim h2 with ⟨_, _, _, _, _, _, _, _, _, _, _, hEq2, _, _, _⟩
    exact absurd (hEq2.symm.trans hEq1) hNe

/--
Theorem 7 (`approval_agent_binding_sound`, T1):
Over executable `verifyApprovalBool`, an approval accepted for `agent_1` binds
`a.agentDid = leafDlg.subject` and is ALWAYS rejected for any distinct `agent_2 ≠ agent_1`.
-/
theorem approval_agent_binding_sound
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces : List NonceV1}
    {expectedActionKind : String} {d : DigestV1} {agent1 agent2 : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hValid : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent1
                reqCap reqAmt reqCur now skew leafDlg a = true)
    (hNe : agent2 ≠ agent1) :
    a.agentDid = leafDlg.subject ∧
    verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent2
      reqCap reqAmt reqCur now skew leafDlg a = false := by
  rcases verify_approval_bool_elim hValid with ⟨_, _, _, _, _, _, hAgLeaf, hAg1, _, _, _, _, _, _, _⟩
  refine ⟨hAgLeaf, ?_⟩
  cases h2 : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent2
      reqCap reqAmt reqCur now skew leafDlg a with
  | false => rfl
  | true =>
    rcases verify_approval_bool_elim h2 with ⟨_, _, _, _, _, _, _, hAg2, _, _, _, _, _, _, _⟩
    exact absurd (hAg2.symm.trans hAg1) hNe

/--
Theorem 8 (`approval_root_owner_and_no_escalation`, T1):
Over executable `verifyApprovalBool` with multi-root `trustedRoots`, every accepted
approval:
1. Binds `a.ownerDid` to the EXACT root owner `root.issuer ∈ trustedRoots` of the walked chain
   (so any other trusted root `owner_2 ≠ root.issuer` is rejected),
2. Binds `a.actionKind` to `reqCap` (`actionKindMatchesCap`),
3. Guarantees `leafDlg`'s window is active at `now ± skew`, and
4. NEVER escalates capability or monetary authority beyond `root.scopes`.
-/
theorem approval_root_owner_and_no_escalation
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces : List NonceV1}
    {expectedActionKind : String} {d : DigestV1} {agent : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hValid : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
                reqCap reqAmt reqCur now skew leafDlg a = true) :
    ∃ chain,
      walkPrfChain store trustedRoots now skew maxDelegationDepthV1 [] leafDlg = some chain ∧
      ∃ (hne : chain ≠ []),
        a.ownerDid = (chain.getLast hne).issuer ∧
        (chain.getLast hne).issuer ∈ trustedRoots ∧
        actionKindMatchesCap a.actionKind reqCap = true ∧
        windowActiveAt leafDlg.notBefore leafDlg.expiresAt now skew = true ∧
        (∀ otherOwner, otherOwner ≠ (chain.getLast hne).issuer →
          verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
            reqCap reqAmt reqCur now skew leafDlg { a with ownerDid := otherOwner } = false) ∧
        ∃ rs ∈ (chain.getLast hne).scopes,
          scopeAuthorizes rs reqCap reqAmt reqCur := by
  rcases verify_approval_bool_elim hValid with
    ⟨chain, hWalk, hne, hHead, hLeafWin, hOwner, _, _, _, _, hKindCap, _, ⟨s, hsMem, hsAuth⟩, _, _⟩
  rcases prf_walk_rejects_cycle_and_overflow store trustedRoots now skew leafDlg chain hWalk with
    ⟨hChainValid, _, _⟩
  have hRootTrusted : (chain.getLast hne).issuer ∈ trustedRoots :=
    valid_chain_root_trusted hChainValid hne
  have hMono := chain_scope_attenuation_monotone hChainValid hne
  rw [hHead] at hMono
  rcases hMono with ⟨_, _, hAll⟩
  rcases hAll s hsMem with ⟨rs, hrsMem, hAtt⟩
  refine ⟨chain, hWalk, hne, hOwner, hRootTrusted, hKindCap, hLeafWin, ?_,
    ⟨rs, hrsMem, scope_authorizes_upward hsAuth hAtt⟩⟩
  intro otherOwner hOtherNe
  cases hOther : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg { a with ownerDid := otherOwner } with
  | false => rfl
  | true =>
    rcases verify_approval_bool_elim hOther with
      ⟨chain2, hWalk2, hne2, _, _, hOwner2, _, _, _, _, _, _, _, _, _⟩
    have hChainEq : chain2 = chain := Option.some.inj (hWalk2.symm.trans hWalk)
    subst hChainEq
    exact absurd hOwner2 hOtherNe

/--
Theorem 9 (`approval_nonce_replay_rejected`, T1):
After executable `consumeApprovalNonce` succeeds and transitions `usedNonces` to
`usedNonces'`, both `verifyApprovalBool` and `consumeApprovalNonce` unconditionally
reject any replay of the same approval.
-/
theorem approval_nonce_replay_rejected
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces usedNonces' : List NonceV1}
    {expectedActionKind : String} {d : DigestV1} {agent : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hConsumed : consumeApprovalNonce store trustedRoots usedNonces expectedActionKind d agent
                   reqCap reqAmt reqCur now skew leafDlg a = some usedNonces') :
    verifyApprovalBool store trustedRoots usedNonces' expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg a = false ∧
    consumeApprovalNonce store trustedRoots usedNonces' expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg a = none := by
  unfold consumeApprovalNonce at hConsumed
  cases hFirst : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg a with
  | false =>
    simp [hFirst] at hConsumed
  | true =>
    simp only [hFirst, ↓reduceIte, Option.some.injEq] at hConsumed
    subst hConsumed
    have hReplayFalse :
        verifyApprovalBool store trustedRoots (a.nonce :: usedNonces) expectedActionKind d agent
          reqCap reqAmt reqCur now skew leafDlg a = false := by
      cases hSecond : verifyApprovalBool store trustedRoots (a.nonce :: usedNonces)
          expectedActionKind d agent reqCap reqAmt reqCur now skew leafDlg a with
      | false => rfl
      | true =>
        rcases verify_approval_bool_elim hSecond with
          ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hFresh⟩
        exact absurd (List.mem_cons_self) hFresh
    refine ⟨hReplayFalse, ?_⟩
    unfold consumeApprovalNonce
    simp [hReplayFalse]

/--
Theorem 10 (`approval_expired_delegation_rejected`, T1):
Over executable `verifyApprovalBool`, any delegation whose validity window is inactive
at `now ± skew` is unconditionally rejected even when the approval itself is unexpired (P1-2).
-/
theorem approval_expired_delegation_rejected
    {store : DigestV1 → Option DelegationV1} {trustedRoots : List DidV1}
    {usedNonces : List NonceV1}
    {expectedActionKind : String} {d : DigestV1} {agent : DidV1}
    {reqCap : CapabilityV1} {reqAmt : Option Nat} {reqCur : Option CurrencyV1}
    {now skew : Nat} {leafDlg : DelegationV1} {a : ApprovalV1}
    (hInactive : windowActiveAt leafDlg.notBefore leafDlg.expiresAt now skew = false) :
    verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg a = false := by
  cases hRes : verifyApprovalBool store trustedRoots usedNonces expectedActionKind d agent
      reqCap reqAmt reqCur now skew leafDlg a with
  | false => rfl
  | true =>
    rcases verify_approval_bool_elim hRes with ⟨_, _, _, _, hActive, _, _, _, _, _, _, _, _, _, _⟩
    rw [hInactive] at hActive
    cases hActive

-- ---------------------------------------------------------------------------
-- Part 5: Pre-send Header Budget & No-Burn Admission Ordering
-- ---------------------------------------------------------------------------

/-- FIPS 204 ML-DSA-65 signature size in bytes (`MLDSA65_SIG_BYTES`). -/
def mlDsa65SigBytes : Nat := 3309

/-- Cloudflare Email Service total custom header budget (`CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES`). -/
def cfMaxCustomHeaderBytes : Nat := 16384

/-- Unpadded base64url length of `n` raw bytes: `ceil(4n / 3)`. -/
def b64urlLen (n : Nat) : Nat := (4 * n + 2) / 3

/--
Lower bound on the Cloudflare-measured size of a custom header set: every bundle
(`X-MM-Proof`, `X-MM-Delegation`, `X-MM-Approval`) is base64url-encoded on its own and
split into header values, and header names, manifests, `": "` and CRLF add `overhead ≥ 0`.
-/
def headerBytesLowerBound (bundles : List Nat) (overhead : Nat) : Nat :=
  overhead + (bundles.map b64urlLen).sum

private theorem b64url_len_subadditive (a b : Nat) :
    b64urlLen (a + b) ≤ b64urlLen a + b64urlLen b := by
  unfold b64urlLen
  omega

private theorem b64url_len_sum_le (bundles : List Nat) :
    b64urlLen bundles.sum ≤ (bundles.map b64urlLen).sum := by
  induction bundles with
  | nil => simp [b64urlLen]
  | cons x xs ih =>
    simp only [List.sum_cons, List.map_cons]
    have hSub := b64url_len_subadditive x xs.sum
    omega

/--
Theorem 11 (`four_mldsa65_signatures_exceed_cf_header_budget`, T1):
If the raw bundles together hold at least four ML-DSA-65 signatures, the header set is
over budget no matter how the bundles are split or how small the remaining fields are.
-/
theorem four_mldsa65_signatures_exceed_cf_header_budget
    (bundles : List Nat) (overhead : Nat)
    (hSigs : 4 * mlDsa65SigBytes ≤ bundles.sum) :
    cfMaxCustomHeaderBytes < headerBytesLowerBound bundles overhead := by
  have hSum := b64url_len_sum_le bundles
  unfold mlDsa65SigBytes at hSigs
  have hB64 : 17648 ≤ b64urlLen bundles.sum := by
    unfold b64urlLen
    omega
  unfold headerBytesLowerBound cfMaxCustomHeaderBytes
  omega

/-- Abstract state touched by an owner-approved `POST /v2/mailboxes/:addr/messages`. -/
structure SendAdmissionState where
  usedNonces : List NonceV1
  tokens     : Nat
  sends      : Nat

/-- Response class of one owner-approved send admission. -/
inductive SendAdmissionOutcome where
  /-- `422 HEADER_BUDGET_EXCEEDED` or `503 TRANSPORT_UNAVAILABLE`. -/
  | preflightRejected
  /-- `429 RATE_LIMIT_EXCEEDED`. -/
  | rateLimited
  /-- `409 APPROVAL_NONCE_REPLAYED` (the reserved token is spent). -/
  | nonceReplayed
  /-- `202 accepted`. -/
  | delivered
  deriving DecidableEq

/--
Executable model of the admission order in `handleSendMessage`: deterministic pre-send
checks first, then the AgentDO rate token, then the single-use owner nonce, then send.
-/
def admitOwnerApprovedSend (preflightOk : Bool) (nonce : NonceV1) (s : SendAdmissionState) :
    SendAdmissionOutcome × SendAdmissionState :=
  match preflightOk with
  | false => (.preflightRejected, s)
  | true =>
    if s.tokens = 0 then
      (.rateLimited, s)
    else if s.usedNonces.contains nonce then
      (.nonceReplayed, { s with tokens := s.tokens - 1 })
    else
      (.delivered,
        { usedNonces := nonce :: s.usedNonces, tokens := s.tokens - 1, sends := s.sends + 1 })

/--
Theorem 12 (`preflight_failure_preserves_nonce_and_tokens`, T1):
A failed pre-send check returns `preflightRejected` and leaves the state untouched.
-/
theorem preflight_failure_preserves_nonce_and_tokens
    (nonce : NonceV1) (s : SendAdmissionState) :
    admitOwnerApprovedSend false nonce s = (.preflightRejected, s) := rfl

/--
Theorem 13 (`preflight_failure_retry_delivers`, T1):
After a failed pre-send check, the same fresh approval nonce still delivers on retry.
-/
theorem preflight_failure_retry_delivers
    (nonce : NonceV1) (s : SendAdmissionState)
    (hTokens : 0 < s.tokens) (hFresh : nonce ∉ s.usedNonces) :
    (admitOwnerApprovedSend true nonce (admitOwnerApprovedSend false nonce s).2).1 =
      .delivered := by
  have hNe : s.tokens ≠ 0 := Nat.pos_iff_ne_zero.mp hTokens
  simp [admitOwnerApprovedSend, hNe, hFresh]

/--
Theorem 14 (`owner_approved_send_at_most_once`, T1):
Once a nonce has delivered, every later admission with that nonce (whatever the pre-send
check result) neither delivers nor changes the send count.
-/
theorem owner_approved_send_at_most_once
    (p p' : Bool) (nonce : NonceV1) (s s' : SendAdmissionState)
    (hDelivered : admitOwnerApprovedSend p nonce s = (.delivered, s')) :
    (admitOwnerApprovedSend p' nonce s').1 ≠ .delivered ∧
    (admitOwnerApprovedSend p' nonce s').2.sends = s'.sends := by
  have hUsed : nonce ∈ s'.usedNonces := by
    cases p with
    | false => simp [admitOwnerApprovedSend] at hDelivered
    | true =>
      unfold admitOwnerApprovedSend at hDelivered
      by_cases hT : s.tokens = 0
      · simp [hT] at hDelivered
      · by_cases hC : nonce ∈ s.usedNonces
        · simp [hT, hC] at hDelivered
        · simp [hT, hC] at hDelivered
          subst hDelivered
          simp
  cases p' with
  | false => simp [admitOwnerApprovedSend]
  | true =>
    by_cases hT' : s'.tokens = 0
    · simp [admitOwnerApprovedSend, hT']
    · simp [admitOwnerApprovedSend, hT', hUsed]

end MultiMailV2
