import MultiMailV2.Tier

/-!
# MultiMail v2 Per-Mailbox Anti-Replay & Idempotent Redelivery Model (`Replay.lean`, PR2 / R-I6)

Models the atomic `MailboxDO` SQLite `proof_seen` + `messages` state machine:
- `proof_seen` is keyed by `proof_id` (`INSERT ... ON CONFLICT(proof_id) DO NOTHING RETURNING proof_id`).
- Same `proof_id` + same `raw_sha256` = idempotent SMTP redelivery (state unchanged).
- Same `proof_id` + different `raw_sha256` = `proof_replay` tamper (stored as
  `unverifiedExternal`, NEVER `verifiedAgentMlDsa65`).
- `messages` enforces `UNIQUE(raw_sha256)` for non-proof redelivery idempotency.

Key T1 theorems proved completely in the Lean kernel with standard axioms only:
1. `no_double_verified` (T1):
   Over ANY sequence of deliveries to one mailbox, at most ONE stored message per
   `proof_id` receives `TrustTier.verifiedAgentMlDsa65`.
2. `redelivery_idempotent` (T1):
   Delivering the same event twice yields the exact same `MailboxState` as delivering
   it once.
3. `replay_different_raw_never_verified` (T1):
   Once a `proof_id` has been seen with `raw1`, any delivery with the same `proof_id`
   and `raw2 ≠ raw1` yields `DeliveryOutcome.replay` and `TrustTier.unverifiedExternal`.
-/

namespace MultiMailV2

abbrev ProofId := String
abbrev RawHash := String

/-- A stored message row in `MailboxDO.messages`. -/
structure StoredMsg where
  proofId : Option ProofId
  rawHash : RawHash
  tier    : TrustTier
  deriving DecidableEq, Repr

/-- Per-mailbox durable state (`proof_seen` + `messages`). -/
structure MailboxState where
  proofSeen : List (ProofId × RawHash)
  messages  : List StoredMsg
  deriving DecidableEq, Repr

/-- Empty freshly-initialized mailbox state. -/
def MailboxState.empty : MailboxState :=
  { proofSeen := [], messages := [] }

/-- Look up a `proof_id` in the `proof_seen` table. -/
def lookupProof (seen : List (ProofId × RawHash)) (pid : ProofId) : Option RawHash :=
  match seen with
  | [] => none
  | (p, r) :: rest => if p = pid then some r else lookupProof rest pid

/-- Check whether `rawHash` already exists in `messages` (`UNIQUE(raw_sha256)`). -/
def hasRawHash (msgs : List StoredMsg) (raw : RawHash) : Bool :=
  msgs.any (fun m => m.rawHash == raw)

/-- Inbound delivery event reaching a single `MailboxDO`. -/
structure DeliveryEvent where
  rawHash : RawHash
  proofId : Option ProofId
  /-- Base `TierInputs` before replay resolution (`replay` is filled by `MailboxDO`). -/
  inputs  : TierInputs
  deriving DecidableEq, Repr

/-- Outcome returned by `MailboxDO.storeInbound`. -/
inductive DeliveryOutcome where
  | stored (tier : TrustTier)
  | replay
  | redelivery
  deriving DecidableEq, Repr

/--
Single atomic `MailboxDO.storeInbound` step mirroring `src/do/mailbox.ts`:
- When `d.proofId = some pid`:
  - First sighting (`lookupProof st.proofSeen pid = none`): records `(pid, d.rawHash)` in
    `proofSeen`; if `d.rawHash` is not yet stored, stores message with
    `computeTier { d.inputs with replay := false }`.
  - Subsequent sighting with same `rawHash`: idempotent SMTP redelivery (state unchanged).
  - Subsequent sighting with different `rawHash`: replay tamper (`proofSeen` unchanged,
    stores with `computeTier { d.inputs with replay := true }` = `unverifiedExternal`,
    unless that tampered `rawHash` was already stored).
- When `d.proofId = none`:
  - Deduplicates on `rawHash`; never grants `verifiedAgentMlDsa65` (since proof is absent
    or unverified; modeled by requiring `proofPresent = false ∨ proofValid = false` when
    `proofId = none`).
-/
def deliverStep (st : MailboxState) (d : DeliveryEvent) : MailboxState × DeliveryOutcome :=
  match d.proofId with
  | some pid =>
    match lookupProof st.proofSeen pid with
    | none =>
      let seen' := (pid, d.rawHash) :: st.proofSeen
      let tier := computeTier { d.inputs with replay := false }
      if hasRawHash st.messages d.rawHash then
        ({ proofSeen := seen', messages := st.messages }, DeliveryOutcome.redelivery)
      else
        let msg : StoredMsg := { proofId := some pid, rawHash := d.rawHash, tier := tier }
        ({ proofSeen := seen', messages := msg :: st.messages }, DeliveryOutcome.stored tier)
    | some storedRaw =>
      if storedRaw = d.rawHash then
        (st, DeliveryOutcome.redelivery)
      else
        if hasRawHash st.messages d.rawHash then
          (st, DeliveryOutcome.redelivery)
        else
          let tier := computeTier { d.inputs with proofPresent := true, replay := true }
          let msg : StoredMsg := { proofId := some pid, rawHash := d.rawHash, tier := tier }
          ({ proofSeen := st.proofSeen, messages := msg :: st.messages }, DeliveryOutcome.replay)
  | none =>
    if hasRawHash st.messages d.rawHash then
      (st, DeliveryOutcome.redelivery)
    else
      let tier := computeTier { d.inputs with proofValid := false }
      let msg : StoredMsg := { proofId := none, rawHash := d.rawHash, tier := tier }
      ({ proofSeen := st.proofSeen, messages := msg :: st.messages }, DeliveryOutcome.stored tier)

/-- Fold a sequence of deliveries over one mailbox. -/
def deliverAll (st : MailboxState) (ds : List DeliveryEvent) : MailboxState :=
  ds.foldl (fun s d => (deliverStep s d).1) st

/-- Count how many stored messages have `proofId = some pid` AND `tier = verifiedAgentMlDsa65`. -/
def verifiedCountFor (msgs : List StoredMsg) (pid : ProofId) : Nat :=
  (msgs.filter (fun m => m.proofId == some pid && m.tier == TrustTier.verifiedAgentMlDsa65)).length

/--
State invariant preserved by `deliverStep`:
For every `pid`:
1. `verifiedCountFor st.messages pid ≤ 1`, AND
2. Whenever `verifiedCountFor st.messages pid > 0`, `lookupProof st.proofSeen pid ≠ none`.
-/
def StateInv (st : MailboxState) : Prop :=
  ∀ pid : ProofId,
    verifiedCountFor st.messages pid ≤ 1 ∧
    (verifiedCountFor st.messages pid > 0 → lookupProof st.proofSeen pid ≠ none)

private theorem computeTier_replay_true_not_verified (i : TierInputs) :
    computeTier { i with proofPresent := true, replay := true } ≠ TrustTier.verifiedAgentMlDsa65 := by
  intro h
  have hall := verified_agent_requires_all { i with proofPresent := true, replay := true } h
  have hrep := hall.2.2.1
  cases hrep

private theorem computeTier_invalid_not_verified (i : TierInputs) :
    computeTier { i with proofValid := false } ≠ TrustTier.verifiedAgentMlDsa65 := by
  intro h
  have hall := verified_agent_requires_all { i with proofValid := false } h
  have hval := hall.2.1
  cases hval

private theorem lookupProof_cons_self (seen : List (ProofId × RawHash)) (pid : ProofId) (raw : RawHash) :
    lookupProof ((pid, raw) :: seen) pid = some raw := by
  unfold lookupProof
  simp

private theorem lookupProof_cons_ne (seen : List (ProofId × RawHash)) (p1 p2 : ProofId) (raw : RawHash)
    (hne : p1 ≠ p2) :
    lookupProof ((p1, raw) :: seen) p2 = lookupProof seen p2 := by
  simp [lookupProof, hne]

private theorem hasRawHash_cons_self (msgs : List StoredMsg) (m : StoredMsg) :
    hasRawHash (m :: msgs) m.rawHash = true := by
  unfold hasRawHash
  simp

private theorem verifiedCountFor_cons_nonverified (msgs : List StoredMsg) (m : StoredMsg) (pid : ProofId)
    (hnot : m.proofId ≠ some pid ∨ m.tier ≠ TrustTier.verifiedAgentMlDsa65) :
    verifiedCountFor (m :: msgs) pid = verifiedCountFor msgs pid := by
  unfold verifiedCountFor
  have hcond : (m.proofId == some pid && m.tier == TrustTier.verifiedAgentMlDsa65) = false := by
    cases hnot with
    | inl hp =>
      have : (m.proofId == some pid) = false := beq_false_of_ne hp
      simp [this]
    | inr ht =>
      have : (m.tier == TrustTier.verifiedAgentMlDsa65) = false := beq_false_of_ne ht
      simp [this]
  simp [List.filter, hcond]

private theorem verifiedCountFor_cons_verified (msgs : List StoredMsg) (m : StoredMsg) (pid : ProofId)
    (hp : m.proofId = some pid)
    (ht : m.tier = TrustTier.verifiedAgentMlDsa65) :
    verifiedCountFor (m :: msgs) pid = verifiedCountFor msgs pid + 1 := by
  unfold verifiedCountFor
  simp [List.filter, hp, ht]

private theorem stateInv_empty : StateInv MailboxState.empty := by
  intro pid
  constructor
  · simp [MailboxState.empty, verifiedCountFor]
  · intro h
    simp [MailboxState.empty, verifiedCountFor] at h

private theorem deliverStep_preserves_stateInv (st : MailboxState) (d : DeliveryEvent)
    (hinv : StateInv st) :
    StateInv (deliverStep st d).1 := by
  unfold deliverStep
  cases hpid : d.proofId with
  | none =>
    dsimp only
    by_cases hraw : hasRawHash st.messages d.rawHash = true
    · rw [if_pos hraw]
      exact hinv
    · rw [if_neg hraw]
      intro pid
      have hnv : computeTier { d.inputs with proofValid := false } ≠ TrustTier.verifiedAgentMlDsa65 :=
        computeTier_invalid_not_verified d.inputs
      have hcnt :
          verifiedCountFor
            ({ proofId := none, rawHash := d.rawHash, tier := computeTier { d.inputs with proofValid := false } } :: st.messages)
            pid = verifiedCountFor st.messages pid :=
        verifiedCountFor_cons_nonverified st.messages _ pid (Or.inr hnv)
      rw [hcnt]
      exact hinv pid
  | some pid0 =>
    dsimp only
    cases hlook : lookupProof st.proofSeen pid0 with
    | none =>
      dsimp only
      by_cases hraw : hasRawHash st.messages d.rawHash = true
      · rw [if_pos hraw]
        intro pid
        constructor
        · exact (hinv pid).1
        · intro hgt
          by_cases heq : pid0 = pid
          · subst heq
            rw [lookupProof_cons_self]
            intro hc; cases hc
          · rw [lookupProof_cons_ne _ _ _ _ heq]
            exact (hinv pid).2 hgt
      · rw [if_neg hraw]
        intro pid
        let t := computeTier { d.inputs with replay := false }
        let m : StoredMsg := { proofId := some pid0, rawHash := d.rawHash, tier := t }
        by_cases heq : pid0 = pid
        · subst heq
          have hzero : verifiedCountFor st.messages pid0 = 0 := by
            cases hcz : verifiedCountFor st.messages pid0 with
            | zero => rfl
            | succ k =>
              have hgt : verifiedCountFor st.messages pid0 > 0 := by omega
              exact False.elim ((hinv pid0).2 hgt hlook)
          by_cases ht : t = TrustTier.verifiedAgentMlDsa65
          · have hcnt : verifiedCountFor (m :: st.messages) pid0 = verifiedCountFor st.messages pid0 + 1 :=
              verifiedCountFor_cons_verified st.messages m pid0 rfl ht
            rw [hcnt, hzero]
            constructor
            · omega
            · intro _
              rw [lookupProof_cons_self]
              intro hc; cases hc
          · have hcnt : verifiedCountFor (m :: st.messages) pid0 = verifiedCountFor st.messages pid0 :=
              verifiedCountFor_cons_nonverified st.messages m pid0 (Or.inr ht)
            rw [hcnt, hzero]
            constructor
            · omega
            · intro hgt; omega
        · have hneSome : some pid0 ≠ some pid := by
            intro h; injection h with h'; exact heq h'
          have hcnt : verifiedCountFor (m :: st.messages) pid = verifiedCountFor st.messages pid :=
            verifiedCountFor_cons_nonverified st.messages m pid (Or.inl hneSome)
          rw [hcnt, lookupProof_cons_ne _ _ _ _ heq]
          exact hinv pid
    | some storedRaw =>
      dsimp only
      by_cases hsame : storedRaw = d.rawHash
      · rw [if_pos hsame]
        exact hinv
      · rw [if_neg hsame]
        by_cases hraw : hasRawHash st.messages d.rawHash = true
        · rw [if_pos hraw]
          exact hinv
        · rw [if_neg hraw]
          intro pid
          have hnv := computeTier_replay_true_not_verified d.inputs
          have hcnt :
              verifiedCountFor
                ({ proofId := some pid0, rawHash := d.rawHash,
                   tier := computeTier { d.inputs with proofPresent := true, replay := true } } :: st.messages)
                pid = verifiedCountFor st.messages pid :=
            verifiedCountFor_cons_nonverified st.messages _ pid (Or.inr hnv)
          rw [hcnt]
          exact hinv pid

private theorem deliverAll_preserves_stateInv (ds : List DeliveryEvent) :
    ∀ st : MailboxState, StateInv st → StateInv (deliverAll st ds) := by
  induction ds with
  | nil =>
    intro st hinv
    exact hinv
  | cons d rest ih =>
    intro st hinv
    unfold deliverAll
    simp only [List.foldl_cons]
    exact ih (deliverStep st d).1 (deliverStep_preserves_stateInv st d hinv)

/--
**T1 Theorem (`no_double_verified`):**
Over ANY sequence of inbound deliveries to one mailbox starting from an empty
`MailboxDO`, at most ONE stored message per `proof_id` ever receives
`TrustTier.verifiedAgentMlDsa65`.
-/
theorem no_double_verified (ds : List DeliveryEvent) (pid : ProofId) :
    verifiedCountFor (deliverAll MailboxState.empty ds).messages pid ≤ 1 := by
  have hinv := deliverAll_preserves_stateInv ds MailboxState.empty stateInv_empty
  exact (hinv pid).1

/--
**T1 Theorem (`redelivery_idempotent`):**
Delivering the exact same `(proof_id, raw)` event twice in succession yields the
EXACT same `MailboxState` as delivering it once (SMTP redelivery idempotency, R-I6).
-/
theorem redelivery_idempotent (st : MailboxState) (d : DeliveryEvent) :
    (deliverStep (deliverStep st d).1 d).1 = (deliverStep st d).1 := by
  cases hpid : d.proofId with
  | none =>
    by_cases hraw : hasRawHash st.messages d.rawHash = true
    · have h1 : (deliverStep st d).1 = st := by
        simp [deliverStep, hpid, hraw]
      rw [h1, h1]
    · let msg : StoredMsg :=
        { proofId := none, rawHash := d.rawHash, tier := computeTier { d.inputs with proofValid := false } }
      have h1 : (deliverStep st d).1 = { proofSeen := st.proofSeen, messages := msg :: st.messages } := by
        simp [deliverStep, hpid, hraw, msg]
      rw [h1]
      have hhas : hasRawHash (msg :: st.messages) d.rawHash = true := hasRawHash_cons_self st.messages msg
      simp [deliverStep, hpid, hhas]
  | some pid0 =>
    cases hlook : lookupProof st.proofSeen pid0 with
    | none =>
      by_cases hraw : hasRawHash st.messages d.rawHash = true
      · have h1 : (deliverStep st d).1 = { proofSeen := (pid0, d.rawHash) :: st.proofSeen, messages := st.messages } := by
          simp [deliverStep, hpid, hlook, hraw]
        rw [h1]
        simp [deliverStep, hpid, lookupProof_cons_self]
      · let msg : StoredMsg :=
          { proofId := some pid0, rawHash := d.rawHash, tier := computeTier { d.inputs with replay := false } }
        have h1 : (deliverStep st d).1 = { proofSeen := (pid0, d.rawHash) :: st.proofSeen, messages := msg :: st.messages } := by
          simp [deliverStep, hpid, hlook, hraw, msg]
        rw [h1]
        simp [deliverStep, hpid, lookupProof_cons_self]
    | some storedRaw =>
      by_cases hsame : storedRaw = d.rawHash
      · have h1 : (deliverStep st d).1 = st := by
          simp [deliverStep, hpid, hlook, hsame]
        rw [h1, h1]
      · by_cases hraw : hasRawHash st.messages d.rawHash = true
        · have h1 : (deliverStep st d).1 = st := by
            simp [deliverStep, hpid, hlook, hsame, hraw]
          rw [h1, h1]
        · let msg : StoredMsg :=
            { proofId := some pid0, rawHash := d.rawHash,
              tier := computeTier { d.inputs with proofPresent := true, replay := true } }
          have h1 : (deliverStep st d).1 = { proofSeen := st.proofSeen, messages := msg :: st.messages } := by
            simp [deliverStep, hpid, hlook, hsame, hraw, msg]
          rw [h1]
          have hhas : hasRawHash (msg :: st.messages) d.rawHash = true := hasRawHash_cons_self st.messages msg
          simp [deliverStep, hpid, hlook, hsame, hhas]

/--
**T1 Theorem (`replay_different_raw_never_verified`):**
Once `pid` has been recorded in `proof_seen` with `raw1`, any subsequent delivery
carrying `pid` with a different `raw2 ≠ raw1` (not yet stored) produces
`DeliveryOutcome.replay` and stores the message with `unverifiedExternal` (never
`verifiedAgentMlDsa65`).
-/
theorem replay_different_raw_never_verified
    (st : MailboxState) (d : DeliveryEvent) (pid : ProofId) (raw1 : RawHash)
    (hpid : d.proofId = some pid)
    (hseen : lookupProof st.proofSeen pid = some raw1)
    (hdiff : raw1 ≠ d.rawHash)
    (hnew : hasRawHash st.messages d.rawHash = false) :
    (deliverStep st d).2 = DeliveryOutcome.replay ∧
    ∀ m ∈ (deliverStep st d).1.messages,
      m.rawHash = d.rawHash → m.tier = TrustTier.unverifiedExternal := by
  unfold deliverStep
  rw [hpid]
  dsimp only
  rw [hseen]
  dsimp only
  rw [if_neg hdiff]
  have hnottrue : ¬ (hasRawHash st.messages d.rawHash = true) := by
    rw [hnew]; intro hc; cases hc
  rw [if_neg hnottrue]
  constructor
  · rfl
  · intro m hm hmr
    simp only [List.mem_cons] at hm
    cases hm with
    | inl hhead =>
      subst hhead
      unfold computeTier
      simp
    | inr htail =>
      have hany : hasRawHash st.messages d.rawHash = true := by
        unfold hasRawHash
        rw [List.any_eq_true]
        exact ⟨m, htail, beq_iff_eq.mpr hmr⟩
      rw [hnew] at hany
      cases hany

end MultiMailV2
