/-!
# MultiMail v2 Multi-Session Sticky Server-Side Taint Model (`AgentDO` & Read API)

Formally models the per-agent `AgentDO` multi-session + coarse/unscoped DID
sticky taint state machine and fail-closed read-before-deliver contract (R-T1,
R-T2), proved completely in the Lean kernel using standard axioms only
(`propext`, `Classical.choice`, `Quot.sound`):

1. `read_taints` (T1): After any successful `readSuccess target` step, `target`
   is tainted (`isEffectiveTainted s' target`).
2. `scoped_read_taints_coarse` (T1): A scoped read `readSuccess (some sid)`
   taints coarse DID status (`isEffectiveTainted s' none`).
3. `unscoped_read_taints_any_session` (T1): An unscoped read `readSuccess none`
   taints EVERY session (`∀ sid, isEffectiveTainted s' (some sid)`).
4. `taint_monotone` (T1): For every step except `ownerClear` and `expire`,
   `isEffectiveTainted s target → isEffectiveTainted s' target`.
5. `only_owner_clears` (T1): Transitioning `target` from tainted to untainted
   implies the step was `ownerClear` or `expire`.
6. `taint_write_failure_blocks_read` (T1): Failed taint persistence (`AgentDO.markTainted`
   failure -> HTTP 503) NEVER yields a delivered envelope (`lastOutcome ≠ some .delivered`).
7. `delivered_implies_tainted` (T1): Any step whose outcome is `some .delivered`
   leaves coarse DID status tainted (`isEffectiveTainted s' none`).
8. `taint_sticky_across_trace` (T1): Over any finite trace containing neither
   `ownerClear` nor `expire`, taint on any target remains sticky across the trace.
-/

namespace MultiMailV2

/-- Abstract scoped session identifier (`layr0-session`). -/
abbrev SessionId := Nat

/-- Read or clear target: `some sid` for a scoped session, `none` for coarse/unscoped DID level. -/
abbrev SessionTarget := Option SessionId

/-- Outcome observed by the caller of an envelope read (`GET /v2/mailboxes/:addr/messages...`). -/
inductive ReadOutcome where
  | delivered   -- HTTP 200: `AgentDO.markTainted` persisted before envelope body was produced
  | unavailable -- HTTP 503: `AgentDO.markTainted` failed; zero envelope data returned
  deriving DecidableEq, Repr

/-- Per-row taint record stored in `AgentDO.sessions`. -/
structure KeyTaintRecord where
  tainted   : Bool
  expiresAt : Nat
  deriving DecidableEq, Repr

/--
Multi-session server-side taint state for a single agent DID in `AgentDO`:
- `sessions`: map from each `SessionId` to its `session:<id>` record
- `coarse`: `__did_coarse__` record (atomically marked on every scoped AND unscoped read)
- `unscoped`: `__did_unscoped__` record (atomically marked on every unscoped read)
- `lastOutcome`: most recent envelope read outcome
-/
structure MultiSessionTaintState where
  sessions    : SessionId → KeyTaintRecord
  coarse      : KeyTaintRecord
  unscoped    : KeyTaintRecord
  lastOutcome : Option ReadOutcome

/-- Transitions acting on an agent DID's multi-session `AgentDO` taint state. -/
inductive TaintStep where
  | readSuccess (target : SessionTarget) (nowSecs : Nat) (ttlSecs : Nat)
      -- Successful `GET` envelope read after `AgentDO.markTainted` persisted
  | readTaintWriteFailed
      -- `GET` envelope read aborted because `AgentDO.markTainted` threw/failed (HTTP 503)
  | agentOtherAction
      -- Any other agent-initiated HTTP call (no agent route can clear taint)
  | ownerClear (target : SessionTarget) (nowSecs : Nat)
      -- Explicit owner-authorized clear via internal/approval RPC path only
  | expire (nowSecs : Nat)
      -- Session expiry sweep evaluated at `nowSecs` (`expiresAt ≤ nowSecs`)
  deriving DecidableEq, Repr

/-- Predicate identifying owner-clear or session-expiry transitions. -/
def isClearOrExpire : TaintStep → Prop
  | .ownerClear _ _ => True
  | .expire _       => True
  | _               => False

/-- Sticky mark update matching `AgentDO.upsertSessionRowTainted`. -/
def markRecord (r : KeyTaintRecord) (nowSecs ttlSecs : Nat) : KeyTaintRecord :=
  { tainted := true, expiresAt := max r.expiresAt (nowSecs + ttlSecs) }

/-- Expiry update matching `UPDATE sessions SET tainted = 0 WHERE tainted = 1 AND expires_at <= now`. -/
def expireRecord (r : KeyTaintRecord) (nowSecs : Nat) : KeyTaintRecord :=
  if r.expiresAt ≤ nowSecs then { r with tainted := false } else r

/--
Pure multi-session state transition function matching `AgentDO` (`src/do/agent.ts`)
and the fail-closed read route (`src/core/routes/read.ts`):
- `readSuccess (some sid)`: atomically taints BOTH `scoped sid` AND `coarse`.
- `readSuccess none`: atomically taints BOTH `coarse` AND `unscoped`.
- `readTaintWriteFailed`: leaves all taint rows unchanged and records `unavailable` (HTTP 503).
- `ownerClear (some sid)`: clears `scoped sid`.
- `ownerClear none`: clears `coarse` and `unscoped`.
- `expire nowSecs`: expires every row whose `expiresAt ≤ nowSecs`.
-/
def stepTaint (s : MultiSessionTaintState) (step : TaintStep) : MultiSessionTaintState :=
  match step with
  | .readSuccess (some sid) nowSecs ttlSecs =>
      { sessions    := fun k => if k = sid then markRecord (s.sessions k) nowSecs ttlSecs else s.sessions k
        coarse      := markRecord s.coarse nowSecs ttlSecs
        unscoped    := s.unscoped
        lastOutcome := some .delivered }
  | .readSuccess none nowSecs ttlSecs =>
      { sessions    := s.sessions
        coarse      := markRecord s.coarse nowSecs ttlSecs
        unscoped    := markRecord s.unscoped nowSecs ttlSecs
        lastOutcome := some .delivered }
  | .readTaintWriteFailed =>
      { s with lastOutcome := some .unavailable }
  | .agentOtherAction =>
      { s with lastOutcome := none }
  | .ownerClear (some sid) _ =>
      { s with
        sessions    := fun k => if k = sid then { s.sessions k with tainted := false } else s.sessions k
        lastOutcome := none }
  | .ownerClear none _ =>
      { s with
        coarse      := { s.coarse with tainted := false }
        unscoped    := { s.unscoped with tainted := false }
        lastOutcome := none }
  | .expire nowSecs =>
      { sessions    := fun k => expireRecord (s.sessions k) nowSecs
        coarse      := expireRecord s.coarse nowSecs
        unscoped    := expireRecord s.unscoped nowSecs
        lastOutcome := none }

/--
Effective taint status matching `AgentDO.getTaintStatus`:
- For `some sid`: tainted iff `session:<sid>` OR `__did_unscoped__` is tainted.
- For `none` (`__did_coarse__`): tainted iff `__did_coarse__` OR ANY scoped session is tainted.
-/
def isEffectiveTainted (s : MultiSessionTaintState) : SessionTarget → Prop
  | some sid => (s.sessions sid).tainted = true ∨ s.unscoped.tainted = true
  | none     => s.coarse.tainted = true ∨ ∃ sid, (s.sessions sid).tainted = true

/-- Execute a finite trace of transitions from an initial multi-session taint state. -/
def runTaintTrace (s : MultiSessionTaintState) : List TaintStep → MultiSessionTaintState
  | []           => s
  | step :: rest => runTaintTrace (stepTaint s step) rest

/--
Theorem 1 (`read_taints`, T1):
After any successful `readSuccess target` step, `target` is tainted.
-/
theorem read_taints (s : MultiSessionTaintState) (target : SessionTarget) (nowSecs ttlSecs : Nat) :
    isEffectiveTainted (stepTaint s (.readSuccess target nowSecs ttlSecs)) target := by
  cases target with
  | none =>
      exact Or.inl rfl
  | some sid =>
      left
      simp [stepTaint, markRecord]

/--
Theorem 2 (`scoped_read_taints_coarse`, T1):
A scoped read with `layr0-session` (`some sid`) taints coarse DID status (`none`).
-/
theorem scoped_read_taints_coarse (s : MultiSessionTaintState) (sid : SessionId) (nowSecs ttlSecs : Nat) :
    isEffectiveTainted (stepTaint s (.readSuccess (some sid) nowSecs ttlSecs)) none := by
  exact Or.inl rfl

/--
Theorem 3 (`unscoped_read_taints_any_session`, T1):
An unscoped read (omitted `layr0-session`, `none`) taints EVERY session `some sid`.
-/
theorem unscoped_read_taints_any_session (s : MultiSessionTaintState) (sid : SessionId) (nowSecs ttlSecs : Nat) :
    isEffectiveTainted (stepTaint s (.readSuccess none nowSecs ttlSecs)) (some sid) := by
  exact Or.inr rfl

/--
Theorem 4 (`taint_monotone`, T1):
For every step except `ownerClear` and `expire`, `isEffectiveTainted s target → isEffectiveTainted s' target`.
-/
theorem taint_monotone (s : MultiSessionTaintState) (step : TaintStep) (target : SessionTarget)
    (hNotClear : ¬ isClearOrExpire step)
    (hTainted : isEffectiveTainted s target) :
    isEffectiveTainted (stepTaint s step) target := by
  cases step with
  | readSuccess readTarget nowSecs ttlSecs =>
      cases readTarget with
      | none =>
          cases target with
          | none => exact Or.inl rfl
          | some sid => exact Or.inr rfl
      | some rsid =>
          cases target with
          | none => exact Or.inl rfl
          | some sid =>
              rcases hTainted with hScoped | hUnscoped
              · left
                by_cases hEq : sid = rsid
                · simp [stepTaint, markRecord, hEq]
                · simp [stepTaint, hEq, hScoped]
              · exact Or.inr hUnscoped
  | readTaintWriteFailed => exact hTainted
  | agentOtherAction => exact hTainted
  | ownerClear _ _ => exact False.elim (hNotClear trivial)
  | expire _ => exact False.elim (hNotClear trivial)

/--
Theorem 5 (`only_owner_clears`, T1):
If a tainted target transitions to untainted, the step MUST be either an explicit
`ownerClear` or an `expire`.
-/
theorem only_owner_clears (s : MultiSessionTaintState) (step : TaintStep) (target : SessionTarget)
    (hWasTainted : isEffectiveTainted s target)
    (hNowClear : ¬ isEffectiveTainted (stepTaint s step) target) :
    (∃ tg t, step = .ownerClear tg t) ∨ (∃ t, step = .expire t) := by
  cases step with
  | ownerClear tg t => exact Or.inl ⟨tg, t, rfl⟩
  | expire t => exact Or.inr ⟨t, rfl⟩
  | readSuccess readTarget nowSecs ttlSecs =>
      exact False.elim (hNowClear (taint_monotone s (.readSuccess readTarget nowSecs ttlSecs) target (fun h => h) hWasTainted))
  | readTaintWriteFailed =>
      exact False.elim (hNowClear (taint_monotone s .readTaintWriteFailed target (fun h => h) hWasTainted))
  | agentOtherAction =>
      exact False.elim (hNowClear (taint_monotone s .agentOtherAction target (fun h => h) hWasTainted))

/--
Theorem 6 (`taint_write_failure_blocks_read`, T1):
Failed server-side taint persistence NEVER yields a delivered envelope state
(`lastOutcome ≠ some .delivered`) and always surfaces `unavailable` (HTTP 503).
-/
theorem taint_write_failure_blocks_read (s : MultiSessionTaintState) :
    (stepTaint s .readTaintWriteFailed).lastOutcome ≠ some .delivered ∧
    (stepTaint s .readTaintWriteFailed).lastOutcome = some .unavailable := by
  constructor
  · simp [stepTaint]
  · rfl

/--
Theorem 7 (`delivered_implies_tainted`, T1):
Any transition whose outcome is a delivered envelope (`some .delivered`) MUST leave
coarse DID status tainted (`isEffectiveTainted s' none`).
-/
theorem delivered_implies_tainted (s : MultiSessionTaintState) (step : TaintStep)
    (hDelivered : (stepTaint s step).lastOutcome = some .delivered) :
    isEffectiveTainted (stepTaint s step) none := by
  cases step with
  | readSuccess readTarget nowSecs ttlSecs =>
      cases readTarget with
      | none => exact Or.inl rfl
      | some sid => exact Or.inl rfl
  | readTaintWriteFailed => simp [stepTaint] at hDelivered
  | agentOtherAction => simp [stepTaint] at hDelivered
  | ownerClear tg t =>
      cases tg <;> simp [stepTaint] at hDelivered
  | expire t => simp [stepTaint] at hDelivered

/--
Corollary (`taint_sticky_across_trace`, T1):
Over any trace of steps containing neither `ownerClear` nor `expire`, taint on any
target is permanently sticky across the entire trace.
-/
theorem taint_sticky_across_trace (s : MultiSessionTaintState) (steps : List TaintStep) (target : SessionTarget)
    (hNoClear : ∀ step ∈ steps, ¬ isClearOrExpire step)
    (hTainted : isEffectiveTainted s target) :
    isEffectiveTainted (runTaintTrace s steps) target := by
  induction steps generalizing s with
  | nil => exact hTainted
  | cons hd tl ih =>
      have hHd : ¬ isClearOrExpire hd := hNoClear hd List.mem_cons_self
      have hStep : isEffectiveTainted (stepTaint s hd) target :=
        taint_monotone s hd target hHd hTainted
      apply ih (stepTaint s hd)
      · intro step hMem
        exact hNoClear step (List.mem_cons_of_mem hd hMem)
      · exact hStep

end MultiMailV2
