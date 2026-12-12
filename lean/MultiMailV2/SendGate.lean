/-!
# MultiMail v2 Outbound Send Pipeline & Policy/Approval Gate (`SendGate.lean`)

Formally models the PR3b server-enforced policy decision engine (`authorize`),
digest-bound single-use approvals (`ApprovalStore`), and typestate send pipeline
(`Received → Authenticated → DelegationVerified → Prepared → PolicyEvaluated →
(Cleared | PendingApproval → Approved | Rejected | Expired) → Signed → Submitted →
(Accepted | TransportFailed)`).

Every theorem is proved completely inside the Lean 4 kernel without gaps or
compiler-trusted evaluation, using standard axioms only (`propext`, `Classical.choice`,
`Quot.sound`):

1. `submitted_requires_clearance` (T1): Every trace reaching `Submitted` passed
   through `authorize = allow` with valid delegation, within rate limit, and
   `(actionClass = send ∧ (¬sessionTainted ∨ allRecipientsAllowlisted ∨ approvalForDigestValid))
   ∨ approvalForDigestValid`.
2. `tainted_nonallowlisted_needs_approval` (T1): Headline anti-injection theorem:
   `sessionTainted = true ∧ allRecipientsAllowlisted = false ∧ approvalForDigestValid = false
   → authorize ctx ≠ .allow` (and when delegation & rate pass for `send`, yields `.pendingApproval`).
3. `admin_always_needs_approval` (T1): Admin actions are allowed ONLY when an
   exact-digest approval exists (`ctx.actionClass = .admin ∧ authorize ctx = .allow → ctx.approvalForDigestValid = true`).
4. `approval_binds_digest` (T1): An approval record for digest `d` NEVER authorizes
   a prepared message with digest `d' ≠ d`.
5. `approval_single_use` (T1): After atomic consumption succeeds on an approval,
   re-consuming the same approval fails and it never authorizes a second send.
6. `sign_only_after_clear` (T1): `Signed` is directly reachable ONLY from
   `Cleared` or `Approved`.
7. `no_unauth_send` (T1): Every trace reaching `Submitted` from `Received` passed
   through `Authenticated` (RFC 9421 ML-DSA-65 verified) earlier in the trace.
-/

namespace MultiMailV2

-- ============================================================================
-- Part 1: Pure Policy Authorization Engine (`authorize`, 96-row parity with TS)
-- ============================================================================

/-- Privileged action classes gated by `authorize` (R-T4). -/
inductive ActionClass where
  | send
  | admin
  | releaseAttachment
  deriving DecidableEq, Repr

/-- Inputs to the pure policy decision engine `authorize`. -/
structure AuthorizeCtx where
  delegationValid          : Bool
  actionClass              : ActionClass
  sessionTainted           : Bool
  allRecipientsAllowlisted : Bool
  withinRateLimit          : Bool
  approvalForDigestValid   : Bool
  deriving DecidableEq, Repr

/-- Output decisions of `authorize`. -/
inductive PolicyDecision where
  | allow
  | pendingApproval
  | deny
  | deferred
  deriving DecidableEq, Repr

/--
Pure authorization decision function mirroring `src/policy/authorize.ts` exactly:
1. `!delegationValid` → `.deny`
2. `!withinRateLimit` → `.deferred`
3. `.admin` | `.releaseAttachment` → `if approvalForDigestValid then .allow else .pendingApproval`
4. `.send` → allow if untainted, allowlisted, or digest-approved; else `.pendingApproval`
-/
def authorize (ctx : AuthorizeCtx) : PolicyDecision :=
  if !ctx.delegationValid then
    .deny
  else if !ctx.withinRateLimit then
    .deferred
  else
    match ctx.actionClass with
    | .admin =>
        if ctx.approvalForDigestValid then .allow else .pendingApproval
    | .releaseAttachment =>
        if ctx.approvalForDigestValid then .allow else .pendingApproval
    | .send =>
        if !ctx.sessionTainted then
          .allow
        else if ctx.allRecipientsAllowlisted then
          .allow
        else if ctx.approvalForDigestValid then
          .allow
        else
          .pendingApproval

/--
Headline anti-injection theorem (`tainted_nonallowlisted_needs_approval`, T1):
A tainted session targeting any non-allowlisted recipient without a valid
digest-bound approval is NEVER allowed (`authorize ctx ≠ .allow`).
-/
theorem tainted_nonallowlisted_needs_approval (ctx : AuthorizeCtx)
    (hTainted : ctx.sessionTainted = true)
    (hNotAllowlisted : ctx.allRecipientsAllowlisted = false)
    (hNotApproved : ctx.approvalForDigestValid = false) :
    authorize ctx ≠ .allow := by
  cases hDel : ctx.delegationValid <;>
  cases hRate : ctx.withinRateLimit <;>
  cases hAct : ctx.actionClass <;>
  simp [authorize, hDel, hRate, hAct, hTainted, hNotAllowlisted, hNotApproved]

/--
Stronger send-specific corollary: when delegation and rate limit hold, a tainted
non-allowlisted unapproved send lands strictly in `.pendingApproval`.
-/
theorem tainted_nonallowlisted_send_is_pending (ctx : AuthorizeCtx)
    (hDel : ctx.delegationValid = true)
    (hRate : ctx.withinRateLimit = true)
    (hSend : ctx.actionClass = .send)
    (hTainted : ctx.sessionTainted = true)
    (hNotAllowlisted : ctx.allRecipientsAllowlisted = false)
    (hNotApproved : ctx.approvalForDigestValid = false) :
    authorize ctx = .pendingApproval := by
  simp [authorize, hDel, hRate, hSend, hTainted, hNotAllowlisted, hNotApproved]

/--
Theorem (`admin_always_needs_approval`, T1):
Admin actions (`set_policy`, `bind_agent`, delegation acceptance) are allowed
ONLY when an explicit digest-bound approval is valid, regardless of taint or allowlist.
-/
theorem admin_always_needs_approval (ctx : AuthorizeCtx)
    (hAdmin : ctx.actionClass = .admin)
    (hAllow : authorize ctx = .allow) :
    ctx.approvalForDigestValid = true := by
  cases hDel : ctx.delegationValid <;>
  cases hRate : ctx.withinRateLimit <;>
  cases hApp : ctx.approvalForDigestValid <;>
  simp [authorize, hAdmin, hDel, hRate, hApp] at hAllow ⊢

/--
Characterization of `authorize ctx = .allow` used by pipeline soundness proofs.
-/
theorem authorize_allow_iff (ctx : AuthorizeCtx) :
    authorize ctx = .allow ↔
      ctx.delegationValid = true ∧
      ctx.withinRateLimit = true ∧
      ((ctx.actionClass = .send ∧
          (ctx.sessionTainted = false ∨
           ctx.allRecipientsAllowlisted = true ∨
           ctx.approvalForDigestValid = true)) ∨
        (ctx.actionClass ≠ .send ∧ ctx.approvalForDigestValid = true)) := by
  cases hDel : ctx.delegationValid <;>
  cases hRate : ctx.withinRateLimit <;>
  cases hAct : ctx.actionClass <;>
  cases hTaint : ctx.sessionTainted <;>
  cases hAllow : ctx.allRecipientsAllowlisted <;>
  cases hApp : ctx.approvalForDigestValid <;>
  simp [authorize, hDel, hRate, hAct, hTaint, hAllow, hApp]

-- ============================================================================
-- Part 2: Exhaustive 96-row JSON Table Generator (for Lean ↔ TS CI Parity)
-- ============================================================================

def allBools : List Bool := [false, true]

def allActionClasses : List ActionClass := [.send, .admin, .releaseAttachment]

def allAuthorizeInputs : List AuthorizeCtx :=
  allBools.flatMap fun delegationValid =>
  allActionClasses.flatMap fun actionClass =>
  allBools.flatMap fun sessionTainted =>
  allBools.flatMap fun allRecipientsAllowlisted =>
  allBools.flatMap fun withinRateLimit =>
  allBools.map fun approvalForDigestValid =>
    { delegationValid
      actionClass
      sessionTainted
      allRecipientsAllowlisted
      withinRateLimit
      approvalForDigestValid }

theorem allAuthorizeInputs_count : allAuthorizeInputs.length = 96 := by
  rfl

def actionClassToJson : ActionClass → String
  | .send              => "\"send\""
  | .admin             => "\"admin\""
  | .releaseAttachment => "\"release_attachment\""

def decisionToJson : PolicyDecision → String
  | .allow           => "\"allow\""
  | .pendingApproval => "\"pending_approval\""
  | .deny            => "\"deny\""
  | .deferred        => "\"deferred\""

def boolToJson (b : Bool) : String :=
  if b then "true" else "false"

def rowToJson (ctx : AuthorizeCtx) : String :=
  "  {" ++
  "\"delegationValid\": " ++ boolToJson ctx.delegationValid ++ ", " ++
  "\"actionClass\": " ++ actionClassToJson ctx.actionClass ++ ", " ++
  "\"sessionTainted\": " ++ boolToJson ctx.sessionTainted ++ ", " ++
  "\"allRecipientsAllowlisted\": " ++ boolToJson ctx.allRecipientsAllowlisted ++ ", " ++
  "\"withinRateLimit\": " ++ boolToJson ctx.withinRateLimit ++ ", " ++
  "\"approvalForDigestValid\": " ++ boolToJson ctx.approvalForDigestValid ++ ", " ++
  "\"decision\": " ++ decisionToJson (authorize ctx) ++
  "}"

def sendGateTableJson : String :=
  "[\n" ++ String.intercalate ",\n" (allAuthorizeInputs.map rowToJson) ++ "\n]"

-- ============================================================================
-- Part 3: Digest-Bound Single-Use Approvals (`ApprovalRecord` / `ApprovalStore`)
-- ============================================================================

abbrev ApprovalId := Nat
abbrev PreparedDigest := Nat

/-- Server-side D1 approval record keyed by `id` and bound to `preparedDigest`. -/
structure ApprovalRecord where
  id             : ApprovalId
  preparedDigest : PreparedDigest
  expiresAt      : Nat
  consumed       : Bool
  rejected       : Bool
  deriving DecidableEq, Repr

/--
Whether an approval record is currently valid for `digest` at `nowSecs`:
exact digest equality, unconsumed, unrejected, and strictly unexpired (`nowSecs < expiresAt`).
-/
def approvalValidFor (rec : ApprovalRecord) (digest : PreparedDigest) (nowSecs : Nat) : Bool :=
  (rec.preparedDigest == digest) && !rec.consumed && !rec.rejected && (nowSecs < rec.expiresAt)

/--
Atomic single-use consumption mirroring:
`UPDATE approvals SET consumed_at = ? WHERE id = ? AND prepared_digest = ? AND consumed_at IS NULL AND rejected_at IS NULL AND expires_at > ? RETURNING id`.
-/
def consumeApproval (rec : ApprovalRecord) (digest : PreparedDigest) (nowSecs : Nat) :
    Option ApprovalRecord :=
  if approvalValidFor rec digest nowSecs then
    some { rec with consumed := true }
  else
    none

/--
Theorem (`approval_binds_digest`, T1):
An approval created for digest `d` NEVER authorizes or consumes for a prepared
message with digest `d' ≠ d`.
-/
theorem approval_binds_digest (rec : ApprovalRecord) (d d' : PreparedDigest) (nowSecs : Nat)
    (hRecDigest : rec.preparedDigest = d)
    (hNeq : d ≠ d') :
    approvalValidFor rec d' nowSecs = false ∧ consumeApproval rec d' nowSecs = none := by
  have hBeq : (d == d') = false := beq_false_of_ne hNeq
  constructor
  · simp [approvalValidFor, hRecDigest, hBeq]
  · simp [consumeApproval, approvalValidFor, hRecDigest, hBeq]

/--
Theorem (`approval_single_use`, T1):
Once `consumeApproval` succeeds (transitioning `rec → rec'`), the consumed
record is no longer valid for ANY digest at ANY timestamp and cannot be
consumed a second time.
-/
theorem approval_single_use (rec rec' : ApprovalRecord) (d d2 : PreparedDigest) (now1 now2 : Nat)
    (hConsumed : consumeApproval rec d now1 = some rec') :
    approvalValidFor rec' d2 now2 = false ∧ consumeApproval rec' d2 now2 = none := by
  unfold consumeApproval at hConsumed
  split at hConsumed
  · injection hConsumed with hEq
    subst hEq
    constructor
    · simp [approvalValidFor]
    · simp [consumeApproval, approvalValidFor]
  · contradiction

-- ============================================================================
-- Part 4: Typestate Send Pipeline State Machine (R-O3)
-- ============================================================================

/-- Exact R-O3 typestate stages for the MultiMail v2 send pipeline. -/
inductive PipelineStage where
  | received
  | authenticated (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | delegationVerified (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | prepared (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | policyEvaluated (ctx : AuthorizeCtx) (digest : PreparedDigest) (decision : PolicyDecision)
  | cleared (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | pendingApproval (ctx : AuthorizeCtx) (digest : PreparedDigest) (approval : ApprovalRecord)
  | approved (ctx : AuthorizeCtx) (digest : PreparedDigest) (consumedApproval : ApprovalRecord)
  | rejected (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | expired (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | signed (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | submitted (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | accepted (ctx : AuthorizeCtx) (digest : PreparedDigest)
  | transportFailed (ctx : AuthorizeCtx) (digest : PreparedDigest)
  deriving DecidableEq, Repr

/--
Legal single-step transitions enforced by the TypeScript private-symbol typestate
pipeline (`src/core/pipeline.ts`, `src/core/signer.ts`, `src/transport/types.ts`).
-/
inductive PipelineStep : PipelineStage → PipelineStage → Prop where
  | authenticate (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep .received (.authenticated ctx digest)
  | verifyDelegation (ctx : AuthorizeCtx) (digest : PreparedDigest)
      (hDel : ctx.delegationValid = true) :
      PipelineStep (.authenticated ctx digest) (.delegationVerified ctx digest)
  | prepare (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.delegationVerified ctx digest) (.prepared ctx digest)
  | evaluatePolicy (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.prepared ctx digest) (.policyEvaluated ctx digest (authorize ctx))
  | clear (ctx : AuthorizeCtx) (digest : PreparedDigest)
      (hAllow : authorize ctx = .allow) :
      PipelineStep (.policyEvaluated ctx digest .allow) (.cleared ctx digest)
  | holdPending (ctx : AuthorizeCtx) (digest : PreparedDigest) (rec : ApprovalRecord)
      (hPending : authorize ctx = .pendingApproval)
      (hBound : rec.preparedDigest = digest) :
      PipelineStep (.policyEvaluated ctx digest .pendingApproval) (.pendingApproval ctx digest rec)
  | approve (ctx : AuthorizeCtx) (digest : PreparedDigest) (rec rec' : ApprovalRecord) (nowSecs : Nat)
      (hConsume : consumeApproval rec digest nowSecs = some rec')
      (hAllowApproved : authorize { ctx with approvalForDigestValid := true } = .allow) :
      PipelineStep (.pendingApproval ctx digest rec)
                   (.approved { ctx with approvalForDigestValid := true } digest rec')
  | rejectApproval (ctx : AuthorizeCtx) (digest : PreparedDigest) (rec : ApprovalRecord) :
      PipelineStep (.pendingApproval ctx digest rec) (.rejected ctx digest)
  | expireApproval (ctx : AuthorizeCtx) (digest : PreparedDigest) (rec : ApprovalRecord) :
      PipelineStep (.pendingApproval ctx digest rec) (.expired ctx digest)
  | signFromCleared (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.cleared ctx digest) (.signed ctx digest)
  | signFromApproved (ctx : AuthorizeCtx) (digest : PreparedDigest) (rec' : ApprovalRecord) :
      PipelineStep (.approved ctx digest rec') (.signed ctx digest)
  | submit (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.signed ctx digest) (.submitted ctx digest)
  | accept (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.submitted ctx digest) (.accepted ctx digest)
  | failTransport (ctx : AuthorizeCtx) (digest : PreparedDigest) :
      PipelineStep (.submitted ctx digest) (.transportFailed ctx digest)

/--
Multi-step pipeline trace recording the exact sequence of visited states.
`PipelineTrace s0 trace sEnd` holds iff `trace` is a valid path from `s0` to `sEnd`
(including `s0` and `sEnd`).
-/
inductive PipelineTrace : PipelineStage → List PipelineStage → PipelineStage → Prop where
  | refl (s : PipelineStage) :
      PipelineTrace s [s] s
  | snoc {s0 s1 s2 : PipelineStage} {tr : List PipelineStage}
      (hTrace : PipelineTrace s0 tr s1)
      (hStep : PipelineStep s1 s2) :
      PipelineTrace s0 (tr ++ [s2]) s2

/--
Theorem (`sign_only_after_clear`, T1):
Any single pipeline transition whose target is `Signed` MUST originate from
either `Cleared` or `Approved`.
-/
theorem sign_only_after_clear (s : PipelineStage) (ctx : AuthorizeCtx) (digest : PreparedDigest)
    (hStep : PipelineStep s (.signed ctx digest)) :
    s = .cleared ctx digest ∨ ∃ rec', s = .approved ctx digest rec' := by
  cases hStep with
  | signFromCleared => exact Or.inl rfl
  | signFromApproved _ _ rec' => exact Or.inr ⟨rec', rfl⟩

/-- Internal helper: any state reachable from `Received` preserves valid clearance
invariant at `Cleared`, `Approved`, `Signed`, and `Submitted`. -/
private def clearedInvariant : PipelineStage → Prop
  | .cleared ctx _          => authorize ctx = .allow
  | .approved ctx _ _       => authorize ctx = .allow
  | .signed ctx _           => authorize ctx = .allow
  | .submitted ctx _        => authorize ctx = .allow
  | .accepted ctx _         => authorize ctx = .allow
  | .transportFailed ctx _  => authorize ctx = .allow
  | _                       => True

private theorem step_preserves_clearedInvariant {s1 s2 : PipelineStage}
    (hInv : clearedInvariant s1) (hStep : PipelineStep s1 s2) :
    clearedInvariant s2 := by
  cases hStep with
  | authenticate _ _ => trivial
  | verifyDelegation _ _ _ => trivial
  | prepare _ _ => trivial
  | evaluatePolicy _ _ => trivial
  | clear _ _ hAllow => exact hAllow
  | holdPending _ _ _ _ _ => trivial
  | approve _ _ _ _ _ _ hAllowApproved => exact hAllowApproved
  | rejectApproval _ _ _ => trivial
  | expireApproval _ _ _ => trivial
  | signFromCleared _ _ => exact hInv
  | signFromApproved _ _ _ => exact hInv
  | submit _ _ => exact hInv
  | accept _ _ => exact hInv
  | failTransport _ _ => exact hInv

private theorem trace_preserves_clearedInvariant {s0 sEnd : PipelineStage} {tr : List PipelineStage}
    (hInv0 : clearedInvariant s0) (hTrace : PipelineTrace s0 tr sEnd) :
    clearedInvariant sEnd := by
  induction hTrace with
  | refl => exact hInv0
  | snoc _ hStep ih => exact step_preserves_clearedInvariant ih hStep

/--
Theorem (`submitted_requires_clearance`, T1):
Every pipeline trace starting from `.received` that reaches `.submitted ctx digest`
MUST satisfy `authorize ctx = .allow`, meaning:
- `ctx.delegationValid = true`
- `ctx.withinRateLimit = true`
- either `(ctx.actionClass = .send ∧ (¬tainted ∨ allowlisted ∨ approved))`
  or `(ctx.actionClass ≠ .send ∧ approved)`.
-/
theorem submitted_requires_clearance (tr : List PipelineStage)
    (ctx : AuthorizeCtx) (digest : PreparedDigest)
    (hTrace : PipelineTrace .received tr (.submitted ctx digest)) :
    authorize ctx = .allow ∧
    ctx.delegationValid = true ∧
    ctx.withinRateLimit = true ∧
    ((ctx.actionClass = .send ∧
        (ctx.sessionTainted = false ∨
         ctx.allRecipientsAllowlisted = true ∨
         ctx.approvalForDigestValid = true)) ∨
      (ctx.actionClass ≠ .send ∧ ctx.approvalForDigestValid = true)) := by
  have hAllow : authorize ctx = .allow :=
    trace_preserves_clearedInvariant (s0 := .received) trivial hTrace
  have hChar := (authorize_allow_iff ctx).mp hAllow
  exact ⟨hAllow, hChar⟩

/-- Predicate identifying the RFC 9421 `Authenticated` stage in a trace. -/
def isAuthenticatedStage : PipelineStage → Prop
  | .authenticated _ _ => True
  | _                  => False

/--
Helper invariant: every non-`.received` stage reachable from `.received` has
an `.authenticated` stage in its trace history.
-/
private theorem trace_nonreceived_has_authenticated {tr : List PipelineStage} {sEnd : PipelineStage}
    (hTrace : PipelineTrace .received tr sEnd)
    (hNotRecv : sEnd ≠ .received) :
    ∃ s ∈ tr, isAuthenticatedStage s := by
  induction hTrace with
  | refl => exact False.elim (hNotRecv rfl)
  | @snoc s1 s2 trPrev hPrev hStep ih =>
      cases hStep with
      | authenticate ctx digest =>
          refine ⟨.authenticated ctx digest, ?_, trivial⟩
          simp
      | verifyDelegation _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | prepare _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | evaluatePolicy _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | clear _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | holdPending _ _ _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | approve _ _ _ _ _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | rejectApproval _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | expireApproval _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | signFromCleared _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | signFromApproved _ _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | submit _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | accept _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩
      | failTransport _ _ =>
          rcases ih (by simp) with ⟨s, hMem, hAuth⟩
          exact ⟨s, List.mem_append_left _ hMem, hAuth⟩

/--
Theorem (`no_unauth_send`, T1):
Every pipeline trace starting from `.received` that reaches `.submitted ctx digest`
MUST have visited an RFC 9421 `.authenticated` stage earlier in the trace.
-/
theorem no_unauth_send (tr : List PipelineStage)
    (ctx : AuthorizeCtx) (digest : PreparedDigest)
    (hTrace : PipelineTrace .received tr (.submitted ctx digest)) :
    ∃ s ∈ tr, isAuthenticatedStage s :=
  trace_nonreceived_has_authenticated hTrace (by simp)

end MultiMailV2
