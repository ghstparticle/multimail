import Lean
import MultiMailV2

/-!
# MultiMail v2 Lean 4 Kernel Axiom Audit

Programmatically verifies every `MultiMailV2.*` declaration in the compiled environment
using `Lean.collectAxioms`:
- Rejects `sorryAx` (`sorry`).
- Rejects `Lean.ofReduceBool` / `Lean.trustCompiler` (`native_decide`).
- Rejects any custom `axiom` outside `{propext, Classical.choice, Quot.sound}`.
- Verifies all required PR1 theorem symbols exist in the compiled kernel environment.
-/

open Lean

private def allowedAxioms : List Name :=
  [`propext, `Classical.choice, `Quot.sound]

private def requiredTheorems : List Name :=
  [ `MultiMailV2.canon_fields_injective
  , `MultiMailV2.canon_to_order_invariant
  , `MultiMailV2.canon_cc_order_invariant
  , `MultiMailV2.msg_binding
  , `MultiMailV2.reassemble_accept_iff_exact
  , `MultiMailV2.strip_any_chunk_rejects
  , `MultiMailV2.dup_chunk_rejects
  , `MultiMailV2.extra_chunk_rejects
  , `MultiMailV2.reorder_values_rejects_or_hash_fails
  , `MultiMailV2.verify_implies_triple_from
  , `MultiMailV2.verify_implies_bounded_ttl
  , `MultiMailV2.verified_implies_cmd_ttl
  , `MultiMailV2.verify_implies_dlg_binding
  , `MultiMailV2.verified_implies_kid_binding
  , `MultiMailV2.no_cose_sign_accepted
  , `MultiMailV2.verify_implies_rcpt_addressed
  , `MultiMailV2.invalid_proof_never_dkim_tier
  , `MultiMailV2.signature_unforgeable_binding
  , `MultiMailV2.verified_agent_requires_all
  , `MultiMailV2.invalid_proof_never_upgrades
  , `MultiMailV2.dkim_tier_requires_first_ar
  , `MultiMailV2.later_ar_irrelevant
  , `MultiMailV2.dmarc_fail_never_downgrades_valid_proof
  , `MultiMailV2.no_double_verified
  , `MultiMailV2.redelivery_idempotent
  , `MultiMailV2.replay_different_raw_never_verified
  , `MultiMailV2.read_taints
  , `MultiMailV2.scoped_read_taints_coarse
  , `MultiMailV2.unscoped_read_taints_any_session
  , `MultiMailV2.taint_monotone
  , `MultiMailV2.only_owner_clears
  , `MultiMailV2.taint_write_failure_blocks_read
  , `MultiMailV2.delivered_implies_tainted
  , `MultiMailV2.taint_sticky_across_trace
  , `MultiMailV2.submitted_requires_clearance
  , `MultiMailV2.tainted_nonallowlisted_needs_approval
  , `MultiMailV2.admin_always_needs_approval
  , `MultiMailV2.approval_binds_digest
  , `MultiMailV2.approval_single_use
  , `MultiMailV2.sign_only_after_clear
  , `MultiMailV2.no_unauth_send
  , `MultiMailV2.scope_attenuates_trans
  , `MultiMailV2.chain_scope_attenuation_monotone
  , `MultiMailV2.chain_window_attenuation_monotone
  , `MultiMailV2.chain_bounded_depth_and_acyclic
  , `MultiMailV2.prf_walk_rejects_cycle_and_overflow
  , `MultiMailV2.approval_digest_binding_sound
  , `MultiMailV2.approval_agent_binding_sound
  , `MultiMailV2.approval_root_owner_and_no_escalation
  , `MultiMailV2.approval_nonce_replay_rejected
  , `MultiMailV2.approval_expired_delegation_rejected
  , `MultiMailV2.four_mldsa65_signatures_exceed_cf_header_budget
  , `MultiMailV2.preflight_failure_preserves_nonce_and_tokens
  , `MultiMailV2.preflight_failure_retry_delivers
  , `MultiMailV2.owner_approved_send_at_most_once
  ]

#eval show MetaM Unit from do
  let env ← getEnv
  -- 1. Ensure every required theorem exists in the environment.
  for req in requiredTheorems do
    unless env.contains req do
      throwError s!"AUDIT FAILED: required theorem missing: {req}"

  -- 2. Audit every constant in the `MultiMailV2` namespace for disallowed axioms.
  let mut auditedCount : Nat := 0
  let mut theoremCount : Nat := 0
  let mut failures : List String := []

  for (name, cinfo) in env.constants.map₁.toList do
    if name.getRoot == `MultiMailV2 then
      auditedCount := auditedCount + 1
      match cinfo with
      | .thmInfo _ => theoremCount := theoremCount + 1
      | _ => pure ()
      let axioms ← Lean.collectAxioms name
      for ax in axioms do
        if !allowedAxioms.contains ax then
          failures := failures ++ [s!"{name} uses disallowed axiom {ax}"]

  if !failures.isEmpty then
    throwError ("AUDIT FAILED:\n" ++ String.intercalate "\n" failures)

  IO.println s!"KERNEL AUDIT PASSED: {auditedCount} MultiMailV2 declarations ({theoremCount} theorems, {requiredTheorems.length} required claims) verified with standard axioms only (propext, Classical.choice, Quot.sound)."
