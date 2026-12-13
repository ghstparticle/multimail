# Lean 4 Kernel Audit (`KERNEL_AUDIT.md`)

## Pinned Toolchain

- `lean/lean-toolchain`: `leanprover/lean4:v4.29.0`.
- Zero external Mathlib dependency — builds from clean checkout in seconds with deterministic
  standard library only.

## Audit Command

```bash
cd lean
lake build
lake env lean KernelAudit.lean
```

## Policy Enforced by `lean/KernelAudit.lean`

1. **Completeness:** Every required claim in
   `MultiMailV2.{Canon,Chunks,Proof,Tier,Replay,Taint,SendGate,DelegationApproval}` MUST exist in the compiled kernel
   environment (`env.contains req`).
2. **Zero `sorry`:** Any occurrence of `sorryAx` anywhere in the transitive dependency closure of
   any `MultiMailV2.*` declaration fails the audit with non-zero exit status.
3. **Zero `native_decide`:** Any occurrence of `Lean.ofReduceBool` or `Lean.trustCompiler` fails
   the audit.
4. **Standard axioms only:** Every `MultiMailV2.*` declaration's transitive axiom set collected via
   `Lean.collectAxioms` MUST be a subset of `{propext, Classical.choice, Quot.sound}`.
5. **No custom `axiom` declarations & non-vacuous reductions:** No global hash injectivity or
   unconstrained `True` EUF axioms exist; cryptographic claims are proved as explicit
   witness-producing reductions (`IsCollision`, `IsForgery`) over arbitrary finite hash functions
   and signature verifiers.

## Latest Verified Run

```text
Build completed successfully (11 jobs).
KERNEL AUDIT PASSED: 1453 MultiMailV2 declarations (487 theorems, 55 required claims) verified with standard axioms only (propext, Classical.choice, Quot.sound).
```
