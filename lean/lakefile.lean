import Lake
open Lake DSL

package multimail_v2 where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib MultiMailV2 where
  roots := #[`MultiMailV2]
