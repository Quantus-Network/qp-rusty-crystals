import Lake
open Lake DSL

package «slh-spike» where
  leanOptions := #[⟨`autoImplicit, false⟩]

require aeneas from "aeneas"

@[default_target]
lean_lib SlhSpike where
  roots := #[`SlhSpike.Types, `SlhSpike.Funs]

lean_lib NodeEquiv
