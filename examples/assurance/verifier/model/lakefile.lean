import Lake
open Lake DSL

package verifier where
  srcDir := "."

lean_lib Verifier where
  roots := #[`Verifier]

@[default_target]
lean_exe verifier_ref where
  root := `Main
