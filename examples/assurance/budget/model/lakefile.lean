import Lake
open Lake DSL

package budget where
  srcDir := "."

lean_lib Budget where
  roots := #[`Budget]

@[default_target]
lean_exe budget_ref where
  root := `Main
