namespace MarketplaceSettlementBuggy

/-- Negative control: false claim that ignoring remainder preserves total (must fail Lean). -/
theorem buggy_tranche_drops_remainder (total n : Nat) (hn : n > 0) :
    n * (total / n) = total := by
  omega

end MarketplaceSettlementBuggy
