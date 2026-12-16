namespace MarketplaceSettlement

/-- Escrow conservation under sequential return and dispute refunds. -/
theorem escrow_refund_conservation
    (paid r_ret r_disp : Nat)
    (h1 : r_ret ≤ paid)
    (h2 : r_disp ≤ paid - r_ret) :
    (paid - r_ret - r_disp) + (r_ret + r_disp) = paid := by
  omega

/-- Locked-FX multi-tranche refund conservation: distributing remainder across first `rem` tranches preserves total. -/
theorem tranche_sum_exact (total n : Nat) (hn : n > 0) :
    let q := total / n
    let r := total % n
    r * (q + 1) + (n - r) * q = total := by
  dsimp only
  have hmod : total % n < n := Nat.mod_lt total hn
  have hdiv : n * (total / n) + total % n = total := Nat.div_add_mod total n
  have hle : total % n ≤ n := Nat.le_of_lt hmod
  have h1 : total % n * (total / n + 1) + (n - total % n) * (total / n)
      = (total % n + (n - total % n)) * (total / n) + total % n := by
    rw [Nat.mul_add, Nat.mul_one, Nat.add_right_comm, ← Nat.add_mul]
  rw [h1, Nat.add_sub_cancel' hle, hdiv]

/-- Commission is monotonically bounded by base amount when bps <= 10000. -/
theorem commission_bounded (amount bps : Nat) (hbps : bps ≤ 10000) :
    (amount * bps) / 10000 ≤ amount := by
  apply Nat.div_le_of_le_mul
  rw [Nat.mul_comm 10000 amount]
  exact Nat.mul_le_mul_left amount hbps

end MarketplaceSettlement
