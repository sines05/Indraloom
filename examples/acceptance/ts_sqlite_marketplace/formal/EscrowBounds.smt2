; Prove that bounded return + dispute refunds never make escrow negative or exceed paid.
(declare-const paid Int)
(declare-const r_ret Int)
(declare-const r_disp Int)
(assert (>= paid 0))
(assert (>= r_ret 0))
(assert (>= r_disp 0))
(assert (<= r_ret paid))
(assert (<= r_disp (- paid r_ret)))
; Negation of safety property: escrow < 0 or total refund > paid
(assert (or (< (- paid (+ r_ret r_disp)) 0) (> (+ r_ret r_disp) paid)))
(check-sat)
