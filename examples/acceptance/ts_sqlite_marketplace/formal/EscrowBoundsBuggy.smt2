; Negative control: when dispute refund only checks r_disp <= paid (ignoring r_ret),
; Z3 MUST find a SAT counterexample where escrow goes negative!
(declare-const paid Int)
(declare-const r_ret Int)
(declare-const r_disp Int)
(assert (> paid 0))
(assert (>= r_ret 0))
(assert (>= r_disp 0))
(assert (<= r_ret paid))
(assert (<= r_disp paid))
(assert (< (- paid (+ r_ret r_disp)) 0))
(check-sat)
(get-model)
