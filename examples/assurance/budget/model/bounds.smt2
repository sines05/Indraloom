(set-logic QF_LIA)
(declare-const capacity Int)
(declare-const used Int)
(declare-const reserved Int)
(declare-const n Int)

(define-fun valid ((u Int) (r Int)) Bool
  (and (>= u 0) (>= r 0) (<= (+ u r) capacity)))
(assert (valid used reserved))
(assert (> n 0))

; Seek a violating accepted step. Rejections leave both balances unchanged.
(assert (or
  (and (<= (+ used reserved n) capacity) (not (valid used (+ reserved n))))
  (and (<= n reserved) (not (valid (+ used n) (- reserved n))))
  (and (<= n reserved) (not (valid used (- reserved n))))))
(check-sat)
