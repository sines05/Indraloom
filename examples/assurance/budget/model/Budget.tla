---- MODULE Budget ----
EXTENDS Naturals

CONSTANT Limit
VARIABLES used, reserved
vars == <<used, reserved>>

Init == used = 0 /\ reserved = 0

Reserve ==
  /\ used + reserved < Limit
  /\ reserved' = reserved + 1
  /\ UNCHANGED used

Commit ==
  /\ reserved > 0
  /\ used' = used + 1
  /\ reserved' = reserved - 1

Release ==
  /\ reserved > 0
  /\ reserved' = reserved - 1
  /\ UNCHANGED used

Next == Reserve \/ Commit \/ Release \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars

TypeOK == used \in 0..Limit /\ reserved \in 0..Limit
WithinBudget == used + reserved <= Limit
====
