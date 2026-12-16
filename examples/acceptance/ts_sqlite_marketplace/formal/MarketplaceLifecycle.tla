---- MODULE MarketplaceLifecycle ----
EXTENDS Naturals

CONSTANTS Paid

VARIABLES escrow, refunded, released, ship, ret, disp, status

vars == <<escrow, refunded, released, ship, ret, disp, status>>

Init ==
  /\ escrow = Paid
  /\ refunded = 0
  /\ released = 0
  /\ ship = "pending"
  /\ ret = "none"
  /\ disp = "none"
  /\ status = "paid"

Ship ==
  /\ ship = "pending"
  /\ status = "paid"
  /\ ship' = "shipped"
  /\ UNCHANGED <<escrow, refunded, released, ret, disp, status>>

RequestReturn ==
  /\ ret = "none"
  /\ status = "paid"
  /\ ret' = "requested"
  /\ UNCHANGED <<escrow, refunded, released, ship, disp, status>>

OpenDispute ==
  /\ disp = "none"
  /\ status = "paid"
  /\ disp' = "open"
  /\ UNCHANGED <<escrow, refunded, released, ship, ret, status>>

RejectReturn ==
  /\ ret = "requested"
  /\ ret' = "rejected"
  /\ UNCHANGED <<escrow, refunded, released, ship, disp, status>>

ConfirmDelivery ==
  /\ ship = "shipped"
  /\ disp # "open"
  /\ status = "paid"
  /\ ship' = "delivered"
  /\ released' = released + escrow
  /\ escrow' = 0
  /\ status' = "completed"
  /\ UNCHANGED <<refunded, ret, disp>>

RefundReturn(amt) ==
  /\ ret = "requested"
  /\ amt > 0
  /\ amt <= escrow
  /\ refunded + amt <= Paid
  /\ escrow' = escrow - amt
  /\ refunded' = refunded + amt
  /\ ret' = "approved"
  /\ UNCHANGED <<released, ship, disp, status>>

RefundDispute(amt) ==
  /\ disp = "open"
  /\ amt > 0
  /\ amt <= escrow
  /\ refunded + amt <= Paid
  /\ escrow' = escrow - amt
  /\ refunded' = refunded + amt
  /\ disp' = "resolved_buyer"
  /\ UNCHANGED <<released, ship, ret, status>>

Next ==
  \/ Ship
  \/ RequestReturn
  \/ OpenDispute
  \/ RejectReturn
  \/ ConfirmDelivery
  \/ RefundReturn(60)
  \/ RefundDispute(40)
  \/ RefundDispute(60)
  \/ UNCHANGED vars

TypeOK ==
  /\ escrow \in 0..Paid
  /\ refunded \in 0..Paid
  /\ released \in 0..Paid
  /\ ship \in {"pending", "shipped", "delivered"}
  /\ ret \in {"none", "requested", "rejected", "approved"}
  /\ disp \in {"none", "open", "resolved_buyer"}
  /\ status \in {"paid", "completed"}

NoOverRefund == refunded <= Paid
EscrowNonNegative == escrow >= 0
Conservation == escrow + refunded + released = Paid
DisputeFreezesRelease == (disp = "open") => (released = 0)

Spec == Init /\ [][Next]_vars
====
