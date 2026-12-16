---- MODULE MarketplaceLifecycleBuggy ----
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

\* BUGGY: Rejecting return wipes open dispute, allowing ConfirmDelivery to release frozen escrow!
RejectReturn ==
  /\ ret = "requested"
  /\ ret' = "rejected"
  /\ disp' = "none"
  /\ UNCHANGED <<escrow, refunded, released, ship, status>>

ConfirmDelivery ==
  /\ ship = "shipped"
  /\ disp # "open"
  /\ status = "paid"
  /\ ship' = "delivered"
  /\ released' = released + escrow
  /\ escrow' = 0
  /\ status' = "completed"
  /\ UNCHANGED <<refunded, ret, disp>>

\* BUGGY: Checks amt <= Paid instead of amt <= escrow -> allows over-refund across return + dispute!
RefundReturn(amt) ==
  /\ ret = "requested"
  /\ amt > 0
  /\ amt <= Paid
  /\ escrow' = escrow - amt
  /\ refunded' = refunded + amt
  /\ ret' = "approved"
  /\ UNCHANGED <<released, ship, disp, status>>

RefundDispute(amt) ==
  /\ disp = "open"
  /\ amt > 0
  /\ amt <= Paid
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
  \/ RefundDispute(60)
  \/ UNCHANGED vars

NoOverRefund == refunded <= Paid
EscrowNonNegative == escrow >= 0

Spec == Init /\ [][Next]_vars
====
