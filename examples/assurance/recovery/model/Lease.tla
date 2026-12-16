---- MODULE Lease ----
EXTENDS Naturals

\* One pending job, two competing workers, one lease generation.
VARIABLES status, owner, lease, result
vars == <<status, owner, lease, result>>

Init ==
  /\ status = "pending"
  /\ owner = 0
  /\ lease = 0
  /\ result = 0

Claim(worker) ==
  /\ status = "pending"
  /\ owner = 0
  /\ owner' = worker
  /\ lease' = lease + 1
  /\ UNCHANGED <<status, result>>

Complete(worker) ==
  /\ status = "pending"
  /\ owner = worker
  /\ status' = "completed"
  /\ result' = worker
  /\ owner' = 0
  /\ UNCHANGED lease

Next ==
  \/ Claim(1)
  \/ Claim(2)
  \/ Complete(1)
  \/ Complete(2)
  \/ UNCHANGED vars

Ownership ==
  /\ lease \in 0..1
  /\ (status = "completed") => (owner = 0 /\ result \in {1, 2})
  /\ (status = "pending") => (result = 0 /\ (owner = 0) = (lease = 0))

Spec == Init /\ [][Next]_vars
====
