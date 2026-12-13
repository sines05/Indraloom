------------------------------ MODULE Recovery ------------------------------
(* TLA+ protocol specification for two-worker SQLite + remote job Recovery. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Workers, Jobs, MaxSubmits

VARIABLES
    owner,               \* [Jobs -> Workers \cup {"NONE"}]
    phase,               \* [Jobs -> {"pending", "submitted", "completed", "manual"}]
    receipt,             \* [Jobs -> BOOLEAN]
    committed,           \* [Jobs -> BOOLEAN]
    remoteAccepted,      \* [Jobs -> BOOLEAN]
    submitCount,         \* Nat: total initial submits performed
    reconcileSubmits,    \* Nat: must remain 0 under R2
    alive,               \* [Workers -> BOOLEAN]
    dbWritable,          \* BOOLEAN
    workerBelievesOwner, \* [Workers -> [Jobs -> BOOLEAN]]: independent local belief!
    manualAuthorized     \* BOOLEAN: human operator recovery permission

vars == <<owner, phase, receipt, committed, remoteAccepted, submitCount,
          reconcileSubmits, alive, dbWritable, workerBelievesOwner, manualAuthorized>>

TypeOK ==
    /\ owner \in [Jobs -> Workers \cup {"NONE"}]
    /\ phase \in [Jobs -> {"pending", "submitted", "completed", "manual"}]
    /\ receipt \in [Jobs -> BOOLEAN]
    /\ committed \in [Jobs -> BOOLEAN]
    /\ remoteAccepted \in [Jobs -> BOOLEAN]
    /\ submitCount \in 0..MaxSubmits
    /\ reconcileSubmits \in Nat
    /\ alive \in [Workers -> BOOLEAN]
    /\ dbWritable \in BOOLEAN
    /\ workerBelievesOwner \in [Workers -> [Jobs -> BOOLEAN]]
    /\ manualAuthorized \in BOOLEAN

NoReconcileSubmit ==
    reconcileSubmits = 0

ExclusiveBeliefOwnership ==
    \A j \in Jobs :
        Cardinality({w \in Workers : workerBelievesOwner[w][j]}) <= 1

ReceiptNotLostOnTimeout ==
    \A j \in Jobs :
        receipt[j] = TRUE => (phase[j] \in {"submitted", "completed", "manual"})

Init ==
    /\ owner = [j \in Jobs |-> "NONE"]
    /\ phase = [j \in Jobs |-> "pending"]
    /\ receipt = [j \in Jobs |-> FALSE]
    /\ committed = [j \in Jobs |-> FALSE]
    /\ remoteAccepted = [j \in Jobs |-> FALSE]
    /\ submitCount = 0
    /\ reconcileSubmits = 0
    /\ alive = [w \in Workers |-> TRUE]
    /\ dbWritable = TRUE
    /\ workerBelievesOwner = [w \in Workers |-> [j \in Jobs |-> FALSE]]
    /\ manualAuthorized = FALSE

Claim(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ phase[j] = "pending"
    /\ owner[j] = "NONE"
    /\ owner' = [owner EXCEPT ![j] = w]
    /\ workerBelievesOwner' = [workerBelievesOwner EXCEPT ![w][j] = TRUE]
    /\ UNCHANGED <<phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, manualAuthorized>>

SubmitInitial(w, j) ==
    /\ alive[w]
    /\ owner[j] = w
    /\ workerBelievesOwner[w][j]
    /\ phase[j] = "pending"
    /\ submitCount < MaxSubmits
    /\ submitCount' = submitCount + 1
    /\ remoteAccepted' = [remoteAccepted EXCEPT ![j] = TRUE]
    /\ phase' = [phase EXCEPT ![j] = "submitted"]
    /\ UNCHANGED <<owner, receipt, committed, reconcileSubmits,
                   alive, dbWritable, workerBelievesOwner, manualAuthorized>>

AckSubmit(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ owner[j] = w
    /\ phase[j] = "submitted"
    /\ remoteAccepted[j]
    /\ ~receipt[j]
    /\ receipt' = [receipt EXCEPT ![j] = TRUE]
    /\ UNCHANGED <<owner, phase, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, workerBelievesOwner, manualAuthorized>>

LoseResponse(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ owner[j] = w
    /\ phase[j] = "submitted"
    /\ remoteAccepted[j]
    /\ ~receipt[j]
    /\ owner' = [owner EXCEPT ![j] = "NONE"]
    /\ workerBelievesOwner' = [workerBelievesOwner EXCEPT ![w][j] = FALSE]
    /\ UNCHANGED <<phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, manualAuthorized>>

PersistReceipt(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ owner[j] = w
    /\ receipt[j]
    /\ owner' = [owner EXCEPT ![j] = "NONE"]
    /\ workerBelievesOwner' = [workerBelievesOwner EXCEPT ![w][j] = FALSE]
    /\ UNCHANGED <<phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, manualAuthorized>>

ReconcilePollComplete(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ owner[j] = "NONE"
    /\ receipt[j]
    /\ ~committed[j]
    /\ committed' = [committed EXCEPT ![j] = TRUE]
    /\ phase' = [phase EXCEPT ![j] = "completed"]
    /\ UNCHANGED <<owner, receipt, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, workerBelievesOwner, manualAuthorized>>

ReconcileTimeoutRelease(w, j) ==
    /\ alive[w]
    /\ dbWritable
    /\ owner[j] = w
    /\ ~committed[j]
    /\ owner' = [owner EXCEPT ![j] = "NONE"]
    /\ workerBelievesOwner' = [workerBelievesOwner EXCEPT ![w][j] = FALSE]
    /\ UNCHANGED <<phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, manualAuthorized>>

Crash(w) ==
    /\ alive[w]
    /\ alive' = [alive EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<owner, phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, dbWritable, workerBelievesOwner, manualAuthorized>>

Restart(w) ==
    /\ ~alive[w]
    /\ alive' = [alive EXCEPT ![w] = TRUE]
    /\ workerBelievesOwner' = [workerBelievesOwner EXCEPT ![w] = [j \in Jobs |-> FALSE]]
    /\ UNCHANGED <<owner, phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, dbWritable, manualAuthorized>>

ConfirmOwnerDead(w, j) ==
    /\ dbWritable
    /\ owner[j] = w
    /\ ~alive[w]
    /\ owner' = [owner EXCEPT ![j] = "NONE"]
    /\ UNCHANGED <<phase, receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, workerBelievesOwner, manualAuthorized>>

ManualRecover(j) ==
    /\ manualAuthorized
    /\ dbWritable
    /\ phase[j] = "submitted"
    /\ ~receipt[j]
    /\ phase' = [phase EXCEPT ![j] = "manual"]
    /\ owner' = [owner EXCEPT ![j] = "NONE"]
    /\ UNCHANGED <<receipt, committed, remoteAccepted, submitCount,
                   reconcileSubmits, alive, dbWritable, workerBelievesOwner, manualAuthorized>>

Done ==
    /\ \A j \in Jobs : committed[j] \/ phase[j] = "manual"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers, j \in Jobs :
         \/ Claim(w, j)
         \/ SubmitInitial(w, j)
         \/ AckSubmit(w, j)
         \/ LoseResponse(w, j)
         \/ PersistReceipt(w, j)
         \/ ReconcilePollComplete(w, j)
         \/ ReconcileTimeoutRelease(w, j)
         \/ ConfirmOwnerDead(w, j)
    \/ \E w \in Workers : Crash(w) \/ Restart(w)
    \/ \E j \in Jobs : ManualRecover(j)
    \/ Done

Fairness ==
    \A w \in Workers, j \in Jobs :
        /\ WF_vars(ReconcilePollComplete(w, j))
        /\ WF_vars(ReconcileTimeoutRelease(w, j))

Spec == Init /\ [][Next]_vars

LiveSpec == Spec /\ Fairness

EventualCompletion ==
    <>(\A j \in Jobs : receipt[j] => (committed[j] \/ phase[j] = "manual"))
=============================================================================
