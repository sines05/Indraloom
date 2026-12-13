---- MODULE Toggle ----
VARIABLE flag
Init == flag = FALSE
Next == flag' = ~flag
TypeOK == flag \in BOOLEAN
====
