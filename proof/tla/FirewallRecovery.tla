---------------------------- MODULE FirewallRecovery ----------------------------
(***************************************************************************)
(* Interleaving model of driver death, DMA and recovery in FIREWALL X.      *)
(*                                                                         *)
(* Written from runtime/recovery/recovery.c, runtime/supervisor/supervisor.c *)
(* and the four retirement policies in runtime/supervisor/qnx_hardware.c.   *)
(* It adds what proof/check_recovery.c does not: the device engine, which   *)
(* runs on after its driver dies, and the IOMMU mapping that decides whether *)
(* a late write lands.                                                      *)
(*                                                                         *)
(* Abstractions, all deliberate: one DMA engine with one transfer in        *)
(* flight (the EDU); a page is reachable by the device or not; time is only *)
(* ordering, so restart delay, backoff and engine speed are nondeterministic;*)
(* a driver is fail-stop. Stray writes by a misbehaving device, stale IPC    *)
(* and the supervisor's own death are not modelled; they are native rows.   *)
(* Result labels: [MODEL-CHECKED] for this model only, never for hardware.  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Policy,      \* "firewall" | "dynamic" | "static" | "unsafe"
    Pages,       \* the pool, for example {1, 2}
    MaxGen,      \* generations explored
    Faults,      \* subset of {"revoke-ineffective", "drain-timeout", "passthrough"}
    Mutations    \* ablations of FIREWALL X: subset of {"no-drain", "no-probe"}

ASSUME Policy \in {"firewall", "dynamic", "static", "unsafe"}
ASSUME Faults \subseteq {"revoke-ineffective", "drain-timeout", "passthrough"}
ASSUME Mutations \subseteq {"no-drain", "no-probe"}

VARIABLES
    gen,       \* current generation
    phase,     \* where the supervisor is in the recovery state machine
    owner,     \* owner[p]: generation holding the lease on page p, 0 if none
    mapped,    \* mapped[p]: the IOMMU has a mapping the device can use for p
    engine,    \* the single DMA engine
    stale,     \* a device write landed in a page owned by another generation
    released   \* a device write landed in a page nobody owned

vars == <<gen, phase, owner, mapped, engine, stale, released>>

Idle == [busy |-> FALSE, target |-> 0, writer |-> 0]

\* Pass-through means the device ignores the page tables (the attach-first fault).
Reach(p) == "passthrough" \in Faults \/ mapped[p]
Held(g) == {p \in Pages : owner[p] = g}

TypeOK ==
    /\ gen \in 1..MaxGen
    /\ phase \in {"attesting", "active", "crashed", "revoked", "reclaimable",
                  "failed_safe"}
    /\ owner \in [Pages -> 0..MaxGen]
    /\ mapped \in [Pages -> BOOLEAN]
    /\ engine \in [busy : BOOLEAN, target : {0} \cup Pages,
                   writer : 0..MaxGen]
    /\ stale \in BOOLEAN /\ released \in BOOLEAN

Init ==
    /\ gen = 1
    /\ phase = IF Policy = "firewall" THEN "attesting" ELSE "active"
    /\ owner = [p \in Pages |-> 0]
    /\ mapped = [p \in Pages |-> Policy = "static"]
    /\ engine = Idle
    /\ stale = FALSE /\ released = FALSE

(* ---- FIREWALL X only: attest before every generation (fw_hw_attest). ---- *)
\* fw_hw_attest probes pool page 0 only, because it is unleased between
\* generations. The model probes the same single page. Pass-through is not refused.
Attest ==
    /\ phase = "attesting"
    /\ phase' = IF ~Reach(CHOOSE p \in Pages : \A q \in Pages : p <= q) THEN "active" ELSE "failed_safe"
    /\ UNCHANGED <<gen, owner, mapped, engine, stale, released>>

(* ---- The driver of the current generation. ---- *)
Acquire(p) ==
    /\ phase = "active" /\ owner[p] = 0
    /\ owner' = [owner EXCEPT ![p] = gen]
    /\ mapped' = [mapped EXCEPT ![p] = TRUE]   \* fw_hw_grant; static maps at start
    /\ UNCHANGED <<gen, phase, engine, stale, released>>

Start(p) ==
    /\ phase = "active" /\ owner[p] = gen /\ ~engine.busy
    /\ engine' = [busy |-> TRUE, target |-> p, writer |-> gen]
    /\ UNCHANGED <<gen, phase, owner, mapped, stale, released>>

Crash ==    \* fail-stop, at any point, including with a transfer in flight
    /\ phase = "active"
    /\ phase' = "crashed"
    /\ UNCHANGED <<gen, owner, mapped, engine, stale, released>>

(* ---- The device. It does not stop when its driver dies. ---- *)
Land ==
    /\ engine.busy
    /\ engine' = Idle
    /\ IF Reach(engine.target)
          THEN /\ stale' = (stale \/ (owner[engine.target] # 0 /\ owner[engine.target] # engine.writer))
               /\ released' = (released \/ owner[engine.target] = 0)
          ELSE UNCHANGED <<stale, released>>     \* refused by the IOMMU
    /\ UNCHANGED <<gen, phase, owner, mapped>>

(* ---- Retirement. Policies differ here and only here. ---- *)
\* Baselines A and B assert success and reclaim at once (retire_firewall and
\* retire_dynamic are the other two arms of fw_hw_retire).
AssertSuccess ==
    /\ phase = "crashed" /\ Policy \in {"static", "unsafe"}
    /\ phase' = "reclaimable"
    /\ UNCHANGED <<gen, owner, mapped, engine, stale, released>>

\* revoke_held: remove the mappings of every held page. An ineffective revoke
\* reports success and removes nothing.
Revoke ==
    /\ phase = "crashed" /\ Policy \in {"firewall", "dynamic"}
    /\ mapped' = IF "revoke-ineffective" \in Faults THEN mapped
                 ELSE [p \in Pages |-> IF p \in Held(gen) THEN FALSE ELSE mapped[p]]
    /\ phase' = "revoked"
    /\ UNCHANGED <<gen, owner, engine, stale, released>>

SkipsDrain == Policy = "firewall" /\ "no-drain" \in Mutations
SkipsProbe == Policy = "firewall" /\ "no-probe" \in Mutations

\* fw_edu_wait_idle: wait for the engine, bounded. The bound may expire.
DrainThenCheck ==
    /\ phase = "revoked"
    /\ \/ /\ (~engine.busy \/ SkipsDrain)
          /\ phase' = IF Policy = "firewall" /\ ~SkipsProbe /\ \E p \in Held(gen) : Reach(p)
                         THEN "failed_safe"      \* a probe was not refused
                         ELSE "reclaimable"
       \/ /\ engine.busy /\ ~SkipsDrain /\ "drain-timeout" \in Faults
          /\ phase' = "failed_safe"
    /\ UNCHANGED <<gen, owner, mapped, engine, stale, released>>

\* Restart timing is free: any time after reclaimable. A later backoff or
\* circuit breaker only restricts this action, so it refines this model.
Restart ==
    /\ phase = "reclaimable" /\ gen < MaxGen
    /\ owner' = [p \in Pages |-> IF owner[p] = gen THEN 0 ELSE owner[p]]
    /\ gen' = gen + 1
    /\ phase' = IF Policy = "firewall" THEN "attesting" ELSE "active"
    /\ UNCHANGED <<mapped, engine, stale, released>>

Next ==
    \/ Attest \/ Crash \/ Land \/ AssertSuccess \/ Revoke \/ DrainThenCheck \/ Restart
    \/ \E p \in Pages : Acquire(p) \/ Start(p)

Spec == Init /\ [][Next]_vars

(*************************** Properties ***************************************)
\* Integrity: no device write lands in a page owned by a different generation.
Integrity == ~stale
\* Containment: no device write lands in a page nobody owns.
Containment == ~released
\* Reclaimed pages are really unreachable (what revocation is for).
ReclaimUnreachable == phase = "reclaimable" => \A p \in Held(gen) : ~Reach(p)
\* FAILED_SAFE is terminal: the generation, leases and phase never change.
FailSafeTerminal ==
    [][phase = "failed_safe" => (phase' = "failed_safe" /\ gen' = gen /\ owner' = owner)]_vars
=============================================================================
