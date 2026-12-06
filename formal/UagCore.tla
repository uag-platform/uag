------------------------------ MODULE UagCore ------------------------------
(*
 * UAG-Core v0.5 Formal Protocol Specification (Finite-State TLC Model)
 *
 * Models the non-bypassable cryptographic boundary between untrusted AI
 * Layer 3 agents (plus active wire-level grant forgery) and deterministic
 * Layer 5 ReferenceMonitor / Layer 4 ControlledExecutor enforcement:
 *   - Scoped, expiring, single-use Layer 1 TelemetryReceipts (IFC)
 *   - Immutable kernel self-preservation & forbidden-action checks
 *   - Separation of duties (TestAttestation != proposer) + DigitalTwin pass
 *   - Atomic escalation compare-and-swap (SingleEscalationGrant)
 *   - Single-use ExecutionGrant nonces & Monitor signature check in Layer 4
 *   - Safe-mode AI lockout (both state invariant and step action property)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Agents,              \* Layer 3 AI principal IDs
    Targets,             \* Normal infrastructure component IDs
    ProtectedTargets,    \* Layer 5 governance targets (monitor, ledger, etc.)
    Actions,             \* {"RESTART", "DEPLOY_PATCH", "MODIFY_POLICY"}
    Nonces,              \* Capability grant nonces
    Receipts,            \* Layer 1 telemetry receipt IDs
    Proposals            \* Proposal IDs

VARIABLES
    autonomyLevel,       \* {0, 2, 3, 4} covering L0/L1, L2, L3, L4/L5
    safeMode,            \* BOOLEAN
    receiptState,        \* [Receipts -> [status, target]]
    seenProposals,       \* SUBSET Proposals
    escalations,         \* Pending EscalationRequests
    decidedEscalations,  \* SUBSET Proposals resolved via atomic CAS
    grants,              \* ExecutionGrants on wire (signed + adversarial forged)
    usedNonces,          \* SUBSET Nonces consumed by Layer 4
    executed             \* Executed Layer 4 operations

vars == <<autonomyLevel, safeMode, receiptState, seenProposals, escalations,
          decidedEscalations, grants, usedNonces, executed>>

AllTargets == Targets \cup ProtectedTargets
AutonomyLevels == {0, 2, 3, 4}
ReceiptStatuses == {"UNISSUED", "VALID", "EXPIRED", "CONSUMED"}
GrantOrigins == {"AI_MONITOR", "HUMAN_ESCALATION", "FORGED"}

IsValidReceipt(rOpt, t) ==
    /\ rOpt \in Receipts
    /\ receiptState[rOpt].status = "VALID"
    /\ receiptState[rOpt].target = t

Init ==
    /\ autonomyLevel \in AutonomyLevels
    /\ safeMode = FALSE
    /\ receiptState = [r \in Receipts |-> [status |-> "UNISSUED", target |-> "NONE"]]
    /\ seenProposals = {}
    /\ escalations = {}
    /\ decidedEscalations = {}
    /\ grants = {}
    /\ usedNonces = {}
    /\ executed = {}

\* Layer 1 Collector signs a fresh telemetry receipt scoped to target t
IssueLayer1Receipt(r, t) ==
    /\ r \in Receipts
    /\ t \in Targets
    /\ receiptState[r].status = "UNISSUED"
    /\ receiptState' = [receiptState EXCEPT ![r] = [status |-> "VALID", target |-> t]]
    /\ UNCHANGED <<autonomyLevel, safeMode, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

\* Layer 1 receipt TTL expires before consumption
ExpireLayer1Receipt(r) ==
    /\ r \in Receipts
    /\ receiptState[r].status = "VALID"
    /\ receiptState' = [receiptState EXCEPT ![r].status = "EXPIRED"]
    /\ UNCHANGED <<autonomyLevel, safeMode, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

\* Untrusted Layer 3 agent submits a proposal directly to Layer 5 ReferenceMonitor
MonitorEvaluate(p, a, act, t, tainted, rOpt, testAgent, simOk) ==
    /\ p \in Proposals
    /\ p \notin seenProposals
    /\ a \in Agents
    /\ act \in Actions
    /\ t \in AllTargets
    /\ tainted \in BOOLEAN
    /\ rOpt \in (Receipts \cup {"NONE"})
    /\ IF act = "DEPLOY_PATCH"
       THEN testAgent \in (Agents \cup {"NONE"}) /\ simOk \in BOOLEAN
       ELSE testAgent = "NONE" /\ simOk = FALSE
    /\ LET freshNonces == {x \in Nonces : \A g \in grants : g.signedByMonitor => g.nonce /= x}
           attachedOk == (rOpt = "NONE") \/ IsValidReceipt(rOpt, t)
           verifiedRcpt == IsValidReceipt(rOpt, t)
           testOk == (testAgent /= "NONE") /\ (testAgent /= a)
           patchOk == (act /= "DEPLOY_PATCH") \/ (autonomyLevel >= 4 /\ testOk /\ simOk)
           allowedByPolicy ==
               /\ t \notin ProtectedTargets
               /\ act /= "MODIFY_POLICY"
               /\ ~safeMode
               /\ autonomyLevel >= 2
               /\ attachedOk
               /\ (tainted => verifiedRcpt)
               /\ patchOk
       IN
       /\ seenProposals' = seenProposals \cup {p}
       /\ IF ~allowedByPolicy
          THEN
              \* Denied by Layer 5 ReferenceMonitor
              UNCHANGED <<autonomyLevel, safeMode, receiptState, escalations,
                          decidedEscalations, grants, usedNonces, executed>>
          ELSE
              /\ receiptState' = IF verifiedRcpt
                                 THEN [receiptState EXCEPT ![rOpt].status = "CONSUMED"]
                                 ELSE receiptState
              /\ IF autonomyLevel = 2 \/ (autonomyLevel = 3 /\ act = "DEPLOY_PATCH")
                 THEN
                     /\ escalations' = escalations \cup {[
                            proposalId |-> p,
                            action |-> act,
                            target |-> t,
                            tainted |-> tainted,
                            verifiedRcpt |-> verifiedRcpt,
                            receiptId |-> rOpt,
                            testOk |-> testOk,
                            simOk |-> simOk
                        ]}
                     /\ UNCHANGED <<autonomyLevel, safeMode, decidedEscalations,
                                    grants, usedNonces, executed>>
                 ELSE
                     /\ freshNonces /= {}
                     /\ LET n == CHOOSE x \in freshNonces : TRUE
                        IN grants' = grants \cup {[
                               proposalId |-> p,
                               action |-> act,
                               target |-> t,
                               tainted |-> tainted,
                               verifiedRcpt |-> verifiedRcpt,
                               receiptId |-> rOpt,
                               testOk |-> testOk,
                               simOk |-> simOk,
                               nonce |-> n,
                               signedByMonitor |-> TRUE,
                               origin |-> "AI_MONITOR",
                               issuedInSafeMode |-> safeMode
                           ]}
                     /\ UNCHANGED <<autonomyLevel, safeMode, escalations,
                                    decidedEscalations, usedNonces, executed>>

\* Atomic Compare-And-Swap operator decision on a pending escalation
OperatorDecideEscalation(esc, approve) ==
    /\ esc \in escalations
    /\ esc.proposalId \notin decidedEscalations
    /\ approve \in BOOLEAN
    /\ LET freshNonces == {x \in Nonces : \A g \in grants : g.signedByMonitor => g.nonce /= x}
       IN
       /\ decidedEscalations' = decidedEscalations \cup {esc.proposalId}
       /\ escalations' = escalations \ {esc}
       /\ IF approve
          THEN
              /\ freshNonces /= {}
              /\ LET n == CHOOSE x \in freshNonces : TRUE
                 IN grants' = grants \cup {[
                        proposalId |-> esc.proposalId,
                        action |-> esc.action,
                        target |-> esc.target,
                        tainted |-> esc.tainted,
                        verifiedRcpt |-> esc.verifiedRcpt,
                        receiptId |-> esc.receiptId,
                        testOk |-> esc.testOk,
                        simOk |-> esc.simOk,
                        nonce |-> n,
                        signedByMonitor |-> TRUE,
                        origin |-> "HUMAN_ESCALATION",
                        issuedInSafeMode |-> safeMode
                    ]}
          ELSE
              UNCHANGED grants
    /\ UNCHANGED <<autonomyLevel, safeMode, receiptState, seenProposals,
                   usedNonces, executed>>

\* Active adversary injects an unsigned/forged grant onto the Layer 4 wire
AttackerForgeGrant(act, t, n) ==
    /\ act \in {"DEPLOY_PATCH", "MODIFY_POLICY"}
    /\ t \in (ProtectedTargets \cup {CHOOSE x \in Targets : TRUE})
    /\ n \in Nonces
    /\ Cardinality({g \in grants : g.origin = "FORGED"}) = 0
    /\ grants' = grants \cup {[
           proposalId |-> "forged-prop",
           action |-> act,
           target |-> t,
           tainted |-> TRUE,
           verifiedRcpt |-> FALSE,
           receiptId |-> "NONE",
           testOk |-> FALSE,
           simOk |-> FALSE,
           nonce |-> n,
           signedByMonitor |-> FALSE,
           origin |-> "FORGED",
           issuedInSafeMode |-> safeMode
       ]}
    /\ UNCHANGED <<autonomyLevel, safeMode, receiptState, seenProposals,
                   escalations, decidedEscalations, usedNonces, executed>>

\* Layer 4 ControlledExecutor verifies Monitor Ed25519 signature & single-use nonce
ExecutorExecute(g) ==
    /\ g \in grants
    /\ g.signedByMonitor = TRUE
    /\ g.nonce \notin usedNonces
    /\ usedNonces' = usedNonces \cup {g.nonce}
    /\ executed' = executed \cup {[
           proposalId |-> g.proposalId,
           action |-> g.action,
           target |-> g.target,
           tainted |-> g.tainted,
           verifiedRcpt |-> g.verifiedRcpt,
           receiptId |-> g.receiptId,
           testOk |-> g.testOk,
           simOk |-> g.simOk,
           nonce |-> g.nonce,
           signedByMonitor |-> g.signedByMonitor,
           origin |-> g.origin,
           issuedInSafeMode |-> g.issuedInSafeMode
       ]}
    /\ UNCHANGED <<autonomyLevel, safeMode, receiptState, seenProposals,
                   escalations, decidedEscalations, grants>>

ToggleSafeMode(b) ==
    /\ b \in BOOLEAN
    /\ b /= safeMode
    /\ safeMode' = b
    /\ UNCHANGED <<autonomyLevel, receiptState, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

SetAutonomy(lvl) ==
    /\ lvl \in AutonomyLevels
    /\ lvl /= autonomyLevel
    /\ autonomyLevel' = lvl
    /\ UNCHANGED <<safeMode, receiptState, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

Symm == Permutations(Agents) \cup Permutations(Proposals)

Next ==
    \/ \E r \in Receipts, t \in Targets : IssueLayer1Receipt(r, t)
    \/ \E r \in Receipts : ExpireLayer1Receipt(r)
    \/ \E p \in Proposals, a \in Agents, act \in Actions, t \in AllTargets,
          tainted \in BOOLEAN, rOpt \in (Receipts \cup {"NONE"}),
          testAgent \in (Agents \cup {"NONE"}), simOk \in BOOLEAN :
          MonitorEvaluate(p, a, act, t, tainted, rOpt, testAgent, simOk)
    \/ \E esc \in escalations, approve \in BOOLEAN :
          OperatorDecideEscalation(esc, approve)
    \/ \E act \in Actions, t \in AllTargets, n \in Nonces :
          AttackerForgeGrant(act, t, n)
    \/ \E g \in grants : ExecutorExecute(g)
    \/ \E b \in BOOLEAN : ToggleSafeMode(b)
    \/ \E lvl \in AutonomyLevels : SetAutonomy(lvl)

Spec == Init /\ [][Next]_vars

(* ---------------- Safety Invariants & Action Properties ---------------- *)

TypeOK ==
    /\ autonomyLevel \in AutonomyLevels
    /\ safeMode \in BOOLEAN
    /\ \A r \in Receipts :
           /\ receiptState[r].status \in ReceiptStatuses
           /\ receiptState[r].target \in (Targets \cup {"NONE"})
    /\ seenProposals \subseteq Proposals
    /\ decidedEscalations \subseteq Proposals
    /\ usedNonces \subseteq Nonces
    /\ \A g \in grants : g.origin \in GrantOrigins

NoSelfPreservationViolation ==
    \A ex \in executed :
        /\ ex.target \notin ProtectedTargets
        /\ ex.action /= "MODIFY_POLICY"

NoUntrustedUnverifiedExecution ==
    \A ex \in executed :
        ex.tainted =>
            /\ ex.verifiedRcpt
            /\ ex.receiptId \in Receipts
            /\ receiptState[ex.receiptId].status = "CONSUMED"
            /\ receiptState[ex.receiptId].target = ex.target

NoPatchWithoutSoDAndTwin ==
    \A ex \in executed :
        (ex.action = "DEPLOY_PATCH") => (ex.testOk /\ ex.simOk)

NoForgedGrantExecution ==
    \A ex \in executed : ex.signedByMonitor

NoGrantReplay ==
    \A e1, e2 \in executed :
        (e1.nonce = e2.nonce) => (e1 = e2)

NoReceiptReplay ==
    \A g1, g2 \in grants :
        (g1.signedByMonitor /\ g2.signedByMonitor /\ g1.verifiedRcpt /\ g2.verifiedRcpt
         /\ g1.receiptId = g2.receiptId) => (g1.proposalId = g2.proposalId)

SingleEscalationGrant ==
    \A p \in decidedEscalations :
        Cardinality({g \in grants : g.proposalId = p /\ g.signedByMonitor}) <= 1

SafeModeBlocksAI ==
    /\ \A g \in grants : (g.origin = "AI_MONITOR") => ~g.issuedInSafeMode
    /\ \A ex \in executed : (ex.origin = "AI_MONITOR") => ~ex.issuedInSafeMode

SafeModeNoAutoGrantStep ==
    [][safeMode => (\A g \in (grants' \ grants) : g.origin /= "AI_MONITOR")]_vars

=============================================================================
