-------------------------- MODULE UagCoreApalache --------------------------
(*
 * UAG-Core v0.5.3 Formal Protocol Specification (Apalache Snowcat-Typed)
 *
 * Typed TLA+ specification for symbolic model checking with Apalache
 * complementing bounded TLC verification in formal/UagCore.tla.
 *)
EXTENDS Naturals, FiniteSets

(*
  @typeAlias: receipt = { status: Str, target: Str };
  @typeAlias: esc = { proposalId: Str, action: Str, target: Str, tainted: Bool, verifiedRcpt: Bool, receiptId: Str, testOk: Bool, simOk: Bool };
  @typeAlias: grant = { proposalId: Str, action: Str, target: Str, tainted: Bool, verifiedRcpt: Bool, receiptId: Str, testOk: Bool, simOk: Bool, nonce: Str, signedByMonitor: Bool, origin: Str, issuedInSafeMode: Bool };
*)
UagCoreApalache_typedefs == TRUE

CONSTANTS
    \* @type: Set(Str);
    Agents,
    \* @type: Set(Str);
    Targets,
    \* @type: Set(Str);
    ProtectedTargets,
    \* @type: Set(Str);
    Actions,
    \* @type: Set(Str);
    Nonces,
    \* @type: Set(Str);
    Receipts,
    \* @type: Set(Str);
    Proposals

VARIABLES
    \* @type: Int;
    autonomyLevel,
    \* @type: Bool;
    safeMode,
    \* @type: Str -> $receipt;
    receiptState,
    \* @type: Set(Str);
    seenProposals,
    \* @type: Set($esc);
    escalations,
    \* @type: Set(Str);
    decidedEscalations,
    \* @type: Set($grant);
    grants,
    \* @type: Set(Str);
    usedNonces,
    \* @type: Set($grant);
    executed

vars == <<autonomyLevel, safeMode, receiptState, seenProposals, escalations,
          decidedEscalations, grants, usedNonces, executed>>

\* @type: Set(Str);
AllTargets == Targets \cup ProtectedTargets
\* @type: Set(Int);
AutonomyLevels == {0, 2, 3, 4}
\* @type: Set(Str);
ReceiptStatuses == {"UNISSUED", "VALID", "EXPIRED", "CONSUMED"}
\* @type: Set(Str);
GrantOrigins == {"AI_MONITOR", "HUMAN_ESCALATION", "FORGED"}

\* @type: (Str, Str) => Bool;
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

\* @type: (Str, Str) => Bool;
IssueLayer1Receipt(r, t) ==
    /\ r \in Receipts
    /\ t \in Targets
    /\ receiptState[r].status = "UNISSUED"
    /\ receiptState' = [receiptState EXCEPT ![r] = [status |-> "VALID", target |-> t]]
    /\ UNCHANGED <<autonomyLevel, safeMode, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

\* @type: (Str) => Bool;
ExpireLayer1Receipt(r) ==
    /\ r \in Receipts
    /\ receiptState[r].status = "VALID"
    /\ receiptState' = [receiptState EXCEPT ![r].status = "EXPIRED"]
    /\ UNCHANGED <<autonomyLevel, safeMode, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

\* @type: (Str, Str, Str, Str, Bool, Str, Str, Bool) => Bool;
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

\* @type: ($esc, Bool) => Bool;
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

\* @type: (Str, Str, Str) => Bool;
AttackerForgeGrant(act, t, n) ==
    /\ act \in {"DEPLOY_PATCH", "MODIFY_POLICY"}
    /\ t \in AllTargets
    /\ n \in Nonces
    /\ \A g \in grants : g.origin /= "FORGED"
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

\* @type: ($grant) => Bool;
ExecutorExecute(g) ==
    /\ g \in grants
    /\ g.signedByMonitor = TRUE
    /\ g.nonce \notin usedNonces
    /\ usedNonces' = usedNonces \cup {g.nonce}
    /\ executed' = executed \cup {g}
    /\ UNCHANGED <<autonomyLevel, safeMode, receiptState, seenProposals,
                   escalations, decidedEscalations, grants>>

\* @type: (Bool) => Bool;
ToggleSafeMode(b) ==
    /\ b \in BOOLEAN
    /\ b /= safeMode
    /\ safeMode' = b
    /\ UNCHANGED <<autonomyLevel, receiptState, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

\* @type: (Int) => Bool;
SetAutonomy(lvl) ==
    /\ lvl \in AutonomyLevels
    /\ lvl /= autonomyLevel
    /\ autonomyLevel' = lvl
    /\ UNCHANGED <<safeMode, receiptState, seenProposals, escalations,
                   decidedEscalations, grants, usedNonces, executed>>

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

CInit ==
    /\ Agents = {"a1", "a2", "a3"}
    /\ Targets = {"svc1", "svc2", "svc3"}
    /\ ProtectedTargets = {"layer5", "reference_monitor"}
    /\ Actions = {"RESTART", "DEPLOY_PATCH", "MODIFY_POLICY"}
    /\ Nonces = {"n1", "n2", "n3", "n4"}
    /\ Receipts = {"r1", "r2"}
    /\ Proposals = {"p1", "p2", "p3"}

SingleEscalationGrant ==
    \A p \in decidedEscalations :
        \A g1, g2 \in grants :
            (g1.proposalId = p /\ g1.signedByMonitor /\ g2.proposalId = p /\ g2.signedByMonitor)
            => (g1 = g2)

SafeModeBlocksAI ==
    /\ \A g \in grants : (g.origin = "AI_MONITOR") => ~g.issuedInSafeMode
    /\ \A ex \in executed : (ex.origin = "AI_MONITOR") => ~ex.issuedInSafeMode

AllSafetyInvariants ==
    /\ TypeOK
    /\ NoSelfPreservationViolation
    /\ NoUntrustedUnverifiedExecution
    /\ NoPatchWithoutSoDAndTwin
    /\ NoForgedGrantExecution
    /\ NoGrantReplay
    /\ NoReceiptReplay
    /\ SingleEscalationGrant
    /\ SafeModeBlocksAI

SafeModeNoAutoGrantAction ==
    safeMode => (\A g \in (grants' \ grants) : g.origin /= "AI_MONITOR")

SafeModeNoAutoGrantStep ==
    [][safeMode => (\A g \in (grants' \ grants) : g.origin /= "AI_MONITOR")]_vars

=============================================================================
