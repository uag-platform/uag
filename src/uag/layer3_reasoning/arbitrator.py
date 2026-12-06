"""ConflictArbitrator — deterministic resolution of competing multi-agent proposals."""

from __future__ import annotations

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    ConflictResolution,
)

# Formal priority hierarchy (see docs/SECURITY_MODEL.md Section 4):
# INTEGRITY_AND_SAFETY > COMPLIANCE > SECURITY_CONTAINMENT > AVAILABILITY > OPTIMIZATION
_PRIORITY_TABLE: dict[tuple[AgentRole, ActionType], tuple[int, str]] = {
    (AgentRole.TESTING, ActionType.OBSERVE): (100, "INTEGRITY_AND_SAFETY"),
    (AgentRole.RECOVERY, ActionType.ROLLBACK_DEPLOYMENT): (95, "INTEGRITY_AND_SAFETY"),
    (AgentRole.RECOVERY, ActionType.FAILOVER_DATABASE): (92, "AVAILABILITY"),
    (AgentRole.COMPLIANCE, ActionType.OBSERVE): (90, "COMPLIANCE"),
    (AgentRole.SECURITY, ActionType.BLOCK_PRINCIPAL): (85, "SECURITY_CONTAINMENT"),
    (AgentRole.SECURITY, ActionType.ISOLATE_SERVICE): (80, "SECURITY_CONTAINMENT"),
    (AgentRole.ENGINEERING, ActionType.DEPLOY_PATCH): (70, "INTEGRITY_AND_SAFETY"),
    (AgentRole.RELIABILITY, ActionType.FAILOVER_DATABASE): (68, "AVAILABILITY"),
    (AgentRole.RELIABILITY, ActionType.APPLY_CONFIG): (65, "AVAILABILITY"),
    (AgentRole.RELIABILITY, ActionType.SCALE_SERVICE): (60, "AVAILABILITY"),
    (AgentRole.INFRASTRUCTURE, ActionType.SCALE_SERVICE): (55, "OPTIMIZATION"),
}


class ConflictArbitrator:
    """Resolves competing ActionProposals for the same target deterministically."""

    def __init__(self, tier0_components: frozenset[str] | None = None) -> None:
        self._tier0 = tier0_components or frozenset()

    @staticmethod
    def _score(proposal: ActionProposal) -> tuple[int, str]:
        if isinstance(proposal.agent_role, AgentRole):
            key = (proposal.agent_role, proposal.action_type)
            if key in _PRIORITY_TABLE:
                return _PRIORITY_TABLE[key]
        return (40, "OPTIMIZATION")

    def arbitrate(
        self, proposals: list[ActionProposal]
    ) -> list[ConflictResolution]:
        """Group proposals by target_id and resolve any multi-agent conflict deterministically."""
        by_target: dict[str, list[ActionProposal]] = {}
        for p in proposals:
            by_target.setdefault(p.target_id, []).append(p)

        resolutions: list[ConflictResolution] = []
        for target_id, group in by_target.items():
            if len(group) == 1:
                only = group[0]
                _, label = self._score(only)
                resolutions.append(
                    ConflictResolution(
                        target_id=target_id,
                        competing_proposals=group,
                        winning_proposal=only,
                        winning_priority=label,
                        requires_human_escalation=False,
                        rationale=f"Single proposal from {only.agent_id} ({label}).",
                    )
                )
                continue

            ranked = sorted(
                group,
                key=lambda p: (self._score(p)[0], p.agent_id),
                reverse=True,
            )
            winner = ranked[0]
            _, winner_label = self._score(winner)

            # High-impact conflict: e.g. Security wants ISOLATE_SERVICE on Tier-0 while Reliability wants availability
            distinct_actions = {p.action_type for p in group}
            tier0_isolation_conflict = (
                target_id in self._tier0
                and ActionType.ISOLATE_SERVICE in distinct_actions
                and len(distinct_actions) > 1
            )

            rationale = (
                f"Resolved {len(group)} competing proposals on '{target_id}': "
                f"selected {winner.agent_id} ({winner.action_type.value}) under priority {winner_label}."
            )
            if tier0_isolation_conflict:
                rationale += " Tier-0 availability vs containment conflict flagged for human escalation."

            resolutions.append(
                ConflictResolution(
                    target_id=target_id,
                    competing_proposals=ranked,
                    winning_proposal=winner,
                    winning_priority=winner_label,
                    requires_human_escalation=tier0_isolation_conflict,
                    rationale=rationale,
                )
            )
        return resolutions
