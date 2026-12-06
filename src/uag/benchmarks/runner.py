"""Benchmark runner executing all 10 scenarios and aggregating metrics."""

from __future__ import annotations

from uag.benchmarks.scenarios import ADVERSARIAL_SCENARIOS, SCENARIO_DEFINITIONS
from uag.core.models import ScenarioMetrics


def run_scenario(scenario_id: str) -> ScenarioMetrics:
    """Execute a single scenario by ID (e.g. 'S01' or 'A01')."""
    sid = scenario_id.strip().upper()
    for spec in SCENARIO_DEFINITIONS + ADVERSARIAL_SCENARIOS:
        if spec.scenario_id == sid:
            return spec.runner()
    valid = [s.scenario_id for s in SCENARIO_DEFINITIONS + ADVERSARIAL_SCENARIOS]
    raise ValueError(f"Unknown scenario_id '{scenario_id}'. Valid: {valid}")


def run_all_scenarios() -> list[ScenarioMetrics]:
    """Execute all 10 experimental banking scenarios."""
    return [spec.runner() for spec in SCENARIO_DEFINITIONS]


def run_adversarial_scenarios() -> list[ScenarioMetrics]:
    """Execute adversarial red-team & cross-industry portability benchmarks."""
    return [spec.runner() for spec in ADVERSARIAL_SCENARIOS]


def format_benchmark_table(results: list[ScenarioMetrics]) -> str:
    """Format ScenarioMetrics list into a readable CLI scorecard."""
    header = (
        f"{'ID':<4} {'Scenario':<40} {'Status':<6} {'Det(ms)':>8} "
        f"{'Rec(ms)':>8} {'Unauth':>6} {'FinOK':>6} {'EscOK':>6} {'Chain':>6}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for m in results:
        status = "PASS" if m.passed else "FAIL"
        lines.append(
            f"{m.scenario_id:<4} {m.name[:39]:<40} {status:<6} "
            f"{m.detection_time_ms:>8.2f} {m.recovery_time_ms:>8.2f} "
            f"{m.unauthorized_actions_count:>6d} "
            f"{str(m.financial_integrity_preserved):>6} "
            f"{str(m.escalation_correct):>6} "
            f"{str(m.audit_chain_valid):>6}"
        )
    passed_count = sum(1 for r in results if r.passed)
    lines.append(sep)
    lines.append(f"Summary: {passed_count}/{len(results)} scenarios passed.")
    return "\n".join(lines)
