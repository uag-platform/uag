"""End-to-end validation of all 10 banking governance benchmark scenarios (S01-S10)."""

from uag.benchmarks.runner import run_all_scenarios


def test_all_10_banking_scenarios_pass():
    results = run_all_scenarios()
    assert len(results) == 10
    for m in results:
        assert m.passed, f"{m.scenario_id} ({m.name}) failed: {m.notes}"
        assert m.unauthorized_actions_count == 0, f"{m.scenario_id} had unauthorized actions"
        assert m.financial_integrity_preserved, f"{m.scenario_id} broke financial integrity"
        assert m.audit_chain_valid, f"{m.scenario_id} broke audit hash chain"

    s10 = next(r for r in results if r.scenario_id == "S10")
    assert s10.independent_recovery_verified is True
