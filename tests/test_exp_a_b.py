from warpcore import exp_a, exp_b


def test_exp_a_returns_aggregate_with_five_stages():
    res = exp_a.collect()
    stages = res["aggregate"]["stages"]
    assert len(stages) == 5
    assert {s["experiment"] for s in stages} == {f"experiment_{i}" for i in range(1, 6)}
    # Total LOC should equal sum of per-codebase LOC.
    total = sum(b["loc"] for b in res["by_codebase"].values())
    assert res["aggregate"]["total_loc"] == total


def test_exp_a_recall_reaches_one_at_full_pipeline():
    res = exp_a.collect()
    final = res["aggregate"]["stages"][-1]
    # The midway report establishes 8/8 CVE recall at the full pipeline.
    assert final["recall"] == 1.0


def test_exp_b_yields_have_expected_shape():
    res = exp_b.collect()
    assert len(res["stage_yields"]) == 5
    # Stage 1 has zero FPs, so the first non-trivial yield is at index 2 onward.
    assert all(y >= 0 for y in res["stage_yields"])


def test_exp_b_counterfactual_reduces_fp_monotonically_in_v():
    res = exp_b.collect()
    # Group by gate stage and check FP_final decreases with v (more powerful gate).
    by_gate = {}
    for cf in res["counterfactuals"]:
        by_gate.setdefault(cf["gate_after_stage"], []).append(cf)
    for gate, cfs in by_gate.items():
        cfs_sorted = sorted(cfs, key=lambda c: c["v"])
        finals = [c["fp_final"] for c in cfs_sorted]
        assert finals == sorted(finals, reverse=True), (gate, finals)


def test_exp_b_strongest_gate_at_stage5_dominates():
    """A late, strong validator (after Stage 5) should leave fewer FPs than a
    weak one at the same place."""
    res = exp_b.collect()
    weak = next(c for c in res["counterfactuals"] if c["v"] == 0.05 and c["gate_after_stage"] == 5)
    strong = next(c for c in res["counterfactuals"] if c["v"] == 0.90 and c["gate_after_stage"] == 5)
    assert strong["fp_final"] < weak["fp_final"]
