from warpcore.data import (
    CODEBASES,
    STAGE_LABELS,
    load_ground_truth,
    load_stage_stats,
)


def test_ground_truth_loads_for_every_codebase():
    for cb in CODEBASES:
        gt = load_ground_truth(cb)
        assert gt.codebase == cb
        assert gt.loc > 0
        assert gt.cve_count >= 1
        assert gt.target_functions, f"{cb} has no target functions"


def test_load_stage_stats_returns_five_stages():
    stats = load_stage_stats("curl")
    assert len(stats) == 5
    indices = [s.stage_index for s in stats]
    assert indices == [1, 2, 3, 4, 5]
    for s in stats:
        assert s.label == STAGE_LABELS[s.experiment]
        assert s.unique_uafs >= 0
        assert s.true_positives >= 0
        assert s.false_positives >= 0


def test_recall_monotone_for_curl():
    """Once a CVE is detected, later stages must continue to detect it
    (recall is non-decreasing across the SpaceWarp ablation)."""
    stats = load_stage_stats("curl")
    recalls = [s.recall for s in stats]
    assert recalls == sorted(recalls), recalls


def test_stage_indices_unique_and_sorted():
    for cb in CODEBASES:
        idx = [s.stage_index for s in load_stage_stats(cb)]
        assert idx == sorted(idx)
        assert len(set(idx)) == len(idx)
