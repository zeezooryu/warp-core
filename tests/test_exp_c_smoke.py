"""Light smoke test for Exp C — runs the AR-1 Z3 gate on libzip (smallest
codebase, so it finishes in seconds) and validates the schema of the result."""

from warpcore import exp_c
from warpcore.data import stage_filtered_path_constraints
from warpcore.ar1_z3 import screen_codebase


def test_ar1_screen_libzip_smoke():
    res = screen_codebase(stage_filtered_path_constraints("libzip"))
    assert res["totals"]["n_pairs"] >= 0
    counts = res["totals"]
    # Sum of per-pair verdicts must equal n_pairs.
    assert counts["VALID"] + counts["INVALID"] + counts["UNKNOWN"] == counts["n_pairs"]


def test_exp_c_recall_helper_handles_empty():
    # Synthetic ar1 result with no targets in any function — recall should
    # collapse to 0 (no surviving targets).
    fake = {"per_function": []}
    res = exp_c._cve_recall_after_ar1("libzip", fake)
    assert res["preserved"] == 0
    assert res["expected"] >= 1
