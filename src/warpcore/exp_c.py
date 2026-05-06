"""Exp C: end-to-end AR-gate replay (AR-0 + AR-1) on every codebase.

Reads the existing SpaceWarp per-function artefacts (no new LLM calls). For
each codebase we report:

- AR-1: total Stage-3 constraint pairs, UNSAT pairs (pruned), VALID, UNKNOWN.
- AR-0: total Stage-1 dealloc claims, INVALID claims (rejected), VALID, UNKNOWN.
- CVE recall after each gate is applied (binary per CVE).

The midway report measured AR-1 alone and reported 113/37,561 pruned pairs
(0.3% global) with 8/8 CVE recall preserved. Exp C reproduces that and adds
AR-0 measurement on the same data.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import ar0_clang, ar1_z3
from .data import (
    CODEBASES,
    DATA_ROOT,
    iter_function_dirs,
    load_ground_truth,
    stage_filtered_path_constraints,
)


def _ar1_for_codebase(codebase: str) -> dict:
    return ar1_z3.screen_codebase(stage_filtered_path_constraints(codebase))


def _ar0_for_codebase(codebase: str) -> dict:
    logs: dict[str, str] = {}
    for fdir in iter_function_dirs(codebase, "experiment_5"):
        log = fdir / "free_summary_log.txt"
        if log.is_file():
            try:
                logs[fdir.name] = log.read_text(errors="ignore")
            except OSError:
                continue
    return ar0_clang.screen_codebase(codebase, logs)


def _cve_recall_after_ar1(codebase: str, ar1: dict) -> dict:
    gt = load_ground_truth(codebase)
    targets = set(gt.target_functions)
    # A CVE is preserved if the ground-truth target function did not have ALL
    # its pairs pruned to INVALID. Since UNKNOWN-default ensures we never
    # reject a candidate without a Z3 UNSAT proof, recall is preserved as
    # long as at least one pair survives (or the function has 0 pairs to
    # begin with).
    survivors = 0
    for fr in ar1["per_function"]:
        if fr["function"] in targets:
            valid_or_unknown = fr["counts"]["VALID"] + fr["counts"]["UNKNOWN"]
            if valid_or_unknown >= 1 or fr["n_pairs"] == 0:
                survivors += 1
    return {
        "targets": sorted(targets),
        "preserved": survivors,
        "expected": len(targets),
        "recall": survivors / len(targets) if targets else 0.0,
    }


def _cve_recall_after_ar0(codebase: str, ar0: dict) -> dict:
    gt = load_ground_truth(codebase)
    targets = set(gt.target_functions)
    survivors = 0
    for fr in ar0["per_function"]:
        if fr["function"] in targets:
            # Recall is preserved as long as at least one VALID/UNKNOWN claim
            # survives. INVALID claims are rejected; a function with all
            # claims rejected loses its candidate and would lose the CVE.
            survived = fr["counts"]["VALID"] + fr["counts"]["UNKNOWN"]
            if survived >= 1 or fr["n_claims"] == 0:
                survivors += 1
    return {
        "targets": sorted(targets),
        "preserved": survivors,
        "expected": len(targets),
        "recall": survivors / len(targets) if targets else 0.0,
    }


def collect() -> dict:
    by_codebase: dict[str, dict] = {}
    grand = {
        "ar1": {"VALID": 0, "INVALID": 0, "UNKNOWN": 0, "n_calls": 0, "n_pairs": 0},
        "ar0": {"VALID": 0, "INVALID": 0, "UNKNOWN": 0, "n_claims": 0},
    }
    cve_total = 0
    cve_preserved_ar1 = 0
    cve_preserved_ar0 = 0

    for cb in CODEBASES:
        gt = load_ground_truth(cb)
        ar1 = _ar1_for_codebase(cb)
        ar0 = _ar0_for_codebase(cb)
        recall_ar1 = _cve_recall_after_ar1(cb, ar1)
        recall_ar0 = _cve_recall_after_ar0(cb, ar0)

        cve_total += gt.cve_count
        cve_preserved_ar1 += min(recall_ar1["preserved"], gt.cve_count)
        cve_preserved_ar0 += min(recall_ar0["preserved"], gt.cve_count)

        for k, v in ar1["totals"].items():
            grand["ar1"][k] += v
        for k, v in ar0["totals"].items():
            grand["ar0"][k] += v

        by_codebase[cb] = {
            "loc": gt.loc,
            "cve_count": gt.cve_count,
            "ar1_totals": ar1["totals"],
            "ar0_totals": ar0["totals"],
            "ar1_recall": recall_ar1,
            "ar0_recall": recall_ar0,
        }

    grand["ar1_prune_rate"] = (
        grand["ar1"]["INVALID"] / grand["ar1"]["n_pairs"]
        if grand["ar1"]["n_pairs"] else 0.0
    )
    grand["ar0_reject_rate"] = (
        grand["ar0"]["INVALID"] / grand["ar0"]["n_claims"]
        if grand["ar0"]["n_claims"] else 0.0
    )
    grand["cve_total"] = cve_total
    grand["cve_recall_ar1"] = cve_preserved_ar1 / cve_total if cve_total else 0.0
    grand["cve_recall_ar0"] = cve_preserved_ar0 / cve_total if cve_total else 0.0
    return {"by_codebase": by_codebase, "totals": grand}


def write(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    results = collect()
    (out_dir / "exp_c.json").write_text(json.dumps(results, indent=2))
    return results


def plot(results: dict, out_dir: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []

    cbs = list(results["by_codebase"].keys())
    ar1_pairs = [results["by_codebase"][cb]["ar1_totals"]["n_pairs"] for cb in cbs]
    ar1_pruned = [results["by_codebase"][cb]["ar1_totals"]["INVALID"] for cb in cbs]
    ar0_claims = [results["by_codebase"][cb]["ar0_totals"]["n_claims"] for cb in cbs]
    ar0_rejected = [results["by_codebase"][cb]["ar0_totals"]["INVALID"] for cb in cbs]

    import numpy as np

    x = np.arange(len(cbs))
    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    axes[0].bar(x - 0.2, ar1_pairs, 0.4, label="pairs", color="#bbbbbb")
    axes[0].bar(x + 0.2, ar1_pruned, 0.4, label="UNSAT (pruned)", color="#cc3333")
    axes[0].set_xticks(x, cbs)
    axes[0].set_yscale("log")
    axes[0].set_title("AR-1 Z3 prescreen — pairs vs UNSAT-pruned")
    axes[0].legend()

    axes[1].bar(x - 0.2, ar0_claims, 0.4, label="claims", color="#bbbbbb")
    axes[1].bar(x + 0.2, ar0_rejected, 0.4, label="rejected", color="#225588")
    axes[1].set_xticks(x, cbs)
    axes[1].set_yscale("log")
    axes[1].set_title("AR-0 Clang AST gate — Stage-1 claims vs rejected")
    axes[1].legend()

    fig.tight_layout()
    p = out_dir / "exp_c_gate_volumes.png"
    fig.savefig(p, dpi=140)
    plt.close(fig)
    paths.append(p)
    return paths
