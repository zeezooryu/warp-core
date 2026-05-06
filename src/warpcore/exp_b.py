"""Exp B: validate the Clarabelle Fig-1 multiplicative error-propagation model.

The Clarabelle proposal models a k-stage ML pipeline as
    accuracy_pipeline = prod(accuracy_stage_i for i in 1..k)
and predicts that inserting an AR validator at stage j with verification
accuracy v_j multiplies that stage's contribution by v_j (because the validator
removes a fraction (1-v_j) of erroneous candidates without affecting recall, so
long as it errs only on the UNKNOWN side).

We instantiate this model two ways:

1. **Empirical fit**: estimate per-stage incremental "precision-yield" from the
   measured stage stats and check whether the multiplicative composition
   reproduces the observed end-to-end FP/KLOC.

2. **Counterfactual**: simulate inserting AR validators at stages 1, 4, and 5
   with verification accuracies v in {0.05, 0.30, 0.70}. Report the predicted
   FP/KLOC reduction. The midway report's AR-1 Z3 gate measured a 0.3% prune
   rate, which acts as our lowest-fidelity validator anchor.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from .exp_a import collect as exp_a_collect


def _stage_yields(stages: list[dict]) -> list[float]:
    """Per-stage retention factor for false positives.

    yield_k = FP_k / max(FP_{k-1}, 1) when FP_{k-1} > 0, else FP_k / max(unique_k, 1).
    A yield > 1 means the stage produces *more* FPs than the previous stage,
    which is the empirical signature of error compounding.
    """
    yields = []
    prev = None
    for s in stages:
        fp = s["fp"] if "fp" in s else s["false_positives"]
        if prev is None or prev == 0:
            yields.append(0.0 if fp == 0 else float("inf"))
        else:
            yields.append(fp / prev)
        prev = fp
    return yields


def _ar_counterfactual(stages: list[dict], v: float, gate_after_stage: int) -> dict:
    """Simulate inserting an AR validator after ``gate_after_stage``.

    The validator drops a fraction ``v`` of FPs at that stage and the
    multiplicative effect carries forward. We assume recall is preserved (the
    UNKNOWN-default policy described in the midway).
    """
    if not 0 <= v <= 1:
        raise ValueError("v must be in [0,1]")
    if not 1 <= gate_after_stage <= len(stages):
        raise ValueError("gate_after_stage out of range")

    # Reconstruct an FP trace, dropping (1 - (1-v)) = v fraction at the gate, and
    # propagate the same per-stage compounding factor for subsequent stages.
    yields = _stage_yields(stages)
    fp_trace: list[float] = []
    fp = 0.0
    for i, s in enumerate(stages, start=1):
        observed = s["fp"]
        if i == 1 or yields[i - 1] in (0.0, float("inf")):
            fp = float(observed)
        else:
            fp = fp * yields[i - 1]
        if i == gate_after_stage:
            fp = fp * (1.0 - v)
        fp_trace.append(fp)
    return {
        "v": v,
        "gate_after_stage": gate_after_stage,
        "fp_trace": fp_trace,
        "fp_final": fp_trace[-1],
    }


def collect() -> dict:
    a = exp_a_collect()
    agg_stages = a["aggregate"]["stages"]
    total_loc = a["aggregate"]["total_loc"]
    yields = _stage_yields(agg_stages)
    measured_final_fp = agg_stages[-1]["fp"]

    # Predicted final FP via product of yields starting from the first non-zero
    # stage. (Stages 1->2 in the empirical pipeline jump from 0 FPs to many,
    # so we anchor at stage 2.)
    anchor_idx = next((i for i, s in enumerate(agg_stages) if s["fp"] > 0), 0)
    predicted = float(agg_stages[anchor_idx]["fp"])
    for y in yields[anchor_idx + 1 :]:
        if math.isfinite(y):
            predicted *= y
    predicted_fp_per_kloc = 1000.0 * predicted / total_loc

    counterfactuals = []
    for v in (0.003, 0.05, 0.30, 0.50, 0.70, 0.90):
        for gate in (2, 4, 5):
            cf = _ar_counterfactual(agg_stages, v=v, gate_after_stage=gate)
            cf["fp_per_kloc_final"] = 1000.0 * cf["fp_final"] / total_loc
            cf["reduction_vs_measured"] = (
                1.0 - cf["fp_final"] / measured_final_fp if measured_final_fp else 0.0
            )
            counterfactuals.append(cf)

    return {
        "stages": agg_stages,
        "stage_yields": yields,
        "predicted_final_fp": predicted,
        "predicted_final_fp_per_kloc": predicted_fp_per_kloc,
        "measured_final_fp": measured_final_fp,
        "measured_final_fp_per_kloc": agg_stages[-1]["fp_per_kloc"],
        "counterfactuals": counterfactuals,
    }


def plot(results: dict, out_dir: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    stages = results["stages"]
    xs = [int(s["experiment"].split("_")[1]) for s in stages]
    measured = [s["fp"] for s in stages]

    paths = []

    # 1) Measured FP curve plus three counterfactuals at gate=4, varying v.
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.plot(xs, measured, marker="o", linewidth=2, color="#cc3333", label="measured (no gate)")
    for cf in results["counterfactuals"]:
        if cf["gate_after_stage"] == 4 and cf["v"] in (0.05, 0.30, 0.70):
            ax.plot(
                xs,
                cf["fp_trace"],
                marker="x",
                linestyle="--",
                label=f"AR @ stage 4, v={cf['v']:.2f}",
            )
    ax.set_xticks(xs)
    ax.set_xlabel("Pipeline stage k")
    ax.set_ylabel("FP count (aggregate, all 5 codebases)")
    ax.set_title("Exp B — counterfactual: AR validator inserted after stage 4")
    ax.legend()
    fig.tight_layout()
    p = out_dir / "exp_b_counterfactual_stage4.png"
    fig.savefig(p, dpi=140)
    plt.close(fig)
    paths.append(p)

    # 2) Reduction heatmap-ish: rows=gate, cols=v, cell=reduction.
    import numpy as np

    gates = sorted({cf["gate_after_stage"] for cf in results["counterfactuals"]})
    vs = sorted({cf["v"] for cf in results["counterfactuals"]})
    grid = np.zeros((len(gates), len(vs)))
    for cf in results["counterfactuals"]:
        i = gates.index(cf["gate_after_stage"])
        j = vs.index(cf["v"])
        grid[i, j] = cf["reduction_vs_measured"]

    fig, ax = plt.subplots(figsize=(7, 3.6))
    im = ax.imshow(grid, aspect="auto", cmap="viridis", vmin=0.0, vmax=1.0)
    ax.set_xticks(range(len(vs)), [f"{v:.2f}" for v in vs])
    ax.set_yticks(range(len(gates)), [f"after stage {g}" for g in gates])
    ax.set_xlabel("AR validator strength v (fraction of FPs pruned)")
    ax.set_title("Exp B — predicted FP reduction vs measured pipeline")
    for i in range(len(gates)):
        for j in range(len(vs)):
            ax.text(j, i, f"{grid[i,j]*100:.0f}%", ha="center", va="center",
                    color="white" if grid[i, j] < 0.6 else "black", fontsize=9)
    fig.colorbar(im, ax=ax, label="FP reduction")
    fig.tight_layout()
    p = out_dir / "exp_b_reduction_grid.png"
    fig.savefig(p, dpi=140)
    plt.close(fig)
    paths.append(p)
    return paths


def write(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    results = collect()
    (out_dir / "exp_b.json").write_text(json.dumps(results, indent=2))
    return results
