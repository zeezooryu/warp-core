"""Exp A: stage-by-stage TP/FP attribution across the SpaceWarp pipeline.

For each codebase and each pipeline stage k (experiment_1..experiment_5), we
compute (TP_k, FP_k, unique_k, FP/KLOC_k). The output is a single JSON document
plus per-codebase line plots showing how false positives accumulate as more
ML stages are stacked on top of the baseline.

The Clarabelle Fig-1 prediction is that stacking imperfect ML stages
multiplicatively erodes accuracy. Exp A is the empirical curve we will compare
against that prediction in Exp B.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .data import CODEBASES, load_ground_truth, load_stage_stats


def collect() -> dict:
    by_codebase: dict[str, dict] = {}
    aggregate = {
        "experiment_1": {"tp": 0, "fp": 0, "unique": 0},
        "experiment_2": {"tp": 0, "fp": 0, "unique": 0},
        "experiment_3": {"tp": 0, "fp": 0, "unique": 0},
        "experiment_4": {"tp": 0, "fp": 0, "unique": 0},
        "experiment_5": {"tp": 0, "fp": 0, "unique": 0},
    }
    total_loc = 0
    total_cves = 0
    for cb in CODEBASES:
        gt = load_ground_truth(cb)
        total_loc += gt.loc
        total_cves += gt.cve_count
        rows = []
        for s in load_stage_stats(cb):
            row = asdict(s)
            row["stage_index"] = s.stage_index
            row["fp_per_kloc"] = 1000.0 * s.false_positives / gt.loc
            rows.append(row)
            agg = aggregate[s.experiment]
            agg["tp"] += s.true_positives
            agg["fp"] += s.false_positives
            agg["unique"] += s.unique_uafs
        by_codebase[cb] = {
            "loc": gt.loc,
            "cve_count": gt.cve_count,
            "stages": rows,
        }
    # Aggregate: recall against total CVEs, FP/KLOC against total LOC.
    summary = []
    for exp in sorted(aggregate.keys()):
        a = aggregate[exp]
        precision = a["tp"] / a["unique"] if a["unique"] else 0.0
        recall = a["tp"] / total_cves if total_cves else 0.0
        f1 = (
            (2 * precision * recall / (precision + recall))
            if (precision + recall)
            else 0.0
        )
        summary.append(
            {
                "experiment": exp,
                "tp": a["tp"],
                "fp": a["fp"],
                "unique": a["unique"],
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fp_per_kloc": 1000.0 * a["fp"] / total_loc,
            }
        )
    return {
        "by_codebase": by_codebase,
        "aggregate": {
            "total_loc": total_loc,
            "total_cves": total_cves,
            "stages": summary,
        },
    }


def plot(results: dict, out_dir: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []

    # 1) FP/KLOC and recall overlaid by stage (aggregate).
    agg = results["aggregate"]["stages"]
    xs = [int(r["experiment"].split("_")[1]) for r in agg]
    fp_kloc = [r["fp_per_kloc"] for r in agg]
    recalls = [r["recall"] for r in agg]
    fig, ax1 = plt.subplots(figsize=(7, 4.2))
    color1 = "#cc3333"
    color2 = "#2255aa"
    ax1.plot(xs, fp_kloc, marker="o", color=color1, label="FP / KLOC")
    ax1.set_xlabel("Pipeline stage k (experiments 1..5)")
    ax1.set_ylabel("False positives per KLOC", color=color1)
    ax1.tick_params(axis="y", labelcolor=color1)
    ax2 = ax1.twinx()
    ax2.plot(xs, recalls, marker="s", color=color2, label="CVE recall")
    ax2.set_ylim(0.0, 1.05)
    ax2.set_ylabel("CVE recall", color=color2)
    ax2.tick_params(axis="y", labelcolor=color2)
    ax1.set_title("Exp A — error propagation across SpaceWarp stages (5 codebases, 700K+ LOC)")
    ax1.set_xticks(xs)
    fig.tight_layout()
    p = out_dir / "exp_a_aggregate.png"
    fig.savefig(p, dpi=140)
    plt.close(fig)
    paths.append(p)

    # 2) Per-codebase FP/KLOC stage curves.
    fig, ax = plt.subplots(figsize=(7, 4.2))
    for cb, block in results["by_codebase"].items():
        xs = [s["stage_index"] for s in block["stages"]]
        ys = [s["fp_per_kloc"] for s in block["stages"]]
        ax.plot(xs, ys, marker="o", label=cb)
    ax.set_xlabel("Pipeline stage k")
    ax.set_ylabel("FP / KLOC")
    ax.set_xticks(sorted({s["stage_index"] for b in results["by_codebase"].values() for s in b["stages"]}))
    ax.set_title("Exp A — per-codebase false-positive rate vs stage")
    ax.legend()
    fig.tight_layout()
    p = out_dir / "exp_a_per_codebase.png"
    fig.savefig(p, dpi=140)
    plt.close(fig)
    paths.append(p)
    return paths


def write(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    results = collect()
    (out_dir / "exp_a.json").write_text(json.dumps(results, indent=2))
    return results
