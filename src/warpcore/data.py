"""Load SpaceWarp pipeline outputs and ground truth.

Reads:
- ``data/ground_truth_config.json`` for per-codebase CVE truth and LOC.
- ``data/analysis_results/ablation_study_detailed_data.json`` for per-stage stats.
- ``data/output/<codebase>_all/experiment_<i>/<func>/`` for per-function artefacts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_ROOT = REPO_ROOT / "data"

CODEBASES = ("curl", "libgd", "libpng", "libzip", "gm")

STAGE_LABELS = {
    "experiment_1": "Baseline",
    "experiment_2": "+ Free Summary",
    "experiment_3": "+ Path Constraints",
    "experiment_4": "+ Satisfiability",
    "experiment_5": "Full Pipeline",
}


@dataclass(frozen=True)
class StageStats:
    """One pipeline stage measured against ground truth on one codebase."""

    codebase: str
    experiment: str
    label: str
    functions_analyzed: int
    unique_uafs: int
    true_positives: int
    false_positives: int
    precision: float
    recall: float
    f1: float

    @property
    def stage_index(self) -> int:
        return int(self.experiment.rsplit("_", 1)[1])


@dataclass(frozen=True)
class GroundTruth:
    codebase: str
    loc: int
    cve_count: int
    cve_ids: tuple[str, ...]
    target_functions: tuple[str, ...]


def load_ground_truth(codebase: str) -> GroundTruth:
    cfg = json.loads((DATA_ROOT / "ground_truth_config.json").read_text())
    loc_map = cfg["default_loc"]
    entry = cfg["codebases"][codebase]
    cves = entry["cves"]
    cve_ids = tuple(c["cve"] for c in cves)
    funcs: list[str] = []
    for c in cves:
        funcs.extend(c.get("functions", []))
        for extra in c.get("additional_locations", []):
            f = extra.get("function")
            if f:
                funcs.append(f)
    return GroundTruth(
        codebase=codebase,
        loc=loc_map[codebase],
        cve_count=entry["count"],
        cve_ids=cve_ids,
        target_functions=tuple(sorted(set(funcs))),
    )


def _detailed_data() -> dict:
    p = DATA_ROOT / "analysis_results" / "ablation_study_detailed_data.json"
    return json.loads(p.read_text())


def load_stage_stats(codebase: str) -> list[StageStats]:
    """Return per-experiment stats from the precomputed ablation study.

    The ``f1_metrics.false_positives`` field counts raw detections (including
    duplicates per function), which inflates the FP curve. We re-derive unique
    counts from ``stats.total_uafs`` (unique signatures, matching the ablation
    text report) and reconstruct TP/FP using the stage's recall on ground truth.
    """
    data = _detailed_data()["codebase_results"][codebase]["experiment_results"]
    out: list[StageStats] = []
    for exp in sorted(data.keys()):
        block = data[exp]
        f1m = block["f1_metrics"]
        stats = block["stats"]
        unique_uafs = stats["total_uafs"]
        tp_unique = len(set(f1m.get("matched_cves", [])))
        fp_unique = max(unique_uafs - f1m.get("total_tp_detections", tp_unique), 0)
        # Re-compute precision/recall against unique signature counts.
        precision = tp_unique / unique_uafs if unique_uafs else 0.0
        gt = load_ground_truth(codebase)
        recall = tp_unique / gt.cve_count if gt.cve_count else 0.0
        f1 = (
            (2 * precision * recall / (precision + recall))
            if (precision + recall)
            else 0.0
        )
        out.append(
            StageStats(
                codebase=codebase,
                experiment=exp,
                label=STAGE_LABELS.get(exp, exp),
                functions_analyzed=stats["total_functions_analyzed"],
                unique_uafs=unique_uafs,
                true_positives=tp_unique,
                false_positives=fp_unique,
                precision=precision,
                recall=recall,
                f1=f1,
            )
        )
    return out


def iter_function_dirs(codebase: str, experiment: str) -> Iterable[Path]:
    base = DATA_ROOT / "output" / f"{codebase}_all" / experiment
    if not base.is_dir():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir())


def stage_filtered_path_constraints(codebase: str, experiment: str = "experiment_5") -> Iterable[tuple[str, Path]]:
    """Yield (function_name, filtered_path_constraints.txt path) for every function."""
    for fdir in iter_function_dirs(codebase, experiment):
        p = fdir / "filtered_path_constraints.txt"
        if p.is_file():
            yield fdir.name, p
