"""Entry point: ``python -m warpcore [exp_a|exp_b|exp_c|all]``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import exp_a, exp_b, exp_c

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS = REPO_ROOT / "results"
FIGURES = REPO_ROOT / "figures"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="WarpCore error-propagation analysis")
    p.add_argument(
        "experiment",
        choices=("exp_a", "exp_b", "exp_c", "all"),
        help="Which experiment to run",
    )
    p.add_argument("--no-plots", action="store_true", help="Skip figure generation")
    args = p.parse_args(argv)

    runs = (args.experiment,) if args.experiment != "all" else ("exp_a", "exp_b", "exp_c")

    for name in runs:
        print(f"=== Running {name} ===", file=sys.stderr)
        if name == "exp_a":
            r = exp_a.write(RESULTS)
            if not args.no_plots:
                exp_a.plot(r, FIGURES)
        elif name == "exp_b":
            r = exp_b.write(RESULTS)
            if not args.no_plots:
                exp_b.plot(r, FIGURES)
        elif name == "exp_c":
            r = exp_c.write(RESULTS)
            if not args.no_plots:
                exp_c.plot(r, FIGURES)

    print(f"Results in {RESULTS}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
