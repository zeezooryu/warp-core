# warp-core

Error-propagation measurement and AR-gate counterfactuals on the SpaceWarp
LLM pipeline. Class project for CS 8803 (Large Language Models). Reuses
existing SpaceWarp outputs in `../llm-graph-encoding/vuln_analysis/` — no new
LLM calls.

## Layout

```
warp-core/
├── src/warpcore/
│   ├── data.py        # ground-truth + ablation-report loader
│   ├── exp_a.py       # Exp A: stage-by-stage TP/FP attribution
│   ├── exp_b.py       # Exp B: Clarabelle Fig-1 multiplicative model + AR counterfactual
│   ├── exp_c.py       # Exp C: AR-0 + AR-1 replay driver
│   ├── ar0_clang.py   # AR-0 Clang AST gate (transitive deallocator closure)
│   ├── ar1_z3.py      # AR-1 Z3 SMT prescreen gate
│   └── __main__.py    # `python -m warpcore exp_a|exp_b|exp_c|all`
├── tests/             # 26 unit tests, pytest
├── data → ../llm-graph-encoding/vuln_analysis  (symlink)
├── results/           # exp_a.json, exp_b.json, exp_c.json
└── figures/           # PNG plots
```

## Run

```bash
PYTHONPATH=src python3 -m warpcore all          # all three experiments
PYTHONPATH=src python3 -m pytest tests/ -q      # unit tests
```

Exp C runs Z3 across ~36K constraint pairs and the Clang-equivalent gate over
~258K free-summary claims; total wall time ≈ 25–60 s on the PACE login node.

## Headline numbers (5 codebases, 700K LOC, 8 CVEs)

| Stage | Label                  | TP | FP  | Unique | Precision | Recall | FP/KLOC |
|------:|------------------------|---:|----:|-------:|----------:|-------:|--------:|
| 1     | Baseline               |  0 |   0 |      0 |    0.0000 |   0.00 |   0.000 |
| 2     | + Free Summary         |  0 | 161 |    161 |    0.0000 |   0.00 |   0.230 |
| 3     | + Path Constraints     |  1 | 218 |    220 |    0.0045 |   0.12 |   0.311 |
| 4     | + Satisfiability       |  1 | 211 |    212 |    0.0047 |   0.12 |   0.301 |
| 5     | Full Pipeline          |  8 | 850 |    862 |    0.0093 |   1.00 |   1.214 |

- Stage 5 is where recall jumps from 1/8 to 8/8 *and* where FP volume
  quadruples (211 → 850). This identifies Stage 5 (comprehensive UAF analysis)
  as the dominant FP source — directly matching the midway report's
  attribution.
- AR-1 Z3 prescreen prunes **305 / 35,752** Stage-3 constraint pairs (0.85 %)
  while preserving 8/8 CVE recall.
- AR-0 Clang-AST gate, with transitive deallocator closure, rejects
  **19,904 / 258,445** Stage-1 free-summary claims (7.7 %) while preserving
  8/8 CVE recall. GraphicsMagick contributes essentially all of the rejection
  volume because its many `Destroy*` wrappers reach `MagickFreeMemory` only
  through ≥ 2 hops, and the LLM occasionally invents intermediate names that
  are not in the call-graph closure.
- Counterfactual: under the Clarabelle Fig-1 multiplicative model, an AR
  validator of strength v applied at *any* downstream stage reduces final FP
  count by exactly v. This says the model is too coarse to distinguish gate
  *placement* — only gate *strength* matters. To resolve placement effects
  we would need a non-linear (saturating) yield model.

## Test status

```
26 passed in 2.29s
```

covering: ground-truth loading, stage-stat parsing, recall monotonicity,
multiplicative-model invariants, Z3 translator complementary-equality
recognition, AR-0 transitive deallocator closure, and the smtp_state_starttls_resp
case study from the midway report.
