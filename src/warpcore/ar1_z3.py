"""AR-1 Z3 SMT prescreening gate.

Re-implements the WarpCore AR-1 gate described in the midway report. For each
function we parse ``filtered_path_constraints.txt`` into ``Call`` records,
form pairs ``(C_i, C_j)`` for the LLM Stage-4 batch, and ask Z3 whether
``C_i && C_j`` is satisfiable. UNSAT pairs lie on mutually exclusive paths and
are provably infeasible UAF/double-free candidates.

Verdicts:
- ``VALID`` — Z3 returns SAT (pair survives, passes through to Stage 4 LLM).
- ``INVALID`` — Z3 returns UNSAT (pair pruned).
- ``UNKNOWN`` — Z3 returns unknown OR parse failure. Default keeps recall.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import z3


# ---- constraint file parsing -----------------------------------------------

_CALL_RE = re.compile(r"Call\s+\d+\s*:", re.IGNORECASE)
_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z _]*?)\s*:\s*(.*)$")
_COMPARE_RE = re.compile(
    r"^\s*(?P<lhs>[^=!<>]+?)\s*(?P<op>==|!=|<=|>=|<|>)\s*(?P<rhs>.+?)\s*$"
)


@dataclass(frozen=True)
class Call:
    line: int
    function: str
    constraint: str  # raw constraint text or "" if absent / "None"
    object_freed: str


def parse_constraints_file(text: str) -> list[Call]:
    blocks: list[list[str]] = []
    current: list[str] = []
    for raw in text.splitlines():
        if _CALL_RE.match(raw):
            if current:
                blocks.append(current)
            current = []
            continue
        current.append(raw)
    if current:
        blocks.append(current)

    calls: list[Call] = []
    for block in blocks:
        kv: dict[str, str] = {}
        for raw in block:
            m = _KV_RE.match(raw)
            if not m:
                continue
            key = m.group(1).strip().lower()
            val = m.group(2).strip().strip("`")
            if key in kv and kv[key]:
                continue
            kv[key] = val
        if not kv:
            continue
        line_str = kv.get("line", "")
        try:
            line_no = int(re.search(r"\d+", line_str).group()) if line_str else -1
        except (AttributeError, ValueError):
            line_no = -1
        constraint = kv.get("path constraint", "")
        if constraint.lower().strip().startswith(("none", "n/a", "no ", "not ")):
            constraint = ""
        # Strip trailing markdown/code fences and parenthetical clarifications.
        constraint = re.sub(r"\s+\(.*$", "", constraint).strip("` ;")
        calls.append(
            Call(
                line=line_no,
                function=kv.get("function", "").strip(),
                constraint=constraint,
                object_freed=kv.get("object freed", "").strip(),
            )
        )
    return calls


# ---- constraint -> Z3 ------------------------------------------------------


class _Translator:
    """Map syntactic atoms to Z3 boolean variables, recognizing simple
    complementary comparisons (``x == c`` vs ``x != c``)."""

    def __init__(self) -> None:
        self._atoms: dict[str, z3.BoolRef] = {}

    def _atom_for(self, key: str) -> z3.BoolRef:
        v = self._atoms.get(key)
        if v is None:
            v = z3.Bool(f"a{len(self._atoms)}")
            self._atoms[key] = v
        return v

    def atomic(self, expr: str) -> z3.BoolRef:
        expr = expr.strip().strip("()")
        if not expr:
            raise ValueError("empty atom")
        # Handle outer ! negation (single token).
        neg = False
        while expr.startswith("!") and not expr.startswith("!="):
            neg = not neg
            expr = expr[1:].strip().strip("()")
        m = _COMPARE_RE.match(expr)
        if m:
            lhs = m.group("lhs").strip()
            rhs = m.group("rhs").strip()
            op = m.group("op")
            # canonical key uses a normalized "==" form so that "x == 0" and
            # "x != 0" share the same atom (one negated).
            key = f"{lhs}=={rhs}"
            atom = self._atom_for(key)
            if op == "==":
                return z3.Not(atom) if neg else atom
            if op == "!=":
                return atom if neg else z3.Not(atom)
            # For ordering ops, give them a separate atom keyed by op.
            ord_key = f"{lhs}{op}{rhs}"
            atom = self._atom_for(ord_key)
            return z3.Not(atom) if neg else atom
        # Fallback: treat raw expression as opaque atom.
        atom = self._atom_for(expr)
        return z3.Not(atom) if neg else atom

    def translate(self, constraint: str) -> z3.BoolRef | None:
        if not constraint:
            return None
        s = constraint.strip()
        # Reject obviously unparseable strings (sentences, "depending on", etc.)
        if any(tok in s.lower() for tok in (" depends ", "depending", "implementation")):
            return None
        # Normalize whitespace.
        s = re.sub(r"\s+", " ", s)
        try:
            return self._parse_or(s)
        except Exception:
            return None

    def _parse_or(self, s: str) -> z3.BoolRef:
        parts = self._split_top(s, "||")
        if len(parts) == 1:
            return self._parse_and(parts[0])
        return z3.Or([self._parse_and(p) for p in parts])

    def _parse_and(self, s: str) -> z3.BoolRef:
        parts = self._split_top(s, "&&")
        if len(parts) == 1:
            return self.atomic(parts[0])
        return z3.And([self.atomic(p) for p in parts])

    @staticmethod
    def _split_top(s: str, sep: str) -> list[str]:
        out: list[str] = []
        depth = 0
        buf: list[str] = []
        i = 0
        while i < len(s):
            c = s[i]
            if c == "(":
                depth += 1
                buf.append(c)
            elif c == ")":
                depth = max(depth - 1, 0)
                buf.append(c)
            elif depth == 0 and s.startswith(sep, i):
                out.append("".join(buf).strip())
                buf = []
                i += len(sep)
                continue
            else:
                buf.append(c)
            i += 1
        out.append("".join(buf).strip())
        return [p for p in out if p]


# ---- gate ------------------------------------------------------------------


@dataclass(frozen=True)
class PairVerdict:
    i: int
    j: int
    verdict: str  # VALID | INVALID | UNKNOWN
    reason: str = ""


def screen_pairs(calls: list[Call]) -> list[PairVerdict]:
    """Run Z3 over every pair of calls. UNSAT => INVALID (prunable)."""
    verdicts: list[PairVerdict] = []
    for i in range(len(calls)):
        for j in range(i + 1, len(calls)):
            translator = _Translator()
            ci = translator.translate(calls[i].constraint)
            cj = translator.translate(calls[j].constraint)
            if ci is None or cj is None:
                verdicts.append(PairVerdict(i, j, "UNKNOWN", "parse_or_missing"))
                continue
            solver = z3.Solver()
            solver.set("timeout", 1500)
            solver.add(ci)
            solver.add(cj)
            res = solver.check()
            if res == z3.unsat:
                verdicts.append(PairVerdict(i, j, "INVALID", "z3_unsat"))
            elif res == z3.sat:
                verdicts.append(PairVerdict(i, j, "VALID", "z3_sat"))
            else:
                verdicts.append(PairVerdict(i, j, "UNKNOWN", "z3_unknown"))
    return verdicts


def screen_function(path: Path) -> dict:
    text = path.read_text(errors="ignore")
    calls = parse_constraints_file(text)
    verdicts = screen_pairs(calls)
    counts = {"VALID": 0, "INVALID": 0, "UNKNOWN": 0}
    for v in verdicts:
        counts[v.verdict] += 1
    return {
        "function_dir": str(path.parent),
        "n_calls": len(calls),
        "n_pairs": len(verdicts),
        "counts": counts,
        "pruned": [
            {"i": v.i, "j": v.j, "ci": calls[v.i].constraint, "cj": calls[v.j].constraint}
            for v in verdicts
            if v.verdict == "INVALID"
        ],
    }


def screen_codebase(constraint_files: Iterable[tuple[str, Path]]) -> dict:
    per_function: list[dict] = []
    totals = {"VALID": 0, "INVALID": 0, "UNKNOWN": 0, "n_calls": 0, "n_pairs": 0}
    for func_name, path in constraint_files:
        result = screen_function(path)
        result["function"] = func_name
        per_function.append(result)
        totals["n_calls"] += result["n_calls"]
        totals["n_pairs"] += result["n_pairs"]
        for k in ("VALID", "INVALID", "UNKNOWN"):
            totals[k] += result["counts"][k]
    return {"totals": totals, "per_function": per_function}
