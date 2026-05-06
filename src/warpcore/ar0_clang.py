"""AR-0: ground Stage 1 free summaries in static evidence from the source body.

The midway report describes AR-0 as a Clang AST extractor that walks
``CallExpr`` nodes and rejects any LLM-claimed deallocator that does not
appear in the AST. Running ``clang -ast-dump=json`` per function does not
scale — there are ~8K functions across the 5 codebases and the parse
overhead per function is several seconds.

We use a regex-equivalent extractor over the precomputed numbered source
bodies stored in ``preprocessing/results/<codebase>_final_output.json``.
The body is a string of ``<lineno>: <source>`` lines (one per function),
already collected by the SpaceWarp preprocessing stage. This avoids the
need to rebuild any source tree on the cluster.

Verdicts:
- ``VALID``  — the claimed callee appears as a call in the function body.
- ``INVALID`` — the function body is non-empty but the callee is absent.
- ``UNKNOWN`` — body unavailable, callee name too generic, or claim malformed.

A small allow-list of dealloc-keyword stems matches the midway gate
(``free``, ``safefree``, ``delete``, ``destroy``, ``cleanup``, ``release``,
``close``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .data import DATA_ROOT


DEALLOC_STEMS = (
    "free", "safefree", "delete", "destroy", "cleanup", "release", "close",
)
GENERIC_OBJECT_TOKENS = {"data", "buf", "buffer", "ptr", "obj", "object", "x", "tmp"}
# Concrete deallocator primitives we recognise inside a callee's body.
DEALLOC_PRIMITIVES = (
    "free", "gdFree", "Curl_safefree", "safefree", "g_free", "png_free",
    "zip_free", "_zip_free", "MagickFree", "MagickFreeMemory",
    "RelinquishMagickMemory", "DestroyMagickMemory", "av_free", "av_freep",
    "xmlFree", "PyMem_Free", "fclose", "gzclose", "pclose", "BZ2_bzclose",
)


@dataclass(frozen=True)
class FreeClaim:
    callee: str
    object_freed: str
    line: int = -1


@dataclass(frozen=True)
class Verdict:
    claim: FreeClaim
    verdict: str  # VALID | INVALID | UNKNOWN
    reason: str = ""


def parse_free_summary_log(text: str) -> list[FreeClaim]:
    """Parse `<callee> frees <object>` lines from a free_summary_log.txt."""
    claims: list[FreeClaim] = []
    pat = re.compile(r"^\s*(?P<callee>[A-Za-z_][\w:]*)\s+frees\s+(?P<obj>.+?)\s*$")
    for raw in text.splitlines():
        m = pat.match(raw)
        if not m:
            continue
        callee = m.group("callee")
        obj = m.group("obj").strip().strip("`")
        if not callee:
            continue
        claims.append(FreeClaim(callee=callee, object_freed=obj))
    return claims


_LINE_PREFIX = re.compile(r"^\s*\d+\s*:\s?")


def strip_line_numbers(numbered_source: str) -> str:
    """``"124: foo()\\n125:   bar()"`` → ``"foo()\\n  bar()"``."""
    cleaned: list[str] = []
    for raw in numbered_source.splitlines():
        cleaned.append(_LINE_PREFIX.sub("", raw))
    return "\n".join(cleaned)


def callee_appears_in_body(callee: str, body: str) -> bool:
    """Cheap proxy for a Clang ``CallExpr`` lookup: callee name followed by
    optional whitespace and an opening paren. Word-boundary anchored to avoid
    matching prefixes of other identifiers."""
    if not callee or not body:
        return False
    pat = re.compile(rf"\b{re.escape(callee)}\s*\(")
    return bool(pat.search(body))


def looks_like_dealloc(callee: str) -> bool:
    name = callee.lower()
    return any(stem in name for stem in DEALLOC_STEMS)


def body_contains_dealloc_primitive(body: str) -> bool:
    """Does the function body contain a recognized deallocation call?

    This is the AR-0 grounding rule: a function the LLM claimed performs a
    free must, in fact, contain a deallocation primitive in its body.
    """
    if not body:
        return False
    for prim in DEALLOC_PRIMITIVES:
        if re.search(rf"\b{re.escape(prim)}\s*\(", body):
            return True
    return False


def _calls_in_body(body: str) -> set[str]:
    """Approximate ``CallExpr`` callees inside a function body."""
    if not body:
        return set()
    return set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]+)\s*\(", body))


def compute_deallocator_set(source_index: dict[str, str]) -> set[str]:
    """Fixpoint: a function is a deallocator if its body contains any known
    deallocator call. Seed with ``DEALLOC_PRIMITIVES`` plus every function
    whose body directly hits a primitive.
    """
    deallocators: set[str] = set(DEALLOC_PRIMITIVES)
    body_calls: dict[str, set[str]] = {}
    for fname, numbered in source_index.items():
        body = strip_line_numbers(numbered)
        body_calls[fname] = _calls_in_body(body)
        if body_contains_dealloc_primitive(body):
            deallocators.add(fname)
    # Iterate to closure.
    changed = True
    while changed:
        changed = False
        for fname, callees in body_calls.items():
            if fname in deallocators:
                continue
            if callees & deallocators:
                deallocators.add(fname)
                changed = True
    return deallocators


def screen_claim(claim: FreeClaim, source_index: dict[str, str],
                 deallocator_set: set[str] | None = None) -> Verdict:
    """Validate a single ``<callee> frees <obj>`` claim against the source
    body of the *callee*. ``deallocator_set`` (when supplied) is the
    transitive closure of functions known to deallocate, so that wrappers
    such as ``DestroyImage`` (which only frees via internal calls) are
    accepted as VALID."""
    if not looks_like_dealloc(claim.callee):
        return Verdict(claim, "UNKNOWN", "non_dealloc_callee_name")
    if deallocator_set is not None and claim.callee in deallocator_set:
        return Verdict(claim, "VALID", "in_deallocator_closure")
    numbered = source_index.get(claim.callee)
    if numbered is None:
        return Verdict(claim, "UNKNOWN", "callee_body_unavailable")
    body = strip_line_numbers(numbered)
    if body_contains_dealloc_primitive(body):
        return Verdict(claim, "VALID", "dealloc_primitive_in_body")
    return Verdict(claim, "INVALID", "no_dealloc_primitive_in_body")


def screen_function(claims: list[FreeClaim], numbered_source: str | None,
                    function_name: str | None = None,
                    source_index: dict[str, str] | None = None) -> list[Verdict]:
    """Backwards-compatible entry: when ``source_index`` is provided, validate
    each claim against the *callee's* body (the correct semantic). When only a
    single ``numbered_source`` is given, fall back to checking that body for
    the claimed callee — useful for unit tests with a single source body in
    scope."""
    if not claims:
        return []
    if source_index is not None:
        deallocators = compute_deallocator_set(source_index)
        return [screen_claim(c, source_index, deallocators) for c in claims]
    # Legacy single-body check (kept for tests).
    body = strip_line_numbers(numbered_source) if numbered_source else ""
    out: list[Verdict] = []
    for claim in claims:
        if not body:
            out.append(Verdict(claim, "UNKNOWN", "no_source_body"))
            continue
        if function_name and claim.callee == function_name:
            out.append(Verdict(claim, "UNKNOWN", "self_reference"))
            continue
        if not looks_like_dealloc(claim.callee):
            out.append(Verdict(claim, "UNKNOWN", "non_dealloc_callee"))
            continue
        if claim.object_freed.strip().lower() in GENERIC_OBJECT_TOKENS:
            out.append(Verdict(claim, "UNKNOWN", "generic_object"))
            continue
        if callee_appears_in_body(claim.callee, body):
            out.append(Verdict(claim, "VALID", "callexpr_present"))
        else:
            out.append(Verdict(claim, "INVALID", "callexpr_absent"))
    return out


def load_source_index(codebase: str) -> dict[str, str]:
    """function_name -> numbered source body, parsed once per codebase."""
    p = DATA_ROOT / "preprocessing" / "results" / f"{codebase}_final_output.json"
    if not p.is_file():
        return {}
    data = json.loads(p.read_text())
    out: dict[str, str] = {}
    for node in data.get("nodes", []):
        nid = node.get("id")
        body = node.get("func")
        if nid and isinstance(body, str):
            out[nid] = body
    return out


def screen_codebase(codebase: str, function_logs: dict[str, str]) -> dict:
    """function_logs maps function_name -> raw text of free_summary_log.txt."""
    src = load_source_index(codebase)
    deallocators = compute_deallocator_set(src) if src else set(DEALLOC_PRIMITIVES)
    per_function: list[dict] = []
    totals = {"VALID": 0, "INVALID": 0, "UNKNOWN": 0, "n_claims": 0}
    for func_name, log_text in function_logs.items():
        claims = parse_free_summary_log(log_text)
        verdicts = [screen_claim(c, src, deallocators) for c in claims]
        counts = {"VALID": 0, "INVALID": 0, "UNKNOWN": 0}
        for v in verdicts:
            counts[v.verdict] += 1
        per_function.append(
            {
                "function": func_name,
                "n_claims": len(claims),
                "counts": counts,
                "rejected": [
                    {"callee": v.claim.callee, "object": v.claim.object_freed, "reason": v.reason}
                    for v in verdicts
                    if v.verdict == "INVALID"
                ],
            }
        )
        totals["n_claims"] += len(claims)
        for k in ("VALID", "INVALID", "UNKNOWN"):
            totals[k] += counts[k]
    return {"codebase": codebase, "totals": totals, "per_function": per_function}
