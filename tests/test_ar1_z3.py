from pathlib import Path

import z3

from warpcore.ar1_z3 import (
    Call,
    _Translator,
    parse_constraints_file,
    screen_function,
    screen_pairs,
)


def test_parse_constraints_basic():
    text = """Call 1:
    Line: 348
    Type: Indirect (free)
    Function: free
    Path Constraint: data != NULL && data->state.rangestringalloc != 0
    Object Freed: data->state.range


Call 2:
    Line: 365
    Type: Indirect (Curl_safefree)
    Function: Curl_safefree
    Path Constraint: None
    Object Freed: data->change.referer
"""
    calls = parse_constraints_file(text)
    assert len(calls) == 2
    assert calls[0].function == "free"
    assert calls[0].constraint == "data != NULL && data->state.rangestringalloc != 0"
    assert calls[1].constraint == ""  # "None" normalized to empty


def test_translator_recognizes_complementary_equality():
    t = _Translator()
    a = t.translate("smtpcode == 220")
    b = t.translate("smtpcode != 220")
    s = z3.Solver()
    s.add(a)
    s.add(b)
    assert s.check() == z3.unsat


def test_translator_handles_compound_constraint():
    t = _Translator()
    a = t.translate("data != NULL && data->state.x != 0")
    b = t.translate("data == NULL")
    s = z3.Solver()
    s.add(a)
    s.add(b)
    # data != NULL conflicts with data == NULL → UNSAT
    assert s.check() == z3.unsat


def test_translator_returns_none_for_unparseable():
    t = _Translator()
    assert t.translate("") is None
    assert t.translate("specifics depend on the implementation") is None


def test_screen_pairs_marks_complementary_unsat():
    calls = [
        Call(line=1, function="free", constraint="x == 1", object_freed="o"),
        Call(line=2, function="free", constraint="x != 1", object_freed="o"),
        Call(line=3, function="free", constraint="y > 5", object_freed="o"),
    ]
    verdicts = screen_pairs(calls)
    by_pair = {(v.i, v.j): v.verdict for v in verdicts}
    assert by_pair[(0, 1)] == "INVALID"
    # The (0,2) pair is satisfiable: x==1 AND y>5.
    assert by_pair[(0, 2)] == "VALID"
    assert by_pair[(1, 2)] == "VALID"


def test_screen_function_smtp_case_study(tmp_path: Path):
    text = """Call 1:
    Line: 690
    Function: smtp_perform_authentication
    Path Constraint: smtpcode != 220 && data->set.use_ssl == CURLUSESSL_TRY
    Object Freed: conn

Call 2:
    Line: 693
    Function: smtp_perform_upgrade_tls
    Path Constraint: smtpcode == 220
    Object Freed: conn
"""
    p = tmp_path / "filtered_path_constraints.txt"
    p.write_text(text)
    res = screen_function(p)
    assert res["counts"]["INVALID"] == 1
    assert res["counts"]["VALID"] == 0
