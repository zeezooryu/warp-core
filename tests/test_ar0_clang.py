from warpcore.ar0_clang import (
    FreeClaim,
    callee_appears_in_body,
    looks_like_dealloc,
    parse_free_summary_log,
    screen_function,
    strip_line_numbers,
)


def test_parse_free_summary_log_extracts_claims():
    text = """
Returning summary for Curl_close: Curl_close frees data->state
curl_multi_cleanup frees data->multi_easy
Curl_resolver_cleanup frees data->state
"""
    claims = parse_free_summary_log(text)
    callees = [c.callee for c in claims]
    assert "curl_multi_cleanup" in callees
    assert "Curl_resolver_cleanup" in callees


def test_strip_line_numbers():
    src = "1: int main() {\n2:   return 0;\n3: }"
    assert strip_line_numbers(src) == "int main() {\n  return 0;\n}"


def test_looks_like_dealloc():
    assert looks_like_dealloc("free")
    assert looks_like_dealloc("curl_multi_cleanup")
    assert looks_like_dealloc("png_destroy_read_struct")
    assert not looks_like_dealloc("strncpy")


def test_callee_appears_in_body():
    body = "void foo() { Curl_safefree(x); free (y); }"
    assert callee_appears_in_body("Curl_safefree", body)
    assert callee_appears_in_body("free", body)
    # Substring of another identifier should not match.
    assert not callee_appears_in_body("safe", body)


def test_screen_function_marks_invalid_when_callee_missing():
    body = "void foo() { return; }"
    claims = [FreeClaim(callee="curl_multi_cleanup", object_freed="data->multi_easy")]
    verds = screen_function(claims, body, function_name="foo")
    assert verds[0].verdict == "INVALID"


def test_screen_function_self_reference_unknown():
    body = "void Curl_close() { return; }"
    claims = [FreeClaim(callee="Curl_close", object_freed="data->state")]
    verds = screen_function(claims, body, function_name="Curl_close")
    assert verds[0].verdict == "UNKNOWN"
    assert verds[0].reason == "self_reference"


def test_screen_function_valid_for_present_callee():
    body = "void foo() { curl_multi_cleanup(data->multi_easy); }"
    claims = [FreeClaim(callee="curl_multi_cleanup", object_freed="data->multi_easy")]
    verds = screen_function(claims, body, function_name="foo")
    assert verds[0].verdict == "VALID"


def test_screen_function_generic_object_unknown():
    body = "void foo() { free(x); }"
    claims = [FreeClaim(callee="free", object_freed="x")]
    verds = screen_function(claims, body, function_name="foo")
    assert verds[0].verdict == "UNKNOWN"
    assert verds[0].reason == "generic_object"


def test_screen_function_unknown_without_source():
    claims = [FreeClaim(callee="free", object_freed="x")]
    verds = screen_function(claims, None, function_name="foo")
    assert verds[0].verdict == "UNKNOWN"
    assert verds[0].reason == "no_source_body"
