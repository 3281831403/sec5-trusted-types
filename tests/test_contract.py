"""Contract tests covering every clause of the Trusted Types specification."""

from __future__ import annotations

import pytest

from ttpolicy import (
    SINKS,
    Trusted,
    batch_check,
    check_sink,
    create_policy,
    parse_policy,
    sanitize,
)
from ttpolicy.policy import (
    CODE_DUPLICATE_POLICY,
    CODE_INVALID_POLICY,
    CODE_INVALID_RULE,
    CODE_INVALID_SINK,
    CODE_SANITIZE_FAILED,
)


# --- sink name must match one of the three categories verbatim -------------


@pytest.mark.parametrize("bad", ["Script", "SCRIPT", "script ", " script", "xscript",
                                  "urlx", "html5", "markup", "", 7, None])
def test_sink_name_requires_exact_match(bad):
    with pytest.raises(ValueError) as exc:
        check_sink(bad, "x", None)
    assert str(exc.value) == CODE_INVALID_SINK


def test_sink_names_are_exactly_three():
    assert SINKS == ("script", "url", "html")
    for sink in SINKS:
        assert check_sink(sink, Trusted(sink, "x"), None) is True


# --- policy name validation -------------------------------------------------


@pytest.mark.parametrize("name", ["a", "abc", "a1", "a-b-c", "z" * 32])
def test_policy_name_accepted(name):
    assert parse_policy(name)["name"] == name


@pytest.mark.parametrize("name", [
    "", "A", "1a", "-a", "a B", "aBc", "a.b", "a_b",
    "a" * 33, " leading", "trailing ",
])
def test_policy_name_rejected(name):
    with pytest.raises(ValueError) as exc:
        parse_policy(name)
    assert str(exc.value) == CODE_INVALID_POLICY


def test_unknown_sink_key_and_unknown_rule_field_rejected():
    with pytest.raises(ValueError) as exc:
        parse_policy("p", {"bogus": {}})
    assert str(exc.value) == CODE_INVALID_RULE
    # rule field belonging to another sink is an unknown field here
    with pytest.raises(ValueError) as exc:
        parse_policy("p", {"script": {"schemes": ["http"]}})
    assert str(exc.value) == CODE_INVALID_RULE
    with pytest.raises(ValueError) as exc:
        parse_policy("p", {"url": {"tags": {"b": []}}})
    assert str(exc.value) == CODE_INVALID_RULE
    with pytest.raises(ValueError) as exc:
        parse_policy("p", {"html": {"nope": 1}})
    assert str(exc.value) == CODE_INVALID_RULE


def test_rules_must_be_mapping():
    with pytest.raises(ValueError):
        parse_policy("p", [])
    with pytest.raises(ValueError):
        parse_policy("p", {"script": []})


# --- default rules when no policy is supplied -------------------------------


def test_default_script_does_not_accept_raw_strings():
    assert check_sink("script", "alert(1)", None) is False
    assert check_sink("script", "", None) is False
    # trusted values of the right category still pass
    assert check_sink("script", Trusted("script", "alert(1)"), None) is True


def test_default_url_only_http_https_and_relative():
    assert check_sink("url", "http://example.com", None) is True
    assert check_sink("url", "HTTPS://example.com", None) is True
    assert check_sink("url", "/relative/path", None) is True
    assert check_sink("url", "relative/path", None) is True
    for bad in ("data:text/html,x", "javascript:alert(1)", "ftp://h/x",
                "//evil.example", "", " http://x", "http://x\tx", "http://x\n"):
        assert check_sink("url", bad, None) is False, bad


def test_default_html_accepts_no_tags():
    assert check_sink("html", "plain text", None) is True
    assert check_sink("html", "<b>x</b>", None) is False
    assert check_sink("html", "x<img src=x>y", None) is False
    assert check_sink("html", "<script>alert(1)</script>", None) is False


def test_missing_policy_never_fails_open():
    # same behaviour whether policy argument is None or an empty policy dict
    for sink, value in (("script", "x"), ("html", "<b></b>"),
                        ("url", "javascript:x")):
        assert check_sink(sink, value, None) is False
        assert check_sink(sink, value, parse_policy("p", {})) is False


# --- registry: a policy name may be registered only once --------------------


def test_duplicate_registration_raises_fixed_code_and_keeps_registry():
    registry = {}
    first = create_policy("strict", {"script": {"allow_raw": True}}, registry)
    snapshot = dict(registry)
    with pytest.raises(ValueError) as exc:
        create_policy("strict", {"html": {"tags": {"b": []}}}, registry)
    assert str(exc.value) == CODE_DUPLICATE_POLICY
    # registry must be untouched by the failed registration
    assert registry == snapshot
    assert registry["strict"] is first
    # other names still register fine
    create_policy("other", {}, registry)
    assert set(registry) == {"strict", "other"}


def test_registry_must_be_dict():
    with pytest.raises(ValueError) as exc:
        create_policy("p", {}, [])
    assert str(exc.value) == CODE_INVALID_POLICY


# --- script sink ------------------------------------------------------------


def test_script_raw_requires_explicit_allow_raw():
    denied = parse_policy("s", {"script": {"allow_raw": False}})
    assert check_sink("script", "abc", denied) is False
    allowed = parse_policy("s", {"script": {"allow_raw": True}})
    assert check_sink("script", "abc", allowed) is True


def test_script_charset_covers_every_character():
    policy = parse_policy("s", {"script": {
        "allow_raw": True, "charset": "abc123"}})
    assert check_sink("script", "abc123", policy) is True
    # punctuation and spaces are characters too, not only alphanumerics
    for bad in ("abcd", "abc ", "abc-1", "123\n", "ABC"):
        assert check_sink("script", bad, policy) is False, bad


def test_script_without_charset_has_no_character_limit():
    policy = parse_policy("s", {"script": {"allow_raw": True}})
    assert check_sink("script", "anything <goes>!\n\t", policy) is True


def test_trusted_value_passes_only_at_its_own_sink():
    ts = Trusted("script", "x")
    tu = Trusted("url", "http://x")
    th = Trusted("html", "x")
    assert check_sink("script", ts, None) is True
    assert check_sink("script", tu, None) is False
    assert check_sink("script", th, None) is False
    assert check_sink("url", tu, None) is True
    assert check_sink("url", ts, None) is False
    assert check_sink("html", th, None) is True
    assert check_sink("html", tu, None) is False


# --- url sink ---------------------------------------------------------------


def test_url_scheme_case_insensitive_and_whitelist_enforced():
    policy = parse_policy("u", {"url": {"schemes": ["http", "ftp"]}})
    assert check_sink("url", "HTTP://h/x", policy) is True
    assert check_sink("url", "ftp://h/x", policy) is True
    assert check_sink("url", "https://h/x", policy) is False
    # relative still allowed by default
    assert check_sink("url", "/path", policy) is True


def test_url_relative_can_be_disabled():
    policy = parse_policy("u", {"url": {"allow_relative": False}})
    assert check_sink("url", "http://h/x", policy) is True
    assert check_sink("url", "/path", policy) is False
    assert check_sink("url", "path", policy) is False


@pytest.mark.parametrize("bad", [
    "", " ", "a b", "a\tb", "a\nb", "a\rb", "a\x00b", "a\x7fb",
    "//host/path", "  http://x", "http://x ",
])
def test_url_rejects_empty_whitespace_control_and_protocol_relative(bad):
    assert check_sink("url", bad, None) is False, repr(bad)


# --- html sink: pairing, nesting, declared tags/attrs -----------------------


def test_html_requires_matched_nesting():
    policy = parse_policy("h", {"html": {"tags": {"b": [], "i": []}}})
    assert check_sink("html", "<b>bold</b>", policy) is True
    assert check_sink("html", "<b>a<i>b</i>c</b>", policy) is True
    for bad in ("<b>x", "x</b>", "<b><i>x</b></i>", "<b>a</i>",
                "<b a='1'>x</b>", "<b>x</b><i>"):
        assert check_sink("html", bad, policy) is False, bad


def test_html_only_allows_declared_tags_and_attributes():
    policy = parse_policy("h", {"html": {"tags": {"b": ["class"], "img": ["src"]}}})
    assert check_sink("html", '<b class="x">y</b>', policy) is True
    assert check_sink("html", '<img src="x">', policy) is True
    for bad in ('<script>x</script>', '<b onclick="x">y</b>',
                '<img href="x">'):
        assert check_sink("html", bad, policy) is False, bad
    # tag/attr names are case-normalised: uppercase spelling of a declared
    # name is accepted, while undeclared names are still rejected
    assert check_sink("html", '<B CLASS="x">y</B>', policy) is True
    assert check_sink("html", '<B ONCLICK="x">y</B>', policy) is False


def test_html_attribute_quoting_and_value_rules():
    policy = parse_policy("h", {"html": {"tags": {"b": ["class", "id"]}}})
    # quoted values only
    assert check_sink("html", '<b class="x">y</b>', policy) is True
    assert check_sink("html", "<b class='x'>y</b>", policy) is True
    for bad in (
        '<b class=x>y</b>',          # unquoted
        '<b class>y</b>',            # bare attribute
        '<b class=>y</b>',           # missing value
        '<b class="x<">y</b>',       # angle bracket in value
        '<b class="x>">y</b>',       # angle bracket in value
        '<b class="x\x00">y</b>',    # control char in value
        '<b class="x" class="y">z</b>',  # duplicate attribute
        '<b class="x"',              # unterminated
    ):
        assert check_sink("html", bad, policy) is False, bad


def test_html_text_control_characters_rejected():
    policy = parse_policy("h", {"html": {"tags": {"b": []}}})
    assert check_sink("html", "plain\ntext", policy) is True
    assert check_sink("html", "x\x00y", policy) is False
    assert check_sink("html", "x\x7fy", policy) is False


# --- sanitize: rewrite then re-validate, idempotence, fixed error text ------


def test_sanitize_revalidates_rewrite_output():
    def rewrite(text):
        return "<b>" + text + "</b><script>x</script>"

    policy = parse_policy("b", {"html": {"tags": {"b": []}, "rewrite": rewrite}})
    with pytest.raises(ValueError) as exc:
        sanitize("hello", policy)
    assert str(exc.value) == CODE_SANITIZE_FAILED


def test_sanitize_accepts_safe_rewrite_and_canonicalises():
    policy = parse_policy("b", {
        "html": {"tags": {"b": ["class"]},
                 "rewrite": lambda t: '<b class="w">' + t + "</b>"}})
    trusted = sanitize("hello", policy)
    assert isinstance(trusted, Trusted) and trusted.kind == "html"
    assert trusted.value == '<b class="w">hello</b>'


def test_sanitize_is_idempotent_on_trusted_html():
    policy = parse_policy("b", {"html": {"tags": {"b": []}}})
    trusted = sanitize("<b>x</b>", policy)
    again = sanitize(trusted, policy)
    assert again == trusted
    assert again.value == trusted.value


def test_sanitize_rejects_wrong_kind_trusted_and_non_strings():
    with pytest.raises(ValueError) as exc:
        sanitize(Trusted("script", "x"), None)
    assert str(exc.value) == CODE_SANITIZE_FAILED
    with pytest.raises(ValueError):
        sanitize(123, None)


def test_sanitize_default_policy_rejects_any_markup():
    with pytest.raises(ValueError) as exc:
        sanitize("<b>x</b>", None)
    assert str(exc.value) == CODE_SANITIZE_FAILED
    plain = sanitize("just text", None)
    assert plain == Trusted("html", "just text")


def test_error_text_never_contains_caller_value():
    malicious = "javascript:alert(document.cookie)"
    try:
        check_sink("url", malicious, None)
    except ValueError:  # pragma: no cover - booleans do not raise
        raise AssertionError
    for sink, value in (("script", malicious), ("html", malicious),
                        ("url", malicious)):
        try:
            sanitize(malicious, None)
        except ValueError as exc:
            assert malicious not in str(exc)
            assert str(exc) == CODE_SANITIZE_FAILED
    with pytest.raises(ValueError) as exc:
        parse_policy(malicious)
    assert str(exc.value) == CODE_INVALID_POLICY
    with pytest.raises(ValueError) as exc:
        check_sink(malicious, "x", None)
    assert str(exc.value) == CODE_INVALID_SINK


# --- batch: per-item isolation, no cross-item cache -------------------------


def test_batch_matches_one_by_one_results():
    p1 = parse_policy("p", {"script": {"allow_raw": True}})
    p2 = parse_policy("p", {"script": {"allow_raw": False}})  # same name!
    items = [
        {"sink": "script", "value": "abc", "policy": p1},
        {"sink": "script", "value": "abc", "policy": p2},
        {"sink": "url", "value": "http://x", "policy": None},
        {"sink": "url", "value": "data:x", "policy": None},
        {"sink": "html", "value": "<b>x</b>",
         "policy": parse_policy("h", {"html": {"tags": {"b": []}}})},
        {"sink": "html", "value": "<b>x</b>", "policy": None},
        {"sink": "nope", "value": "x"},
        "not-a-mapping",
    ]
    expected = []
    for item in items:
        if isinstance(item, dict):
            try:
                expected.append(bool(check_sink(item["sink"], item["value"],
                                                item.get("policy"))))
            except Exception:
                expected.append(False)
        else:
            expected.append(False)
    assert batch_check(items) == expected
    # the two same-named policies must not have been conflated
    assert batch_check(items) == [True, False, True, False, True, False,
                                  False, False]


def test_batch_is_deterministic_and_order_independent_in_isolation():
    item = {"sink": "url", "value": "https://x", "policy": None}
    assert batch_check([item, item, item]) == [True, True, True]
    # same input repeated gives the same verdict
    for _ in range(5):
        assert check_sink("html", "<b>x</b>",
                          parse_policy("h", {"html": {"tags": {"b": []}}}))
