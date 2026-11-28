"""Public smoke tests for Trusted Types sink enforcement."""

from __future__ import annotations

import pytest

from ttpolicy import check_sink, create_policy, parse_policy, sanitize


def test_default_policy_rejects_raw_script() -> None:
    assert check_sink("script", "alert(1)", None) is False


def test_default_policy_rejects_data_url() -> None:
    assert check_sink("url", "data:text/html,<b>x</b>", None) is False


def test_nested_markup_is_rejected() -> None:
    policy = parse_policy("rich", {"html": {"tags": {"b": []}}})
    assert check_sink("html", "<b><script>alert(1)</script></b>", policy) is False


def test_duplicate_policy_name_is_rejected() -> None:
    registry = {}
    create_policy("strict", {}, registry)
    with pytest.raises(ValueError):
        create_policy("strict", {}, registry)


def test_sanitize_rechecks_rewritten_markup() -> None:
    def rewrite(text: str) -> str:
        return "<b>" + text + "</b><script>x</script>"

    policy = parse_policy("builder", {"html": {"tags": {"b": []}, "rewrite": rewrite}})
    with pytest.raises(ValueError):
        sanitize("hello", policy)