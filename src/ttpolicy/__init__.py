"""Public interface for the sec5-trusted-types exercise."""

from .policy import (
    SINKS,
    Trusted,
    batch_check,
    check_sink,
    create_policy,
    parse_policy,
    sanitize,
)

__all__ = [
    "SINKS",
    "Trusted",
    "parse_policy",
    "create_policy",
    "check_sink",
    "sanitize",
    "batch_check",
]