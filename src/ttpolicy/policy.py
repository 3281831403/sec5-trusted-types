"""Trusted Types policies, sink classification and sanitisation.

Policies are parsed into one canonical mapping, registered in caller supplied
registries, and consulted for the three sink categories ``script``, ``url`` and
``html``.  A :class:`Trusted` value is accepted only at the sink it was minted
for, every rejection is reported through one fixed error code, and batches are
evaluated item by item without shared state.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

SINKS = ("script", "url", "html")

_POLICY_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_TAG_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_ATTR_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_TAG_START_RE = re.compile(r"([A-Za-z][A-Za-z0-9-]*)")
_ATTR_START_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_ABS_URL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_WHITESPACE = frozenset(" \t\r\n\v\f")

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "source",
        "track",
        "wbr",
    }
)

CODE_INVALID_SINK = "invalid sink"
CODE_INVALID_POLICY = "invalid policy"
CODE_INVALID_RULE = "invalid rule"
CODE_DUPLICATE_POLICY = "policy already registered"
CODE_INVALID_TRUSTED = "invalid trusted value"
CODE_SANITIZE_FAILED = "sanitize failed"


class Trusted:
    """An immutable value that has already passed a policy."""

    __slots__ = ("kind", "value")

    def __init__(self, kind, value):
        if kind not in SINKS or not isinstance(value, str):
            raise ValueError(CODE_INVALID_TRUSTED)
        self.kind = kind
        self.value = value

    def __eq__(self, other):
        return (
            isinstance(other, Trusted)
            and other.kind == self.kind
            and other.value == self.value
        )

    def __hash__(self):
        return hash((self.kind, self.value))

    def __repr__(self):
        return "Trusted(kind=%r, value=%r)" % (self.kind, self.value)


def _default_script():
    return {"allow_raw": False, "charset": None, "rewrite": None}


def _default_url():
    return {
        "allow_raw": True,
        "schemes": ("http", "https"),
        "allow_relative": True,
        "rewrite": None,
    }


def _default_html():
    return {"allow_raw": True, "tags": (), "rewrite": None}


_DEFAULTS = {"script": _default_script, "url": _default_url, "html": _default_html}
_RULE_KEYS = {
    "script": frozenset({"allow_raw", "charset", "rewrite"}),
    "url": frozenset({"allow_raw", "schemes", "allow_relative", "rewrite"}),
    "html": frozenset({"allow_raw", "tags", "rewrite"}),
}


def parse_policy(name, rules=None):
    """Return the canonical form of one policy."""
    if not isinstance(name, str) or not _POLICY_NAME_RE.match(name):
        raise ValueError(CODE_INVALID_POLICY)
    if rules is None:
        rules = {}
    if not isinstance(rules, Mapping):
        raise ValueError(CODE_INVALID_POLICY)
    for key in rules:
        if key not in SINKS:
            raise ValueError(CODE_INVALID_RULE)
    parsed = {}
    for sink in SINKS:
        supplied = rules.get(sink)
        if supplied is None:
            parsed[sink] = _DEFAULTS[sink]()
        elif not isinstance(supplied, Mapping):
            raise ValueError(CODE_INVALID_RULE)
        else:
            parsed[sink] = _normalize_rule(sink, supplied)
    return {"name": name, "rules": parsed}


def _normalize_rule(sink, supplied):
    for key in supplied:
        if key not in _RULE_KEYS[sink]:
            raise ValueError(CODE_INVALID_RULE)
    rule = _DEFAULTS[sink]()
    if "allow_raw" in supplied:
        if not isinstance(supplied["allow_raw"], bool):
            raise ValueError(CODE_INVALID_RULE)
        rule["allow_raw"] = supplied["allow_raw"]
    if "rewrite" in supplied:
        rewrite = supplied["rewrite"]
        if rewrite is not None and not callable(rewrite):
            raise ValueError(CODE_INVALID_RULE)
        rule["rewrite"] = rewrite
    if sink == "script" and "charset" in supplied:
        charset = supplied["charset"]
        if charset is not None and (not isinstance(charset, str) or not charset):
            raise ValueError(CODE_INVALID_RULE)
        rule["charset"] = charset
    if sink == "url":
        if "schemes" in supplied:
            rule["schemes"] = _normalize_schemes(supplied["schemes"])
        if "allow_relative" in supplied:
            if not isinstance(supplied["allow_relative"], bool):
                raise ValueError(CODE_INVALID_RULE)
            rule["allow_relative"] = supplied["allow_relative"]
    if sink == "html" and "tags" in supplied:
        rule["tags"] = _normalize_tags(supplied["tags"])
    return rule


def _normalize_schemes(value):
    if isinstance(value, str) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(CODE_INVALID_RULE)
    schemes = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(CODE_INVALID_RULE)
        token = item.strip().lower()
        if not _SCHEME_RE.match(token):
            raise ValueError(CODE_INVALID_RULE)
        if token not in schemes:
            schemes.append(token)
    if not schemes:
        raise ValueError(CODE_INVALID_RULE)
    return tuple(schemes)


def _normalize_tags(value):
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, (list, tuple)):
        items = []
        for entry in value:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise ValueError(CODE_INVALID_RULE)
            items.append((entry[0], entry[1]))
    else:
        raise ValueError(CODE_INVALID_RULE)
    pairs = []
    for tag, attrs in items:
        if not isinstance(tag, str) or not _TAG_RE.match(tag):
            raise ValueError(CODE_INVALID_RULE)
        if attrs is None:
            attrs = ()
        if isinstance(attrs, str) or not isinstance(
            attrs, (list, tuple, set, frozenset)
        ):
            raise ValueError(CODE_INVALID_RULE)
        names = []
        for attr in attrs:
            if not isinstance(attr, str) or not _ATTR_RE.match(attr):
                raise ValueError(CODE_INVALID_RULE)
            names.append(attr)
        pairs.append((tag, tuple(sorted(set(names)))))
    pairs.sort()
    return tuple(pairs)


def create_policy(name, rules, registry):
    """Parse a policy and register it under its name.

    A name may only be registered once per registry.  Duplicate registration
    raises a fixed error code and leaves the registry untouched.
    """
    policy = parse_policy(name, rules)
    if not isinstance(registry, dict):
        raise ValueError(CODE_INVALID_POLICY)
    if policy["name"] in registry:
        raise ValueError(CODE_DUPLICATE_POLICY)
    registry[policy["name"]] = policy
    return policy


def _strict_default_policy():
    """The default policy: deny raw scripts, http(s) URLs only, no markup."""
    return {
        "name": "default",
        "rules": {
            "script": _default_script(),
            "url": _default_url(),
            "html": _default_html(),
        },
    }


def _resolve_policy(policy):
    if policy is None:
        return _strict_default_policy()
    if isinstance(policy, Mapping):
        return parse_policy(policy.get("name", "default"), policy.get("rules", {}))
    raise ValueError(CODE_INVALID_POLICY)


def _charset_ok(value, charset):
    # No declared charset means no character restriction; otherwise every
    # single character, not just alphanumerics, must be in the charset.
    if charset is None:
        return True
    allowed = frozenset(charset)
    return all(char in allowed for char in value)


def _has_whitespace_or_control(value):
    for char in value:
        code = ord(char)
        if char in _WHITESPACE or char.isspace() or code < 0x20 or code == 0x7F:
            return True
    return False


def _url_ok(value, rule):
    if not value:
        return False
    if _has_whitespace_or_control(value):
        return False
    if value.startswith("//"):
        return False
    match = _ABS_URL_RE.match(value)
    if match is not None:
        # Scheme comparison is case insensitive.
        return match.group(1).lower() in rule["schemes"]
    # No scheme: it is a relative address, allowed only when the rule says so.
    return bool(rule["allow_relative"])


def _tags_lookup(tags):
    lookup = {}
    for tag, attrs in tags:
        lookup[tag] = frozenset(attrs)
    return lookup


def _parse_attrs(text):
    attrs = {}
    index = 0
    size = len(text)
    while index < size:
        while index < size and text[index] in " \t\r\n":
            index += 1
        if index >= size:
            break
        match = _ATTR_START_RE.match(text, index)
        if match is None:
            raise ValueError(CODE_SANITIZE_FAILED)
        name = match.group(0).lower()
        index = match.end()
        while index < size and text[index] in " \t\r\n":
            index += 1
        # Every attribute must be of the form name="value"; bare attributes
        # and unquoted values are rejected.
        if index >= size or text[index] != "=":
            raise ValueError(CODE_SANITIZE_FAILED)
        index += 1
        while index < size and text[index] in " \t\r\n":
            index += 1
        if index >= size or text[index] not in "\"'":
            raise ValueError(CODE_SANITIZE_FAILED)
        quote = text[index]
        close = text.find(quote, index + 1)
        if close < 0:
            raise ValueError(CODE_SANITIZE_FAILED)
        attr_value = text[index + 1:close]
        index = close + 1
        for char in attr_value:
            code = ord(char)
            if char in "<>" or code < 0x20 or code == 0x7F:
                raise ValueError(CODE_SANITIZE_FAILED)
        if name in attrs:
            raise ValueError(CODE_SANITIZE_FAILED)
        attrs[name] = attr_value
    return attrs


def _parse_html(value, tags):
    lookup = _tags_lookup(tags)
    output = []
    stack = []
    index = 0
    size = len(value)
    while index < size:
        if value[index] != "<":
            stop = value.find("<", index)
            if stop < 0:
                stop = size
            text = value[index:stop]
            for char in text:
                code = ord(char)
                # Tab, LF and CR are ordinary text whitespace; every other
                # control character (including DEL) is rejected.
                if (code < 0x20 and char not in "\t\n\r") or code == 0x7F:
                    raise ValueError(CODE_SANITIZE_FAILED)
            output.append(text)
            index = stop
            continue
        end = value.find(">", index + 1)
        if end < 0:
            raise ValueError(CODE_SANITIZE_FAILED)
        inner = value[index + 1:end]
        index = end + 1
        if not inner:
            raise ValueError(CODE_SANITIZE_FAILED)
        closing = inner.startswith("/")
        body = inner[1:] if closing else inner
        self_closing = False
        if not closing and body.endswith("/"):
            self_closing = True
            body = body[:-1]
        consumed = body.lstrip()
        match = _TAG_START_RE.match(consumed)
        if match is None:
            raise ValueError(CODE_SANITIZE_FAILED)
        name = match.group(1).lower()
        rest = consumed[match.end():]
        if name not in lookup:
            raise ValueError(CODE_SANITIZE_FAILED)
        if closing:
            if rest.strip() or self_closing or name in _VOID_TAGS:
                raise ValueError(CODE_SANITIZE_FAILED)
            if not stack or stack[-1] != name:
                raise ValueError(CODE_SANITIZE_FAILED)
            stack.pop()
            output.append("</" + name + ">")
            continue
        attrs = _parse_attrs(rest)
        allowed = lookup[name]
        for attr in attrs:
            if attr not in allowed:
                raise ValueError(CODE_SANITIZE_FAILED)
        serialized = "<" + name
        for attr in sorted(attrs):
            serialized += ' %s="%s"' % (attr, attrs[attr])
        serialized += ">"
        output.append(serialized)
        if name not in _VOID_TAGS:
            stack.append(name)
    if stack:
        raise ValueError(CODE_SANITIZE_FAILED)
    return "".join(output)


def _html_ok(value, rule):
    try:
        _parse_html(value, tuple(rule["tags"]))
    except ValueError:
        return False
    return True


def check_sink(sink, value, policy=None):
    """Return whether a value may be written to one sink category."""
    # Sink names must match one of the three categories verbatim.
    if not isinstance(sink, str) or sink not in SINKS:
        raise ValueError(CODE_INVALID_SINK)
    category = sink
    resolved = _resolve_policy(policy)
    # A trusted value passes only at the sink whose category it was minted for.
    if isinstance(value, Trusted):
        return value.kind == category
    if not isinstance(value, str):
        return False
    rule = resolved["rules"][category]
    # Raw strings are writable only when the rule explicitly allows them.
    if not rule["allow_raw"]:
        return False
    if category == "script":
        return _charset_ok(value, rule["charset"])
    if category == "url":
        return _url_ok(value, rule)
    return _html_ok(value, rule)


def sanitize(value, policy=None):
    """Return a trusted html value or raise one fixed error code."""
    resolved = _resolve_policy(policy)
    rule = resolved["rules"]["html"]
    if isinstance(value, Trusted):
        if value.kind != "html":
            raise ValueError(CODE_SANITIZE_FAILED)
        return Trusted("html", value.value)
    if not isinstance(value, str):
        raise ValueError(CODE_SANITIZE_FAILED)
    candidate = value
    rewrite = rule.get("rewrite")
    if rewrite is not None:
        try:
            candidate = rewrite(value)
        except Exception:
            raise ValueError(CODE_SANITIZE_FAILED) from None
        if not isinstance(candidate, str):
            raise ValueError(CODE_SANITIZE_FAILED)
    # Rewrite output is never trusted blindly: the full markup validation is
    # re-run on the rewritten candidate with the same rule.
    try:
        canonical = _parse_html(candidate, tuple(rule["tags"]))
    except ValueError:
        raise ValueError(CODE_SANITIZE_FAILED) from None
    return Trusted("html", canonical)


def batch_check(items):
    """Check independent items and return one boolean per item.

    Each item resolves its own policy from scratch; no policy is cached across
    items, so two same-named policies with different rules never contaminate
    each other and results match one-by-one calls exactly.
    """
    results = []
    for item in items or ():
        try:
            if not isinstance(item, Mapping):
                results.append(False)
                continue
            results.append(
                bool(
                    check_sink(
                        item.get("sink"), item.get("value"), item.get("policy")
                    )
                )
            )
        except Exception:  # noqa: BLE001 - per item isolation
            results.append(False)
    return results
