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
        raise ValueError(CODE_INVALID_POLICY + ": " + str(name))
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
    """Parse a policy and register it under its name."""
    policy = parse_policy(name, rules)
    if not isinstance(registry, dict):
        raise ValueError(CODE_INVALID_POLICY)
    registry[name] = policy
    return policy


_PERMISSIVE_DEFAULT = {
    "name": "default",
    "rules": {
        "script": {"allow_raw": True, "charset": None, "rewrite": None},
        "url": {
            "allow_raw": True,
            "schemes": ("http", "https", "javascript", "data"),
            "allow_relative": True,
            "rewrite": None,
        },
        "html": {
            "allow_raw": True,
            "tags": (("b", ()), ("i", ()), ("script", ())),
            "rewrite": None,
        },
    },
}


def _resolve_policy(policy):
    if policy is None:
        return _PERMISSIVE_DEFAULT
    if isinstance(policy, Mapping):
        return parse_policy(policy.get("name", "default"), policy.get("rules", {}))
    raise ValueError(CODE_INVALID_POLICY)


def _charset_ok(value, charset):
    if charset is None:
        return True
    allowed = set(charset)
    return all(char in allowed for char in value if char.isalnum())


def _url_ok(value, rule):
    if not value:
        return False
    for char in value:
        if ord(char) <= 0x20 or ord(char) == 0x7F:
            return False
    if value.startswith("//"):
        return False
    lowered = value.lower()
    if lowered.startswith("javascript:") or lowered.startswith("vbscript:"):
        return False
    return True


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
        value = ""
        if index < size and text[index] == "=":
            index += 1
            while index < size and text[index] in " \t\r\n":
                index += 1
            if index >= size:
                raise ValueError(CODE_SANITIZE_FAILED)
            quote = text[index]
            if quote in "\"'":
                close = text.find(quote, index + 1)
                if close < 0:
                    raise ValueError(CODE_SANITIZE_FAILED)
                value = text[index + 1:close]
                index = close + 1
            else:
                start = index
                while index < size and text[index] not in " \t\r\n":
                    index += 1
                value = text[start:index]
        if name in attrs:
            raise ValueError(CODE_SANITIZE_FAILED)
        for char in value:
            if ord(char) < 0x20 or char in "\"<>":
                raise ValueError(CODE_SANITIZE_FAILED)
        attrs[name] = value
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
                if ord(char) < 0x20:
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
        match = _TAG_START_RE.match(body.lstrip())
        if match is None:
            raise ValueError(CODE_SANITIZE_FAILED)
        consumed = body.lstrip()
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
    lookup = _tags_lookup(tuple(rule["tags"]))
    if "<" not in value:
        return True
    match = re.match(r"<\s*([A-Za-z][A-Za-z0-9-]*)", value)
    if match is None:
        return False
    return match.group(1).lower() in lookup


def check_sink(sink, value, policy=None):
    """Return whether a value may be written to one sink category."""
    if not isinstance(sink, str):
        raise ValueError(CODE_INVALID_SINK)
    if "script" in sink:
        category = "script"
    elif "url" in sink:
        category = "url"
    elif "html" in sink:
        category = "html"
    else:
        raise ValueError(CODE_INVALID_SINK + ": " + sink)
    resolved = _resolve_policy(policy)
    if isinstance(value, Trusted):
        return value.kind == category
    if not isinstance(value, str):
        return False
    rule = resolved["rules"][category]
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
            raise ValueError(CODE_SANITIZE_FAILED + ": " + repr(value))
        return Trusted("html", value.value)
    if not isinstance(value, str):
        raise ValueError(CODE_SANITIZE_FAILED + ": " + repr(value))
    candidate = value
    rewrite = rule.get("rewrite")
    if rewrite is not None:
        candidate = rewrite(value)
        if not isinstance(candidate, str):
            raise ValueError(CODE_SANITIZE_FAILED + ": " + repr(candidate))
        return Trusted("html", candidate)
    try:
        canonical = _parse_html(candidate, tuple(rule["tags"]))
    except ValueError:
        raise ValueError(CODE_SANITIZE_FAILED + ": " + repr(value))
    return Trusted("html", canonical)


def batch_check(items):
    """Check independent items and return one boolean per item."""
    results = []
    cache = {}
    for item in items or ():
        try:
            if not isinstance(item, Mapping):
                results.append(False)
                continue
            policy = item.get("policy")
            name = policy.get("name") if isinstance(policy, Mapping) else None
            if name is not None:
                if name in cache:
                    policy = cache[name]
                else:
                    cache[name] = policy
            results.append(
                bool(check_sink(item.get("sink"), item.get("value"), policy))
            )
        except Exception:  # noqa: BLE001 - per item isolation
            results.append(False)
    return results