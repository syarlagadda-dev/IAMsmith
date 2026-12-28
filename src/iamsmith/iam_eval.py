"""A small, strict IAM evaluator for the subset of the language this project generates.

Used by the local simulator, because moto does not enforce permissions boundaries. Anything
outside the subset raises, so an unsupported construct can never be silently allowed.
`iamsmith verify-live` cross-checks this evaluator against AWS's own policy simulator.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

ALLOWED, IMPLICIT_DENY, EXPLICIT_DENY = "allowed", "implicitDeny", "explicitDeny"
_KNOWN_KEYS = {
    "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition",
}  # fmt: skip


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def glob_match(pattern: str, value: str) -> bool:
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value, re.DOTALL) is not None


def _any(patterns, value: str, fold: bool = False) -> bool:
    if fold:
        return any(glob_match(p.lower(), value.lower()) for p in as_list(patterns))
    return any(glob_match(p, value) for p in as_list(patterns))


def _conditions_hold(statement: dict, context: dict[str, str]) -> bool:
    for operator, tests in statement.get("Condition", {}).items():
        if operator not in ("StringEquals", "ArnEquals"):
            raise ValueError(f"unsupported condition operator {operator}")
        for key, expected in tests.items():
            if context.get(key) not in as_list(expected):
                return False
    return True


def statement_applies(statement: dict, action: str, resource: str, context: dict) -> bool:
    if unknown := set(statement) - _KNOWN_KEYS:
        raise ValueError(f"unsupported policy elements {unknown}")
    if "Action" in statement:
        action_ok = _any(statement["Action"], action, fold=True)
    else:
        action_ok = not _any(statement["NotAction"], action, fold=True)
    if "Resource" in statement:
        resource_ok = _any(statement["Resource"], resource)
    else:
        resource_ok = not _any(statement["NotResource"], resource)
    return action_ok and resource_ok and _conditions_hold(statement, context)


def _effects(policies: Iterable[dict], action: str, resource: str, context: dict) -> set[str]:
    return {
        s["Effect"]
        for p in policies
        for s in as_list(p["Statement"])
        if statement_applies(s, action, resource, context)
    }


def evaluate(
    action: str,
    resource: str,
    identity: Iterable[dict],
    boundary: dict | None = None,
    context: dict[str, str] | None = None,
    table: dict | None = None,
) -> str:
    """Decision for an IAM role in its own account. `table` is a table's own policy, which in this
    project only ever denies."""
    context = context or {}
    from_identity = _effects(identity, action, resource, context)
    from_boundary = _effects([boundary], action, resource, context) if boundary else {"Allow"}
    statements = [{**s} for s in as_list(table["Statement"])] if table else []
    if any(s.pop("Principal", None) != "*" or s["Effect"] != "Deny" for s in statements):
        raise ValueError("only denies for everyone are supported on a table")
    from_table = _effects([{"Statement": statements}], action, resource, context)
    if "Deny" in from_identity | from_boundary | from_table:
        return EXPLICIT_DENY
    if "Allow" in from_identity and "Allow" in from_boundary:
        return ALLOWED
    return IMPLICIT_DENY
