"""Ties what gets applied to what was reviewed.

A pull request shows its Terraform plan, and this gives that plan a fingerprint: a hash of every
change it makes, with the old and new values. After the merge the pipeline plans again, and applies
only if the fingerprint is still the same. So if AWS changed in between, or the code did, it stops.

Terraform compares everything it manages with what is live, so this covers every Lambda and role in
the project, and not only the ones that the pull request is about.
"""

from __future__ import annotations

import hashlib
import json

from . import access
from .catalog import Catalog
from .iam_eval import as_list

ATTACHMENTS = "aws_iam_role_policy_attachments_exclusive"
TABLE_POLICY = "aws_dynamodb_resource_policy"


def _hide(value: object, sensitive: object) -> object:
    """Leave out what Terraform marks as sensitive, such as the email address for cost alerts."""
    if sensitive is True:
        return "(sensitive)"
    if isinstance(value, dict) and isinstance(sensitive, dict):
        return {k: _hide(v, sensitive.get(k)) for k, v in value.items()}
    if isinstance(value, list) and isinstance(sensitive, list):
        marks = [*sensitive, *[None] * (len(value) - len(sensitive))]
        return [_hide(v, mark) for v, mark in zip(value, marks, strict=True)]
    return value


def _changes(plan: dict) -> list[dict]:
    """Every change, in full. `terraform show -json` gives the plan."""
    found = []
    for resource in plan.get("resource_changes", []):
        change = resource["change"]
        if resource["mode"] == "managed" and change["actions"] != ["no-op"]:
            before, after = (_hide(change[side], change.get(f"{side}_sensitive")) or {}
                             for side in ("before", "after"))  # fmt: skip
            unknown = change.get("after_unknown") or {}
            # Values that stay the same are left out. AWS reports a few that vary by themselves.
            moved = {k for k in {*before, *after, *unknown}
                     if before.get(k) != after.get(k) or unknown.get(k)}  # fmt: skip
            sides = {name: {k: v for k, v in side.items() if k in moved}
                     for name, side in (("before", before), ("after", after))}  # fmt: skip
            about = {"address": resource["address"], "type": resource["type"],
                     "name": resource["name"], "index": resource.get("index"),
                     "actions": change["actions"]}  # fmt: skip
            found.append(about | sides | {"unknown": {k: unknown[k] for k in moved & set(unknown)}})
    return sorted(found, key=lambda c: c["address"])


def fingerprint(plan: dict, account: str) -> str:
    """The same for the same changes. Anyone can see it, so the account number is not in there."""
    text = json.dumps(_changes(plan), sort_keys=True)
    return hashlib.sha256(text.replace(account, "ACCOUNT").encode()).hexdigest()


def is_empty(plan: dict) -> bool:
    return not _changes(plan)


def describe(cat: Catalog, plan: dict, account: str) -> str:
    """What the plan does, for the pull request. Leaves out values, because anyone can read it."""
    changes = _changes(plan)
    if not changes:
        return "**This changes nothing in AWS.**\n"
    labels = {access.label(name): name for name in (*cat.readers, *cat.tables)}
    policies = {cat.read_policy(t): t for t in cat.tables}

    def tables(side: dict | None) -> set[str]:
        names = {arn.split("/")[-1] for arn in (side or {}).get("policy_arns") or []}
        return {policies.get(n, n) for n in names if n != cat.baseline_policy(reader)}

    def shut_out(side: dict | None) -> set[str]:
        """Which Lambdas a table's policy denies. Anything unexpected in it counts as well."""
        if not (text := (side or {}).get("policy")):
            return set()
        roles = {cat.role(r): r for r in cat.readers}
        try:
            (statement,) = json.loads(text)["Statement"]
            arns = as_list(statement["Condition"]["ArnEquals"]["aws:PrincipalArn"])
            names = {roles[arn.split("/")[-1]] for arn in arns}
            expected = access.deny_policy(cat, account, "us-east-1", table, sorted(names))
        except (KeyError, TypeError, ValueError):
            names = set()
        if names and access.plain([statement]) == access.plain(expected["Statement"]):
            return names
        return {"(something else, read the code)"}

    lines = []
    for change in changes:
        if change["type"] == ATTACHMENTS:
            reader = labels.get(change["name"], change["name"])
            before, after = tables(change["before"]), tables(change["after"])
            for name in sorted(before ^ after):
                by_hand = "" if name in cat.tables or name in after else " (attached by hand)"
                verb = "is allowed" if name in after else "is no longer allowed"
                lines.append(f"- {reader} {verb} to read {name}{by_hand}")
        elif change["type"] == TABLE_POLICY:
            table = labels.get(change["name"], change["name"])
            before, after = shut_out(change["before"]), shut_out(change["after"])
            lines += [f"- {table} now denies {name}" for name in sorted(after - before)]
            lines += [f"- {table} **no longer denies** {name}" for name in sorted(before - after)]
    if lines:
        lines = ["**Who can read what**", "", *lines, ""]
    rows = [f"| `{c['address']}` | {' and '.join(c['actions'])} |" for c in changes]
    return "\n".join([
        *lines, "**What changes in AWS**", "", "| Resource | Change |", "| --- | --- |", *rows, "",
        f"Fingerprint of this plan: `{fingerprint(plan, account)}`", "",
        "After the merge, the deployment plans again and applies only if this is still the same.",
        "",
    ])  # fmt: skip
