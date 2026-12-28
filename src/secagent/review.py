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

from .catalog import Catalog

ATTACHMENTS = "aws_iam_role_policy_attachments_exclusive"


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
                     "index": resource.get("index"), "actions": change["actions"]}  # fmt: skip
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
    policies = {cat.read_policy(t): t for t in cat.tables}

    def tables(side: dict | None) -> set[str]:
        names = {arn.split("/")[-1] for arn in (side or {}).get("policy_arns") or []}
        return {policies.get(n, n) for n in names if n != cat.baseline_policy(reader)}

    lines = []
    for change in (c for c in changes if c["type"] == ATTACHMENTS):
        reader = change["index"]
        before, after = tables(change["before"]), tables(change["after"])
        for table in sorted(before | after):
            if (table in before) == (table in after):
                continue
            verb = "gains" if table in after else "loses"
            access = f"{reader}/{table}"
            known = access in cat.accesses
            fits = known and cat.cleared(access) == (table in after)
            note = "" if fits else " (**does not match the access chart**)"
            note = note if known or table in after else " (attached by hand)"
            lines.append(f"- {reader} {verb} {table}{note}")
    if lines:
        lines = ["**Who can read what**", "", *lines, ""]
    rows = [f"| `{c['address']}` | {' and '.join(c['actions'])} |" for c in changes]
    return "\n".join([
        *lines, "**What changes in AWS**", "", "| Resource | Change |", "| --- | --- |", *rows, "",
        f"Fingerprint of this plan: `{fingerprint(plan, account)}`", "",
        "After the merge, the deployment plans again and applies only if this is still the same.",
        "",
    ])  # fmt: skip
