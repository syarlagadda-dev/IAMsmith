"""Who can read what right now, according to IAM."""

from __future__ import annotations

from collections.abc import Iterable

from .catalog import Catalog


def attached(iam, cat: Catalog, name: str) -> list[str]:
    """Policy names attached to a role."""
    pages = iam.get_paginator("list_attached_role_policies").paginate(RoleName=cat.role(name))
    return [p["PolicyName"] for page in pages for p in page["AttachedPolicies"]]


def current(iam, cat: Catalog) -> list[str]:
    by_policy = {cat.read_policy(t): t for t in cat.tables}
    return sorted(
        f"{reader}/{by_policy[name]}"
        for reader in cat.readers
        for name in attached(iam, cat, reader)
        if name in by_policy
    )


def grant(iam, cat: Catalog, account: str, access: str) -> None:
    reader, table = access.split("/")
    arn = f"arn:aws:iam::{account}:policy/{cat.read_policy(table)}"
    iam.attach_role_policy(RoleName=cat.role(reader), PolicyArn=arn)


def revoke(iam, cat: Catalog, account: str, access: str) -> None:
    reader, table = access.split("/")
    arn = f"arn:aws:iam::{account}:policy/{cat.read_policy(table)}"
    iam.detach_role_policy(RoleName=cat.role(reader), PolicyArn=arn)


def matrix(cat: Catalog, granted: Iterable[str]) -> str:
    """A table for people: what each Lambda can read, and what does not fit its clearance."""
    granted = set(granted)
    width = max(len(name) for name in (*cat.readers, *cat.tables)) + 2
    lines = ["".ljust(width) + "".join(t.ljust(width) for t in cat.tables)]
    for reader in cat.readers:
        cells = []
        for table in cat.tables:
            access = f"{reader}/{table}"
            has, should = access in granted, cat.cleared(access)
            cells.append(("yes" if should else "EXCESS") if has else ("MISSING" if should else "-"))
        lines.append(reader.ljust(width) + "".join(c.ljust(width) for c in cells))
    return "\n".join(line.rstrip() for line in lines)
