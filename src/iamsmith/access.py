"""Who can read what: the file on main, and what is live in AWS.

Three things decide it, and all of them are in infra/access.json:

- allow: the tables whose read policy is attached to a Lambda's role
- deny: the Lambdas that a table's owner shuts out, in the table's own policy. A deny always wins.
- confirmed: access that a person looked at and wants, with the date, so nobody is asked again
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .catalog import Catalog

DENY_SID = "OwnerDenies"


@dataclass(frozen=True)
class Access:
    allow: frozenset[str]  # like "dev-reader/client-table"
    deny: frozenset[str]
    confirmed: dict[str, str] = field(default_factory=dict)  # access: date

    def works(self, access: str) -> bool:
        return access in self.allow and access not in self.deny


def parse(cat: Catalog, raw: object) -> Access:
    """Read the file's format. Anything unexpected is an error."""
    if not isinstance(raw, dict) or set(raw) != {"allow", "deny", "confirmed"}:
        raise ValueError("access needs allow, deny and confirmed, and nothing else")
    allow = {f"{r}/{t}" for r, tables in raw["allow"].items() for t in _names(tables)}
    deny = {f"{r}/{t}" for t, readers in raw["deny"].items() for r in _names(readers)}
    confirmed = dict(raw["confirmed"])
    if unknown := {*allow, *deny, *confirmed} - set(cat.accesses):
        raise ValueError(f"unknown access: {sorted(unknown)}")
    if not all(re.fullmatch(r"\d{4}-\d\d-\d\d", str(day)) for day in confirmed.values()):
        raise ValueError("a confirmation needs a date")
    return Access(frozenset(allow), frozenset(deny), confirmed)


def _names(value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("expected a list of names")
    return value


def to_json(cat: Catalog, a: Access) -> dict:
    return {
        "allow": {r: sorted(t for t in cat.tables if f"{r}/{t}" in a.allow) for r in cat.readers},
        "deny": {t: sorted(r for r in cat.readers if f"{r}/{t}" in a.deny) for t in cat.tables},
        "confirmed": dict(sorted(a.confirmed.items())),
    }


def write_file(cat: Catalog, a: Access) -> str:
    """One line per Lambda and table, so that a pull request is easy to read."""
    parts = []
    for name, values in to_json(cat, a).items():
        lines = [f"    {json.dumps(k)}: {json.dumps(v)}" for k, v in values.items()]
        inside = "{\n" + ",\n".join(lines) + "\n  }" if lines else "{}"
        parts.append(f"  {json.dumps(name)}: {inside}")
    return "{\n" + ",\n".join(parts) + "\n}\n"


# --- Live -----------------------------------------------------------------------------------


def attached(iam, cat: Catalog, name: str) -> list[str]:
    """Policy names attached to a role."""
    pages = iam.get_paginator("list_attached_role_policies").paginate(RoleName=cat.role(name))
    return [p["PolicyName"] for page in pages for p in page["AttachedPolicies"]]


def deny_policy(cat: Catalog, account: str, region: str, table: str, readers: list[str]) -> dict:
    """The policy on a table. main.tf writes the same one."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": DENY_SID,
                "Effect": "Deny",
                "Principal": "*",
                "Action": "dynamodb:*",
                "Resource": f"arn:aws:dynamodb:{region}:{account}:table/{cat.table_name(table)}",
                "Condition": {
                    "ArnEquals": {
                        "aws:PrincipalArn": [
                            f"arn:aws:iam::{account}:role/{cat.role(r)}" for r in sorted(readers)
                        ]
                    }
                },
            }
        ],
    }


def denied(ddb, cat: Catalog, account: str, table: str) -> tuple[set[str], bool]:
    """Which Lambdas a table shuts out, and whether its policy says only that."""
    arn = f"arn:aws:dynamodb:{ddb.meta.region_name}:{account}:table/{cat.table_name(table)}"
    try:
        policy = json.loads(ddb.get_resource_policy(ResourceArn=arn)["Policy"])
    except ddb.exceptions.ClientError as error:
        if error.response["Error"]["Code"] == "PolicyNotFoundException":
            return set(), True
        raise
    statements = policy["Statement"]
    found: set[str] = set()
    for s in statements if isinstance(statements, list) else [statements]:
        if s.get("Sid") == DENY_SID and s["Effect"] == "Deny":
            roles = s["Condition"]["ArnEquals"]["aws:PrincipalArn"]
            roles = roles if isinstance(roles, list) else [roles]
            names = {f"arn:aws:iam::{account}:role/{cat.role(r)}": r for r in cat.readers}
            found = {names[arn] for arn in roles if arn in names}
    own = deny_policy(cat, account, ddb.meta.region_name, table, sorted(found))
    return found, plain(statements) == plain(own["Statement"])


def plain(value: object) -> str:
    """AWS may return a list of one as a single value."""

    def flat(x):
        if isinstance(x, dict):
            return {k: flat(v) for k, v in x.items()}
        if isinstance(x, list):
            return flat(x[0]) if len(x) == 1 else sorted((flat(v) for v in x), key=str)
        return x

    return json.dumps(flat(value), sort_keys=True)


def current(iam, ddb, cat: Catalog, account: str, confirmed: dict[str, str]) -> Access:
    """What AWS says. The confirmations are only in the file, and come from the deployment."""
    policies = {cat.read_policy(t): t for t in cat.tables}
    allow = {
        f"{r}/{policies[name]}"
        for r in cat.readers
        for name in attached(iam, cat, r)
        if name in policies
    }
    deny = {f"{r}/{t}" for t in cat.tables for r in denied(ddb, cat, account, t)[0]}
    return Access(frozenset(allow), frozenset(deny), dict(confirmed))


def matrix(cat: Catalog, a: Access) -> str:
    """A table for people."""
    width = max(len(name) for name in (*cat.readers, *cat.tables)) + 4
    lines = ["".ljust(width) + "".join(t.ljust(width) for t in cat.tables)]
    for r in cat.readers:
        cells = []
        for t in cat.tables:
            has, shut = f"{r}/{t}" in a.allow, f"{r}/{t}" in a.deny
            cells.append(("CONFLICT" if shut else "yes") if has else "denied" if shut else "-")
        lines.append(r.ljust(width) + "".join(c.ljust(width) for c in cells))
    return "\n".join(line.rstrip() for line in lines)
