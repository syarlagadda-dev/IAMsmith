"""Deterministic compiler from the catalog to IAM policy documents.

The model never writes IAM JSON. It picks resource ids from a fixed list and this module
turns the approved set into a policy. The same functions feed Terraform, the applier, the
local simulator and the proofs, so what is proved is what is deployed.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from .catalog import Catalog, Resource

INLINE_POLICY_NAME = "secagent-managed-grants"
READ_ACTIONS = {
    "table": ["dynamodb:GetItem", "dynamodb:Query"],
    "logs": ["logs:FilterLogEvents"],
}
LOG_WRITE = ["logs:CreateLogStream", "logs:PutLogEvents"]


def _doc(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


def _allow(sid: str, actions: list[str], arns: list[str]) -> dict:
    return {"Sid": sid, "Effect": "Allow", "Action": actions, "Resource": arns}


def _arns(resources: Iterable[Resource], account: str, region: str) -> list[str]:
    return sorted(r.arn(account, region) for r in resources)


def _group_arn(name: str, account: str, region: str) -> str:
    return f"arn:aws:logs:{region}:{account}:log-group:{name}:*"


def _table_arn(name: str, account: str, region: str) -> str:
    return f"arn:aws:dynamodb:{region}:{account}:table/{name}"


def fetcher_grants(cat: Catalog, grants: Iterable[str], account: str, region: str) -> dict | None:
    """The only policy the applier ever writes. None means "remove the inline policy"."""
    chosen = [cat.resources[g] for g in sorted(set(grants))]
    statements = [
        _allow(f"Read{kind.title()}", READ_ACTIONS[kind], _arns(of_kind, account, region))
        for kind in ("table", "logs")
        if (of_kind := [r for r in chosen if r.kind == kind])
    ]
    return _doc(statements) if statements else None


def fetcher_baseline(cat: Catalog, account: str, region: str) -> dict:
    """Fixed permission to write logs. Writing "up" to a restricted log group reveals nothing."""
    logs = [r for r in cat.resources.values() if r.kind == "logs"]
    return _doc([_allow("WriteLogs", LOG_WRITE, _arns(logs, account, region))])


def fetcher_boundary(cat: Catalog, account: str, region: str) -> dict:
    """Hard ceiling on the fetcher, whatever its inline policy says.

    The Deny statements matter: a same-account resource policy that names a role *session*
    is not limited by the boundary's missing Allow, but an explicit Deny always wins.
    """
    within = [r for r in cat.resources.values() if r.level <= cat.ceiling]
    above_logs = [r for r in cat.resources.values() if r.kind == "logs" and r.level > cat.ceiling]
    all_logs = [r for r in cat.resources.values() if r.kind == "logs"]
    statements = [
        _allow(
            f"Read{kind.title()}UpToCeiling",
            READ_ACTIONS[kind],
            _arns([r for r in within if r.kind == kind], account, region),
        )
        for kind in ("table", "logs")
        if any(r.kind == kind for r in within)
    ]
    statements.append(_allow("WriteLogs", LOG_WRITE, _arns(all_logs, account, region)))
    statements.append(
        {
            "Sid": "DenyEverythingElse",
            "Effect": "Deny",
            "Action": "*",
            "NotResource": _arns({*within, *all_logs}, account, region),
        }
    )
    if above_logs:
        statements.append(
            {
                "Sid": "DenyReadingLogsAboveCeiling",
                "Effect": "Deny",
                "NotAction": LOG_WRITE,
                "Resource": _arns(above_logs, account, region),
            }
        )
    return _doc(statements)


def agent(cat: Catalog, account: str, region: str) -> dict:
    """The agent observes and writes its own log. It holds no permission to change anything."""
    readable = [r for r in cat.resources.values() if r.level <= cat.agent_clearance]
    tables = _arns([r for r in readable if r.kind == "table"], account, region)
    logs = _arns([r for r in readable if r.kind == "logs"], account, region)
    ledger = _table_arn(cat.ledger_table, account, region)
    own_log = _group_arn(cat.agent_log_group, account, region)
    return _doc(
        [
            _allow("SampleRows", ["dynamodb:Scan"], tables),
            _allow("ReadLogs", ["logs:FilterLogEvents"], logs),
            _allow("ReadLedger", ["dynamodb:Query"], [ledger]),
            _allow("WriteOwnLog", LOG_WRITE, [own_log]),
            {
                "Sid": "DenyEverythingElse",
                "Effect": "Deny",
                "Action": "*",
                "NotResource": sorted([*tables, *logs, ledger, own_log]),
            },
        ]
    )


def applier(cat: Catalog, account: str, region: str) -> dict:
    """Can edit inline policies on one role, and only while that role keeps its boundary."""
    role = f"arn:aws:iam::{account}:role/{cat.fetcher_role}"
    boundary = f"arn:aws:iam::{account}:policy/{cat.boundary_name}"
    return _doc(
        [
            {
                **_allow("EditFetcher", ["iam:PutRolePolicy", "iam:DeleteRolePolicy"], [role]),
                "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary}},
            },
            _allow("ReadFetcher", ["iam:GetRolePolicy"], [role]),
            _allow(
                "AppendLedger",
                ["dynamodb:PutItem", "dynamodb:Query"],
                [_table_arn(cat.ledger_table, account, region)],
            ),
            _allow("WriteOwnLog", LOG_WRITE, [_group_arn(cat.applier_log_group, account, region)]),
        ]
    )


def table_policy(cat: Catalog, table: str, account: str, region: str) -> dict | None:
    """Table-side backstop: refuse principals below the table's level even if a role is wrong."""
    resource = cat.resources[f"table:{table}"]
    barred = [
        f"arn:aws:iam::{account}:role/{role}"
        for role, clearance in (
            (cat.agent_role, cat.agent_clearance),
            (cat.fetcher_role, cat.ceiling),
        )
        if clearance < resource.level
    ]
    if not barred:
        return None
    return _doc(
        [
            {
                "Sid": "DenyBelowClearance",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "dynamodb:*",
                "Resource": resource.arn(account, region),
                "Condition": {"ArnEquals": {"aws:PrincipalArn": sorted(barred)}},
            }
        ]
    )


def render_all(cat: Catalog) -> dict[str, str]:
    """Files Terraform loads with templatefile()."""
    where = ("${account_id}", "${region}")
    docs = {
        "fetcher_baseline": fetcher_baseline(cat, *where),
        "fetcher_boundary": fetcher_boundary(cat, *where),
        "agent": agent(cat, *where),
        "applier": applier(cat, *where),
    }
    for table in cat.tables:
        if policy := table_policy(cat, table, *where):
            docs[f"table_{table}"] = policy
    return {f"{name}.json.tftpl": json.dumps(doc, indent=2) + "\n" for name, doc in docs.items()}
