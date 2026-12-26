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


# --- Deployment -----------------------------------------------------------------------------
# These are created once by infra/bootstrap.sh, run by a human. The pipeline cannot edit them,
# so a bad merge can break the project but cannot lift its limits.

GRANTING = ["iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy",
            "iam:PutRolePermissionsBoundary"]  # fmt: skip
PLAN_READS = {
    "role": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
             "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRoleTags"],
    "policy": ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"],
    "table": ["dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups",
              "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource",
              "dynamodb:GetResourcePolicy"],
    "logs": ["logs:ListTagsForResource"],
    "function": ["lambda:GetFunction", "lambda:GetFunctionConfiguration",
                 "lambda:GetFunctionCodeSigningConfig", "lambda:ListVersionsByFunction",
                 "lambda:ListTags", "lambda:GetPolicy"],
    "budget": ["budgets:ViewBudget", "budgets:ListTagsForResource"],
}  # fmt: skip


def _deploy_arns(cat: Catalog, account: str, region: str) -> dict[str, list[str]]:
    iam = f"arn:aws:iam::{account}"
    data = [_table_arn(f"{cat.prefix}-{t}", account, region) for t in (*cat.tables, "ledger")]
    groups = [r.name for r in cat.resources.values() if r.kind == "logs"]
    groups += [cat.agent_log_group, cat.applier_log_group]
    return {
        "role": [f"{iam}:role/{r}" for r in (cat.fetcher_role, cat.agent_role, cat.applier_role)],
        "policy": [f"{iam}:policy/{cat.fetcher_role}-baseline"],
        "table": sorted(data),
        "logs": sorted(
            arn
            for g in groups
            for arn in (_group_arn(g, account, region), _group_arn(g, account, region)[:-2])
        ),
        "function": [
            f"arn:aws:lambda:{region}:{account}:function:{n}"
            for n in (cat.fetcher_role, cat.applier_role)
        ],
        "budget": [f"arn:aws:budgets::{account}:budget/{cat.prefix}-tripwire"],
        "parameter": [f"arn:aws:ssm:{region}:{account}:parameter/{cat.prefix}/*"],
        "bucket": [f"arn:aws:s3:::{cat.prefix}-tfstate-{account}"],
    }


def control_boundary(cat: Catalog, account: str, region: str) -> dict:
    """Ceiling for the agent and applier roles: together, what the two need and nothing more."""
    both = agent(cat, account, region)["Statement"] + applier(cat, account, region)["Statement"]
    allows = [s for s in both if s["Effect"] == "Allow"]
    return _doc([{**s, "Sid": f"{s['Sid']}{i}"} for i, s in enumerate(allows)])


def plan(cat: Catalog, account: str, region: str) -> dict:
    """Before a deploy: read settings and state. No table rows, no log contents, no changes."""
    arns = _deploy_arns(cat, account, region)
    return _doc(
        [
            *[_allow(f"Read{k.title()}", v, arns[k]) for k, v in PLAN_READS.items()],
            _allow("ListLogGroups", ["logs:DescribeLogGroups"], ["*"]),
            _allow("ReadSetup", ["ssm:GetParameter"], arns["parameter"]),
            _allow("FindState", ["s3:ListBucket"], arns["bucket"]),
            _allow("ReadState", ["s3:GetObject"], [f"{arns['bucket'][0]}/terraform.tfstate"]),
        ]
    )


def deploy(cat: Catalog, account: str, region: str) -> dict:
    """Approved deploys, on top of `plan`: manage this project, under boundaries it cannot touch."""
    arns = _deploy_arns(cat, account, region)
    fetcher, *control = arns["role"]
    state = f"{arns['bucket'][0]}/terraform.tfstate"

    def grant_under(sid: str, roles: list[str], boundary: str) -> dict:
        arn = f"arn:aws:iam::{account}:policy/{boundary}"
        return {
            **_allow(sid, GRANTING, roles),
            "Condition": {"StringEquals": {"iam:PermissionsBoundary": arn}},
        }

    return _doc(
        [
            grant_under("BuildFetcherRole", [fetcher], cat.boundary_name),
            grant_under("BuildControlRoles", control, cat.control_boundary_name),
            _allow(
                "MaintainRoles",
                ["iam:DeleteRole", "iam:DeleteRolePolicy", "iam:DetachRolePolicy",
                 "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:TagRole", "iam:UntagRole"],
                arns["role"],
            ),
            _allow(
                "MaintainBaselinePolicy",
                ["iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion",
                 "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"],
                arns["policy"],
            ),
            {
                **_allow("PassRolesToLambda", ["iam:PassRole"], [fetcher, control[-1]]),
                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
            },
            _allow(
                "MaintainTables",
                ["dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DeleteTable",
                 "dynamodb:TagResource", "dynamodb:UntagResource",
                 "dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy"],
                arns["table"],
            ),
            _allow(
                "MaintainLogGroups",
                ["logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy",
                 "logs:TagResource", "logs:UntagResource"],
                arns["logs"],
            ),
            _allow(
                "MaintainFunctions",
                ["lambda:CreateFunction", "lambda:UpdateFunctionCode",
                 "lambda:UpdateFunctionConfiguration", "lambda:DeleteFunction",
                 "lambda:TagResource", "lambda:UntagResource"],
                arns["function"],
            ),
            _allow("MaintainBudget",
                   ["budgets:ModifyBudget", "budgets:TagResource", "budgets:UntagResource"],
                   arns["budget"]),
            _allow("WriteState", ["s3:PutObject"], [state, f"{state}.tflock"]),
            _allow("ReleaseLock", ["s3:GetObject", "s3:DeleteObject"], [f"{state}.tflock"]),
        ]
    )  # fmt: skip


def render_all(cat: Catalog) -> dict[str, str]:
    """Every policy file under infra/, by relative path."""
    where = ("${account_id}", "${region}")
    docs = {
        # Loaded by Terraform with templatefile().
        "generated/fetcher_baseline.json.tftpl": fetcher_baseline(cat, *where),
        "generated/agent.json.tftpl": agent(cat, *where),
        "generated/applier.json.tftpl": applier(cat, *where),
        # Created by a human with bootstrap.sh, out of the pipeline's reach.
        "bootstrap/fetcher-boundary.json": fetcher_boundary(cat, *where),
        "bootstrap/control-boundary.json": control_boundary(cat, *where),
        "bootstrap/plan.json": plan(cat, *where),
        "bootstrap/deploy.json": deploy(cat, *where),
    }
    for table in cat.tables:
        if policy := table_policy(cat, table, *where):
            docs[f"generated/table_{table}.json.tftpl"] = policy
    return {path: json.dumps(doc, indent=2) + "\n" for path, doc in docs.items()}
