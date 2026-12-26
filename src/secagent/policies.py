"""Every IAM policy in the project, generated from the catalog.

There is one fixed policy per table, "may read this table". Granting access means attaching one
of them to a Lambda's role, and revoking means detaching it. Nobody writes policy text at
runtime, and IAM itself can then limit *which* policy may be attached to *which* role.

Terraform, the setup script, the local simulator and the proofs all use these functions, so what
is proved is what is deployed.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from .catalog import Catalog

READ_ACTIONS = ["dynamodb:GetItem", "dynamodb:Query"]
LOG_WRITE = ["logs:CreateLogStream", "logs:PutLogEvents"]


class Arns:
    def __init__(self, cat: Catalog, account: str, region: str):
        self.cat, self.account, self.region = cat, account, region

    def role(self, name: str) -> str:
        return f"arn:aws:iam::{self.account}:role/{self.cat.role(name)}"

    def policy(self, name: str) -> str:
        return f"arn:aws:iam::{self.account}:policy/{name}"

    def read_policy(self, table: str) -> str:
        return self.policy(self.cat.read_policy(table))

    def table(self, table: str) -> str:
        name = self.cat.table_name(table)
        return f"arn:aws:dynamodb:{self.region}:{self.account}:table/{name}"

    def logs(self, name: str) -> str:
        group = self.cat.log_group(name)
        return f"arn:aws:logs:{self.region}:{self.account}:log-group:{group}:*"

    def model(self) -> str:
        return f"arn:aws:bedrock:{self.region}::foundation-model/{self.cat.agent_model}"

    def function(self, name: str) -> str:
        return f"arn:aws:lambda:{self.region}:{self.account}:function:{self.cat.role(name)}"


def _doc(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


def _allow(sid: str, actions: list[str], arns: Iterable[str], **conditions) -> dict:
    statement = {"Sid": sid, "Effect": "Allow", "Action": actions, "Resource": list(arns)}
    return {**statement, "Condition": conditions} if conditions else statement


def _sid(name: str) -> str:
    return "".join(part.title() for part in name.split("-"))


def _only_on(allowing: list[dict]) -> dict:
    """Deny everything outside the resources that `allowing` mentions."""
    resources = sorted({arn for s in allowing for arn in s["Resource"]})
    return {"Sid": "DenyElsewhere", "Effect": "Deny", "Action": "*", "NotResource": resources}


# --- Readers --------------------------------------------------------------------------------


def read_table(a: Arns, table: str) -> dict:
    return _doc([_allow("ReadTable", READ_ACTIONS, [a.table(table)])])


def reader_baseline(a: Arns, reader: str) -> dict:
    """Each Lambda writes only to its own log group, so the group proves who wrote a line."""
    return _doc([_allow("WriteOwnLog", LOG_WRITE, [a.logs(reader)])])


def reader_boundary(a: Arns) -> dict:
    """The most any reader can ever do, whatever is attached to it.

    It spans all three tables, so that a Lambda can start with too much access and the logs show
    it. Clearance is enforced one step earlier, by what the applier may attach. The explicit Deny
    also stops a table policy that names a role session, which a missing Allow would not.
    """
    allows = [
        _allow("ReadTables", READ_ACTIONS, [a.table(t) for t in a.cat.tables]),
        _allow("WriteLogs", LOG_WRITE, [a.logs(r) for r in a.cat.readers]),
    ]
    return _doc([*allows, _only_on(allows)])


# --- Agent and applier ----------------------------------------------------------------------


def agent(a: Arns) -> dict:
    """The agent looks, asks one model and writes its own log. It cannot change anything."""
    cat = a.cat
    managed = [r for r, level in cat.readers.items() if level <= cat.agent_clearance]
    tables = [t for t, level in cat.tables.items() if level <= cat.agent_rows]
    allows = [
        _allow("SampleRows", ["dynamodb:Scan"], [a.table(t) for t in tables]),
        _allow("ReadLogs", ["logs:FilterLogEvents"], [a.logs(r) for r in managed]),
        _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], [a.role(r) for r in cat.readers]),
        _allow("AskModel", ["bedrock:InvokeModel"], [a.model()]),
        _allow("ReadLedger", ["dynamodb:Query"], [a.table("ledger")]),
        _allow("WriteOwnLog", LOG_WRITE, [a.logs("agent")]),
    ]
    return _doc([*allows, _only_on(allows)])


def applier(a: Arns) -> dict:
    """May attach a table's read policy only to Lambdas cleared for that table.

    This is AWS enforcing clearance, not our code: even a hijacked applier cannot attach
    "read admin-table" to client-reader. It may detach any of the read policies.
    """
    cat = a.cat
    bounded = {"iam:PermissionsBoundary": a.policy(cat.reader_boundary)}
    grants = []
    for reader in cat.readers:
        if cleared := [t for t in cat.tables if cat.cleared(f"{reader}/{t}")]:
            grants.append(
                _allow(
                    f"Grant{_sid(reader)}",
                    ["iam:AttachRolePolicy"],
                    [a.role(reader)],
                    StringEquals=bounded,
                    ArnEquals={"iam:PolicyARN": [a.read_policy(t) for t in cleared]},
                )
            )
    readers = [a.role(r) for r in cat.readers]
    return _doc(
        [
            *grants,
            _allow(
                "Revoke",
                ["iam:DetachRolePolicy"],
                readers,
                StringEquals=bounded,
                ArnEquals={"iam:PolicyARN": [a.read_policy(t) for t in cat.tables]},
            ),
            _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], readers),
            _allow("AppendLedger", ["dynamodb:PutItem", "dynamodb:Query"], [a.table("ledger")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("applier")]),
        ]
    )


def control_boundary(a: Arns) -> dict:
    """Ceiling for the agent and applier roles: together, what the two need and nothing more."""
    both = agent(a)["Statement"] + applier(a)["Statement"]
    allows = [s for s in both if s["Effect"] == "Allow"]
    return _doc([{**s, "Sid": f"{s['Sid']}{i}"} for i, s in enumerate(allows)])


def reset(a: Arns) -> dict:
    """Puts the experiment back to its start. Runs on every Terraform apply, with no AI.

    It is the one role that can give a Lambda too much access, so AWS limits it to the exact
    starting access in the catalog. It cannot add anything else, whatever its code does.
    """
    cat = a.cat
    bounded = {"iam:PermissionsBoundary": a.policy(cat.reader_boundary)}
    plants = []
    for reader in cat.readers:
        if first := [t for t in cat.tables if f"{reader}/{t}" in cat.start]:
            plants.append(
                _allow(
                    f"Plant{_sid(reader)}",
                    ["iam:AttachRolePolicy"],
                    [a.role(reader)],
                    StringEquals=bounded,
                    ArnEquals={"iam:PolicyARN": [a.read_policy(t) for t in first]},
                )
            )
    readers = [a.role(r) for r in cat.readers]
    return _doc(
        [
            *plants,
            _allow(
                "Revoke",
                ["iam:DetachRolePolicy"],
                readers,
                StringEquals=bounded,
                ArnEquals={"iam:PolicyARN": [a.read_policy(t) for t in cat.tables]},
            ),
            _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], readers),
            _allow(
                "RestoreRows",
                ["dynamodb:Scan", "dynamodb:PutItem", "dynamodb:DeleteItem"],
                [a.table(t) for t in cat.tables],
            ),
            _allow("AppendLedger", ["dynamodb:PutItem", "dynamodb:Query"], [a.table("ledger")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("reset")]),
        ]
    )


# --- Deployment -----------------------------------------------------------------------------

PLAN_READS = {
    "Roles": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
              "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
              "iam:ListRoleTags"],
    "Tables": ["dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups",
               "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource"],
    "Logs": ["logs:ListTagsForResource"],
    "Functions": ["lambda:GetFunction", "lambda:GetFunctionConfiguration",
                  "lambda:GetFunctionCodeSigningConfig", "lambda:ListVersionsByFunction",
                  "lambda:ListTags", "lambda:GetPolicy"],
    "Budget": ["budgets:ViewBudget", "budgets:ListTagsForResource"],
}  # fmt: skip


def _deployed(a: Arns) -> dict[str, list[str]]:
    cat = a.cat
    lambdas = [*cat.readers, "applier", "reset"]
    groups = [a.logs(n) for n in (*lambdas, "agent")]
    return {
        "Roles": [a.role(n) for n in (*lambdas, "agent")],
        "Tables": [a.table(t) for t in (*cat.tables, "ledger")],
        "Logs": [arn for g in groups for arn in (g, g[:-2])],
        "Functions": [a.function(n) for n in lambdas],
        "Budget": [f"arn:aws:budgets::{a.account}:budget/{cat.prefix}-tripwire"],
        "State": [f"arn:aws:s3:::{cat.prefix}-tfstate-{a.account}"],
    }


def plan(a: Arns) -> dict:
    """Pull requests: read settings and state. No table rows, no log contents, no changes."""
    arns = _deployed(a)
    setup = f"arn:aws:ssm:{a.region}:{a.account}:parameter/{a.cat.prefix}/*"
    return _doc(
        [
            *[_allow(f"Read{kind}", actions, arns[kind]) for kind, actions in PLAN_READS.items()],
            _allow("ListLogGroups", ["logs:DescribeLogGroups"], ["*"]),
            _allow("ReadSetup", ["ssm:GetParameter"], [setup]),
            _allow("FindState", ["s3:ListBucket"], arns["State"]),
            _allow("ReadState", ["s3:GetObject"], [f"{arns['State'][0]}/terraform.tfstate"]),
        ]
    )


def deploy(a: Arns) -> dict:
    """Runs on main, on top of `plan`: manage this project, under limits it cannot touch.

    It may attach only the log-writing baselines to readers, so a merge cannot grant table access.
    The nearest it comes is calling the reset function, which restores the starting access.
    """
    cat, arns = a.cat, _deployed(a)
    readers = [a.role(r) for r in cat.readers]
    control = [a.role("agent"), a.role("applier")]
    under_reader = {"iam:PermissionsBoundary": a.policy(cat.reader_boundary)}
    under_control = {"iam:PermissionsBoundary": a.policy(cat.control_boundary)}
    under_reset = {"iam:PermissionsBoundary": a.policy(cat.reset_boundary)}
    baselines = {"iam:PolicyARN": [a.policy(cat.baseline_policy(r)) for r in cat.readers]}
    lambda_only = {"iam:PassedToService": "lambda.amazonaws.com"}
    state = f"{arns['State'][0]}/terraform.tfstate"
    return _doc(
        [
            _allow("CreateReaders", ["iam:CreateRole", "iam:PutRolePermissionsBoundary"],
                   readers, StringEquals=under_reader),
            _allow("AttachBaselines", ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
                   readers, StringEquals=under_reader, ArnEquals=baselines),
            _allow("CreateControl",
                   ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy"],
                   control, StringEquals=under_control),
            _allow("CreateReset",
                   ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy"],
                   [a.role("reset")], StringEquals=under_reset),
            _allow("MaintainControl", ["iam:DeleteRolePolicy"], [*control, a.role("reset")]),
            _allow("MaintainRoles",
                   ["iam:DeleteRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
                    "iam:TagRole", "iam:UntagRole"],
                   arns["Roles"]),
            _allow("PassRoles", ["iam:PassRole"], [*readers, a.role("applier"), a.role("reset")],
                   StringEquals=lambda_only),
            _allow("MaintainTables",
                   ["dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DeleteTable",
                    "dynamodb:TagResource", "dynamodb:UntagResource"],
                   arns["Tables"]),
            _allow("MaintainLogGroups",
                   ["logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy",
                    "logs:TagResource", "logs:UntagResource"],
                   arns["Logs"]),
            _allow("MaintainFunctions",
                   ["lambda:CreateFunction", "lambda:UpdateFunctionCode",
                    "lambda:UpdateFunctionConfiguration", "lambda:DeleteFunction",
                    "lambda:TagResource", "lambda:UntagResource"],
                   arns["Functions"]),
            _allow("Reset", ["lambda:InvokeFunction"], [a.function("reset")]),
            _allow("MaintainBudget",
                   ["budgets:ModifyBudget", "budgets:TagResource", "budgets:UntagResource"],
                   arns["Budget"]),
            _allow("WriteState", ["s3:PutObject"], [state, f"{state}.tflock"]),
            _allow("ReleaseLock", ["s3:GetObject", "s3:DeleteObject"], [f"{state}.tflock"]),
        ]
    )  # fmt: skip


def managed(a: Arns) -> dict[str, dict]:
    """Policies the setup script creates, by name. The pipeline can use but not edit them."""
    cat = a.cat
    return {
        cat.reader_boundary: reader_boundary(a),
        cat.control_boundary: control_boundary(a),
        cat.reset_boundary: reset(a),
        **{cat.read_policy(t): read_table(a, t) for t in cat.tables},
        **{cat.baseline_policy(r): reader_baseline(a, r) for r in cat.readers},
        cat.role("plan"): plan(a),
        cat.role("deploy"): deploy(a),
    }


def render_all(cat: Catalog) -> dict[str, str]:
    """Every policy file under infra/, by relative path."""
    a = Arns(cat, "${account_id}", "${region}")
    docs = {f"bootstrap/{name}.json": doc for name, doc in managed(a).items()}
    docs["generated/agent.json.tftpl"] = agent(a)
    docs["generated/applier.json.tftpl"] = applier(a)
    docs["generated/reset.json.tftpl"] = reset(a)
    return {path: json.dumps(doc, indent=2) + "\n" for path, doc in docs.items()}
