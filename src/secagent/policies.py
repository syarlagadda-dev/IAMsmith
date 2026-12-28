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

    def user_pools(self) -> str:
        """Cognito names user pools at random, so this covers every pool in the account."""
        return f"arn:aws:cognito-idp:{self.region}:{self.account}:userpool/*"

    @property
    def site(self) -> str:
        return f"arn:aws:s3:::{self.cat.prefix}-site-{self.account}"

    @property
    def code(self) -> str:
        return f"arn:aws:s3:::{self.cat.prefix}-code-{self.account}"

    def runtime(self, tail: str = "*") -> str:
        """The agent on AgentCore. AWS adds a random ending to its name, hence the wildcard."""
        base = f"arn:aws:bedrock-agentcore:{self.region}:{self.account}:runtime"
        return f"{base}/{self.cat.runtime}-{tail}"

    def runtime_logs(self) -> str:
        base = f"arn:aws:logs:{self.region}:{self.account}:log-group"
        return f"{base}:{self.cat.runtime_logs}*"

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
    """The agent looks, asks one model, writes its own log, and may call the applier.

    Calling the applier is safe to allow because the applier acts only on a plan that a person
    approved, and the agent cannot write approvals. It cannot change access itself either.
    """
    cat = a.cat
    managed = [r for r, level in cat.readers.items() if level <= cat.agent_clearance]
    tables = [t for t, level in cat.tables.items() if level <= cat.agent_rows]
    logged = [t for t, level in cat.tables.items() if level <= cat.agent_clearance]
    allows = [
        _allow("SampleRows", ["dynamodb:Scan"], [a.table(t) for t in tables]),
        _allow("ReadLogs", ["logs:FilterLogEvents"],
               [a.logs(n) for n in (*managed, *logged, "agent")]),
        _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], [a.role(r) for r in cat.readers]),
        _allow("AskModel", ["bedrock:InvokeModel"], [a.model()]),
        _allow("ReadLedger", ["dynamodb:Query"], [a.table("ledger")]),
        _allow("CallApplier", ["lambda:InvokeFunction"], [a.function("applier")]),
        _allow("WriteOwnLog", LOG_WRITE, [a.logs("agent")]),
        _allow("WriteCrashLog", [*LOG_WRITE, "logs:DescribeLogStreams"], [a.runtime_logs()]),
    ]  # fmt: skip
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
            _allow("CheckApproval", ["dynamodb:GetItem"], [a.table("approvals")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("applier")]),
        ]
    )


def control_boundary(a: Arns) -> dict:
    """Ceiling for the agent and applier roles: together, what the two need and nothing more."""
    both = agent(a)["Statement"] + applier(a)["Statement"]
    allows = [s for s in both if s["Effect"] == "Allow"]
    return _doc([{**s, "Sid": f"{s['Sid']}{i}"} for i, s in enumerate(allows)])


def override(a: Arns) -> dict:
    """May attach any table's read policy to any of the Lambdas, which is the point of it.

    AWS cannot check the person's approval, so if this function's code were hijacked it could give
    the Lambdas read access to all three tables. It could not revoke, touch any other role or
    policy, or write the approval that its ledger entry needs, so the audit would show it.
    """
    cat = a.cat
    readers = [a.role(r) for r in cat.readers]
    return _doc(
        [
            _allow("GrantAnyTable", ["iam:AttachRolePolicy"], readers,
                   StringEquals={"iam:PermissionsBoundary": a.policy(cat.reader_boundary)},
                   ArnEquals={"iam:PolicyARN": [a.read_policy(t) for t in cat.tables]}),
            _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], readers),
            _allow("AppendLedger", ["dynamodb:PutItem", "dynamodb:Query"], [a.table("ledger")]),
            _allow("CheckApproval", ["dynamodb:GetItem"], [a.table("approvals")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("override")]),
        ]
    )  # fmt: skip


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
            _allow("WriteLogs", LOG_WRITE, [a.logs(n) for n in ("reset", *cat.tables)]),
        ]
    )


def web(a: Arns) -> dict:
    """The page's server: look, run the Lambdas, talk to the agent, and record approvals.

    No other role can write an approval. This one cannot change access or reach the applier, so an
    approved plan still goes through the agent and the applier. It may call the override function,
    which acts only on an approved exception.
    """
    cat = a.cat
    readers = [a.role(r) for r in cat.readers]
    looks = ["iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRole"]
    return _doc(
        [
            _allow("SeeAccess", looks, readers),
            _allow("ReadLogs", ["logs:FilterLogEvents"],
                   [a.logs(n) for n in (*cat.readers, *cat.tables, "agent")]),
            _allow("ReadLedger", ["dynamodb:Query"], [a.table("ledger")]),
            _allow("RecordApprovals", ["dynamodb:PutItem", "dynamodb:Query"],
                   [a.table("approvals")]),
            _allow("RunReaders", ["lambda:InvokeFunction"], [a.function(r) for r in cat.readers]),
            _allow("PassOnOverride", ["lambda:InvokeFunction"], [a.function("override")]),
            _allow("TalkToAgent", ["bedrock-agentcore:InvokeAgentRuntime"], [a.runtime()]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("web")]),
        ]
    )  # fmt: skip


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
                  "lambda:ListTags", "lambda:GetPolicy", "lambda:GetFunctionUrlConfig"],
    "Budget": ["budgets:ViewBudget", "budgets:ListTagsForResource"],
}  # fmt: skip


def _deployed(a: Arns) -> dict[str, list[str]]:
    cat = a.cat
    lambdas = [*cat.readers, "applier", "override", "reset", "web"]
    groups = [a.logs(n) for n in lambdas]
    named = f"arn:aws:logs:{a.region}:{a.account}:log-group:/{cat.prefix}/*"  # agent and tables
    return {
        "Roles": [a.role(n) for n in (*lambdas, "agent")],
        "Tables": [a.table(t) for t in (*cat.tables, "ledger", "approvals")],
        "Logs": [*(arn for g in groups for arn in (g, g[:-2])), named, a.runtime_logs()],
        "Functions": [a.function(n) for n in lambdas],
        "Budget": [f"arn:aws:budgets::{a.account}:budget/{cat.prefix}-tripwire"],
        "State": [f"arn:aws:s3:::{cat.prefix}-tfstate-{a.account}"],
    }


def _group(a: Arns) -> str:
    return f"arn:aws:resource-groups:{a.region}:{a.account}:group/{a.cat.prefix}"


def _front_door(a: Arns) -> list[str]:
    """CloudFront names things at random, so this covers every distribution in the account."""
    base = f"arn:aws:cloudfront::{a.account}"
    return [f"{base}:distribution/*", f"{base}:origin-access-control/*"]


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
            _allow("ReadSite", ["s3:Get*", "s3:List*"],
                   [arn for bucket in (a.site, a.code) for arn in (bucket, f"{bucket}/*")]),
            _allow("ReadAgent",
                   ["bedrock-agentcore:GetAgentRuntime", "bedrock-agentcore:ListTagsForResource"],
                   [a.runtime()]),
            _allow("ReadFrontDoor",
                   ["cloudfront:GetDistribution", "cloudfront:GetOriginAccessControl",
                    "cloudfront:ListTagsForResource"],
                   _front_door(a)),
            _allow("ReadSignIn",
                   ["cognito-idp:DescribeUserPool", "cognito-idp:GetUserPoolMfaConfig",
                    "cognito-idp:DescribeUserPoolClient", "cognito-idp:DescribeResourceServer",
                    "cognito-idp:DescribeManagedLoginBranding*",
                    "cognito-idp:ListTagsForResource"],
                   [a.user_pools()]),
            _allow("FindSignInPage", ["cognito-idp:DescribeUserPoolDomain"], ["*"]),
            _allow("ReadGroup", ["resource-groups:Get*"], [_group(a)]),
            _allow("ReadState", ["s3:GetObject"], [f"{arns['State'][0]}/terraform.tfstate"]),
        ]
    )  # fmt: skip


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
    baselines = {"iam:PolicyARN": [a.policy(cat.baseline_policy(r)) for r in cat.readers]}
    functions = [*cat.readers, "applier", "override", "reset", "web"]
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
            _allow("MaintainControl", ["iam:DeleteRolePolicy"], control),
            _allow("MaintainRoles",
                   ["iam:DeleteRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
                    "iam:TagRole", "iam:UntagRole"],
                   arns["Roles"]),
            _allow("PassRoles", ["iam:PassRole"], [a.role(n) for n in functions],
                   StringEquals=lambda_only),
            _allow("MaintainTables",
                   ["dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DeleteTable",
                    "dynamodb:TagResource", "dynamodb:UntagResource",
                    "dynamodb:UpdateTimeToLive"],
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
            _allow("WriteState", ["s3:PutObject"], [state, f"{state}.tflock"]),
            _allow("ReleaseLock", ["s3:GetObject", "s3:DeleteObject"], [f"{state}.tflock"]),
        ]
    )  # fmt: skip


def deploy_page(a: Arns) -> dict:
    """The rest of the deploy role, split off because IAM limits a policy's size.

    Covers the reset and override functions, the page with its server and sign-in, the agent on
    AgentCore, and the budget.
    """
    cat, web = a.cat, a.function("web")
    identities = f"arn:aws:bedrock-agentcore:{a.region}:{a.account}:workload-identity-directory"
    identity = f"{identities}/default/workload-identity/{cat.runtime}-*"
    agentcore_only = {"iam:PassedToService": "bedrock-agentcore.amazonaws.com"}

    def under(boundary: str) -> dict:
        return {"iam:PermissionsBoundary": a.policy(boundary)}

    create = ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy"]
    return _doc(
        [
            _allow("CreateReset", create, [a.role("reset")],
                   StringEquals=under(cat.reset_boundary)),
            _allow("CreateOverride", create, [a.role("override")],
                   StringEquals=under(cat.override_boundary)),
            _allow("CreateWeb", create, [a.role("web")], StringEquals=under(cat.web_boundary)),
            _allow("MaintainThose", ["iam:DeleteRolePolicy"],
                   [a.role(n) for n in ("override", "reset", "web")]),
            _allow("Reset", ["lambda:InvokeFunction"], [a.function("reset")]),
            _allow("OpenWeb",
                   ["lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig",
                    "lambda:DeleteFunctionUrlConfig", "lambda:AddPermission",
                    "lambda:RemovePermission"],
                   [web]),
            _allow("MaintainSite",
                   ["s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPolicy",
                    "s3:DeleteBucketPolicy", "s3:PutBucketPublicAccessBlock",
                    "s3:PutObject", "s3:DeleteObject", "s3:PutBucketTagging",
                    "s3:TagResource", "s3:UntagResource"],
                   [arn for bucket in (a.site, a.code) for arn in (bucket, f"{bucket}/*")]),
            _allow("CreateAgent", ["bedrock-agentcore:CreateAgentRuntime"], ["*"]),
            _allow("MaintainAgent",
                   ["bedrock-agentcore:UpdateAgentRuntime", "bedrock-agentcore:DeleteAgentRuntime",
                    "bedrock-agentcore:TagResource", "bedrock-agentcore:UntagResource"],
                   [a.runtime()]),
            # AgentCore registers one of these for every agent, on behalf of whoever creates it.
            _allow("RegisterAgent",
                   ["bedrock-agentcore:CreateWorkloadIdentity",
                    "bedrock-agentcore:DeleteWorkloadIdentity"],
                   [f"{identities}/default", identity]),
            _allow("PassAgentRole", ["iam:PassRole"], [a.role("agent")],
                   StringEquals=agentcore_only),
            _allow("MaintainBudget",
                   ["budgets:ModifyBudget", "budgets:TagResource", "budgets:UntagResource"],
                   _deployed(a)["Budget"]),
            _allow("CreateFrontDoor",
                   ["cloudfront:CreateDistribution", "cloudfront:CreateOriginAccessControl"],
                   ["*"]),
            _allow("MaintainFrontDoor",
                   ["cloudfront:UpdateDistribution", "cloudfront:DeleteDistribution",
                    "cloudfront:TagResource", "cloudfront:UntagResource",
                    "cloudfront:UpdateOriginAccessControl",
                    "cloudfront:DeleteOriginAccessControl"],
                   _front_door(a)),
            # The pool and its sign-in page, but not the people in it: no right to add a user, set a
            # password or list who is there.
            _allow("CreateSignIn", ["cognito-idp:CreateUserPool"], ["*"]),
            _allow("MaintainSignIn",
                   [f"cognito-idp:{verb}{what}" for what in
                    ("UserPoolClient", "UserPoolDomain", "ResourceServer", "ManagedLoginBranding")
                    for verb in ("Create", "Update", "Delete")]
                   + ["cognito-idp:UpdateUserPool", "cognito-idp:DeleteUserPool",
                      "cognito-idp:SetUserPoolMfaConfig", "cognito-idp:TagResource",
                      "cognito-idp:UntagResource"],
                   [a.user_pools()]),
            _allow("CreateGroup", ["resource-groups:CreateGroup"], ["*"]),
            _allow("MaintainGroup",
                   ["resource-groups:UpdateGroup", "resource-groups:UpdateGroupQuery",
                    "resource-groups:DeleteGroup", "resource-groups:Tag",
                    "resource-groups:Untag"],
                   [_group(a)]),
        ]
    )  # fmt: skip


def managed(a: Arns) -> dict[str, dict]:
    """Policies the setup script creates, by name. The pipeline can use but not edit them."""
    cat = a.cat
    return {
        cat.reader_boundary: reader_boundary(a),
        cat.control_boundary: control_boundary(a),
        cat.reset_boundary: reset(a),
        cat.override_boundary: override(a),
        cat.web_boundary: web(a),
        **{cat.read_policy(t): read_table(a, t) for t in cat.tables},
        **{cat.baseline_policy(r): reader_baseline(a, r) for r in cat.readers},
        cat.role("plan"): plan(a),
        cat.role("deploy"): deploy(a),
        cat.role("deploy-page"): deploy_page(a),
    }


INLINE = {"agent": agent, "applier": applier, "override": override, "reset": reset, "web": web}


def render_all(cat: Catalog) -> dict[str, str]:
    """Every policy file under infra/, by relative path."""
    a = Arns(cat, "${account_id}", "${region}")
    docs = {f"bootstrap/{name}.json": doc for name, doc in managed(a).items()}
    for name, policy in INLINE.items():
        docs[f"generated/{name}.json.tftpl"] = policy(a)
    return {path: json.dumps(doc, indent=2) + "\n" for path, doc in docs.items()}
