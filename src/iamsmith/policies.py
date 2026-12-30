"""Every IAM policy in the project, generated from the catalog.

There is one fixed policy per table, "may read this table". Granting access means attaching one
of them to a Lambda's role, and revoking means detaching it. Terraform does that from
infra/access.tf, and IAM itself limits *which* policy it may attach to *which* role.

Terraform, the setup script, the local simulator and the proofs all use these functions, so what
is proved is what is deployed.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from .catalog import Catalog

READ_ACTIONS = ["dynamodb:GetItem", "dynamodb:Query"]
OWN = ("collector", "repo-finder", "reset", "web")  # every Lambda but the readers
ASK_MODEL, WHICH_MODEL = "bedrock-mantle:CreateInference", "bedrock-mantle:Model"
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

    def topic(self) -> str:
        return f"arn:aws:sns:{self.region}:{self.account}:{self.cat.topic}"

    def rule(self) -> str:
        """What starts the daily check."""
        return f"arn:aws:events:{self.region}:{self.account}:rule/{self.cat.role('daily')}"

    def stream(self, table: str, name: str) -> str:
        """One log stream in a table's log."""
        return f"{self.logs(table)[:-1]}log-stream:{name}"

    def models(self, project: str = "*") -> str:
        """What Bedrock files a request under. Which model it is for is a condition, not an ARN."""
        return f"arn:aws:bedrock-mantle:{self.region}:{self.account}:project/{project}"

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

    def parameter(self, name: str) -> str:
        return f"arn:aws:ssm:{self.region}:{self.account}:parameter{name}"

    def runtime_logs(self) -> str:
        base = f"arn:aws:logs:{self.region}:{self.account}:log-group"
        return f"{base}:{self.cat.runtime_logs}*"

    def crash_logs(self) -> list[str]:
        """What the agent's process prints, on AgentCore or in a Lambda."""
        group = f"log-group:/aws/lambda/{self.cat.role('agent')}"
        return [self.runtime_logs(), f"arn:aws:logs:{self.region}:{self.account}:{group}:*"]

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


def _table_logs(a: Arns, readers: Iterable[str]) -> list[dict]:
    """Report attempts in the tables' logs, each Lambda under its own name."""
    tables = a.cat.tables
    return [
        _allow("StartStream", ["logs:CreateLogStream"], [a.logs(t) for t in tables]),
        _allow("ReportAttempts", ["logs:PutLogEvents"],
               [a.stream(t, r) for t in tables for r in readers]),
    ]  # fmt: skip


def reader_baseline(a: Arns, reader: str) -> dict:
    """In a table's log a Lambda writes only to the stream with its name, so that proves who wrote
    a line."""
    return _doc([_allow("WriteOwnLog", LOG_WRITE, [a.logs(reader)]), *_table_logs(a, [reader])])


def reader_boundary(a: Arns) -> dict:
    """The most any reader can ever do, whatever is attached to it.

    It spans all three tables, so that a Lambda can start with too much access and the logs show
    it, and so that a person can allow any of them. The explicit
    Deny also stops a table policy that names a role session, which a missing Allow would not.
    """
    allows = [
        _allow("ReadTables", READ_ACTIONS, [a.table(t) for t in a.cat.tables]),
        _allow("WriteLogs", LOG_WRITE, [a.logs(r) for r in a.cat.readers]),
        *_table_logs(a, a.cat.readers),
    ]
    return _doc([*allows, _only_on(allows)])


# --- Agent, reset and page ------------------------------------------------------------------


def agent(a: Arns) -> dict:
    """The agent asks the collector and one model, and keeps its own log.

    It can read no table, no permission and nobody else's log. What it proposes is a line in its own
    log. It can change nothing, and it cannot read the key that opens pull requests.
    """
    # AWS knows a Lambda without versions as "name" and as "name:$LATEST". The deny below has to
    # spare both, or it stops the call.
    collector = a.function("collector")
    allows = [
        _allow("AskCollector", ["lambda:InvokeFunction"], [collector, f"{collector}:$LATEST"]),
        _allow("AskModel", [ASK_MODEL], [a.models()], StringEquals={WHICH_MODEL: a.cat.model}),
        _allow("Remember", ["logs:FilterLogEvents", *LOG_WRITE], [a.logs("agent")]),
        _allow("WriteCrashLog", [*LOG_WRITE, "logs:DescribeLogStreams"], a.crash_logs()),
    ]
    return _doc([*allows, _only_on(allows)])


def collector(a: Arns) -> dict:
    """Reads the tables' logs and who can read what. No table rows, and it can change no access."""
    cat = a.cat
    return _doc(
        [
            _allow("ReadLogs", ["logs:FilterLogEvents"], [a.logs(t) for t in cat.tables]),
            _allow("SeeAccess", ["iam:ListAttachedRolePolicies"], [a.role(r) for r in cat.readers]),
            _allow("SeeDenies", ["dynamodb:GetResourcePolicy"], [a.table(t) for t in cat.tables]),
            _allow("KeepNotes", ["dynamodb:GetItem", "dynamodb:PutItem"], [a.table("state")]),
            _allow("SendAlerts", ["sns:Publish"], [a.topic()]),
            _allow("AskRepoFinder", ["lambda:InvokeFunction"], [a.function("repo-finder")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("collector")]),
        ]
    )


def finder(a: Arns) -> dict:
    """Reads Terraform code from public repositories, and nothing in AWS."""
    allows = [_allow("WriteOwnLog", LOG_WRITE, [a.logs("repo-finder")])]
    return _doc([*allows, _only_on(allows)])


def reset(a: Arns) -> dict:
    """Puts the rows back to their start, when somebody asks for it on the page. No AI, no IAM.

    It also writes the made-up past into the tables' logs, in streams that say so, and starts the
    collector at the end.
    """
    cat, logs = a.cat, [a.logs(t) for t in a.cat.tables]
    return _doc(
        [
            _allow(
                "RestoreRows",
                ["dynamodb:Scan", "dynamodb:PutItem", "dynamodb:DeleteItem"],
                [a.table(t) for t in cat.tables],
            ),
            _allow("WriteNotes", ["dynamodb:PutItem"], [a.table("state")]),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("reset")]),
            _allow("StartStream", ["logs:CreateLogStream"], logs),
            _allow(
                "WritePast", ["logs:PutLogEvents"], [a.stream(t, "made-up/*") for t in cat.tables]
            ),
            _allow("SeeThemArrive", ["logs:FilterLogEvents"], logs),
            _allow("StartCheck", ["lambda:InvokeFunction"], [a.function("collector")]),
        ]
    )


def web(a: Arns) -> dict:
    """The page's server: look, run the Lambdas, talk to the agent, and open pull requests.

    Nothing else in the project can read the GitHub App's key. This cannot change access: that
    takes a merge on GitHub, which the App is not allowed to do.
    """
    cat = a.cat
    readers = [a.role(r) for r in cat.readers]
    looks = ["iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRole"]
    key = a.parameter(cat.github_identity)
    return _doc(
        [
            _allow("SeeAccess", looks, readers),
            _allow("SeeDenies", ["dynamodb:GetResourcePolicy"], [a.table(t) for t in cat.tables]),
            _allow("ReadNotes", ["dynamodb:GetItem"], [a.table("state")]),
            _allow("ReadLogs", ["logs:FilterLogEvents"],
                   [a.logs(n) for n in (*cat.tables, "agent")]),
            _allow("ReadPage", ["s3:GetObject"], [f"{a.site}/*"]),
            _allow("RunFunctions", ["lambda:InvokeFunction"],
                   [a.function(n) for n in (*cat.readers, "reset", "collector")]),
            # The agent runs in one of two places, see infra/agent.tf.
            _allow("TalkToAgentInLambda", ["lambda:InvokeFunction"], [a.function("agent")]),
            _allow("TalkToAgent", ["bedrock-agentcore:InvokeAgentRuntime"], [a.runtime()]),
            _allow("ReadGitHubKey", ["ssm:GetParameter"], [key]),
            # Parameter Store encrypts it with a key of its own, whose id AWS picks.
            _allow("DecryptGitHubKey", ["kms:Decrypt"],
                   [f"arn:aws:kms:{a.region}:{a.account}:key/*"],
                   StringEquals={"kms:ViaService": f"ssm.{a.region}.amazonaws.com",
                                 "kms:EncryptionContext:PARAMETER_ARN": key}),
            _allow("WriteOwnLog", LOG_WRITE, [a.logs("web")]),
        ]
    )  # fmt: skip


# --- Deployment -----------------------------------------------------------------------------

PLAN_READS = {
    "Roles": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
              "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
              "iam:ListRoleTags"],
    "Tables": ["dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups",
               "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource",
               "dynamodb:GetResourcePolicy"],
    "Logs": ["logs:ListTagsForResource"],
    "Functions": ["lambda:GetFunction", "lambda:GetFunctionConfiguration",
                  "lambda:GetFunctionCodeSigningConfig", "lambda:ListVersionsByFunction",
                  "lambda:ListTags", "lambda:GetPolicy", "lambda:GetFunctionUrlConfig"],
    "Budget": ["budgets:ViewBudget", "budgets:ListTagsForResource"],
    "Alerts": ["sns:GetTopicAttributes", "sns:GetSubscriptionAttributes",
               "sns:ListTagsForResource"],
    "Schedule": ["events:DescribeRule", "events:ListTargetsByRule", "events:ListTagsForResource"],
}  # fmt: skip


def _deployed(a: Arns) -> dict[str, list[str]]:
    cat = a.cat
    lambdas = [*cat.readers, *OWN, "agent"]
    groups = f"arn:aws:logs:{a.region}:{a.account}:log-group"
    # The Lambdas' logs by their prefix, because spelling them out twice each is too long for IAM.
    mine = [f"{groups}:/aws/lambda/{cat.prefix}-*", f"{groups}:/{cat.prefix}/*"]
    return {
        "Roles": [a.role(n) for n in lambdas],
        "Tables": [a.table(t) for t in (*cat.tables, "state")],
        "Logs": [*mine, a.runtime_logs()],
        "Functions": [a.function(n) for n in lambdas],
        "Budget": [f"arn:aws:budgets::{a.account}:budget/{cat.prefix}-tripwire"],
        "Alerts": [a.topic(), f"{a.topic()}:*"],
        "Schedule": [a.rule()],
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
    setup = a.parameter(f"/{a.cat.prefix}/*")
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
            # Terraform lists the clients to find the one the sign-in page's look belongs to.
            _allow("ReadSignIn",
                   ["cognito-idp:DescribeUserPool", "cognito-idp:GetUserPoolMfaConfig",
                    "cognito-idp:DescribeUserPoolClient", "cognito-idp:ListUserPoolClients",
                    "cognito-idp:DescribeResourceServer",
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

    Which of the three tables each of the three Lambdas reads is decided by what gets merged, so it
    may attach those read policies, and write the denies on the tables. It can give the Lambdas'
    roles nothing else, whatever gets merged.
    """
    cat, arns = a.cat, _deployed(a)
    readers = [a.role(r) for r in cat.readers]
    agent_role = [a.role("agent")]
    under_reader = {"iam:PermissionsBoundary": a.policy(cat.reader_boundary)}
    under_agent = {"iam:PermissionsBoundary": a.policy(cat.agent_boundary)}
    grants = [a.read_policy(t) for t in cat.tables]
    grants += [a.policy(cat.baseline_policy(r)) for r in cat.readers]
    functions = [*cat.readers, *OWN, "agent"]
    lambda_only = {"iam:PassedToService": "lambda.amazonaws.com"}
    state = f"{arns['State'][0]}/terraform.tfstate"
    return _doc(
        [
            _allow("CreateReaders", ["iam:CreateRole", "iam:PutRolePermissionsBoundary"],
                   readers, StringEquals=under_reader),
            _allow("GrantAccess", ["iam:AttachRolePolicy"],
                   readers, StringEquals=under_reader, ArnEquals={"iam:PolicyARN": grants}),
            # Anything, so that it can also undo what somebody attached by hand.
            _allow("RevokeAccess", ["iam:DetachRolePolicy"], readers, StringEquals=under_reader),
            _allow("CreateAgentRole",
                   ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy"],
                   agent_role, StringEquals=under_agent),
            _allow("KeepAgentRole", ["iam:DeleteRolePolicy"], agent_role),
            _allow("KeepRoles",
                   ["iam:DeleteRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
                    "iam:TagRole", "iam:UntagRole"],
                   arns["Roles"]),
            _allow("PassRoles", ["iam:PassRole"], [a.role(n) for n in functions],
                   StringEquals=lambda_only),
            _allow("KeepTables",
                   ["dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DeleteTable",
                    "dynamodb:TagResource", "dynamodb:UntagResource"],
                   arns["Tables"]),
            _allow("DenyAccess",
                   ["dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy"],
                   [a.table(t) for t in cat.tables]),
            _allow("KeepLogGroups",
                   ["logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy",
                    "logs:TagResource", "logs:UntagResource"],
                   arns["Logs"]),
            _allow("KeepFunctions",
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

    Covers the collector with its schedule and alerts, the reset function,
    the page with its server and sign-in, the agent on AgentCore, and the budget.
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
            _allow("CreateCollector", create, [a.role("collector")],
                   StringEquals=under(cat.collector_boundary)),
            _allow("CreateRepoFinder", create, [a.role("repo-finder")],
                   StringEquals=under(cat.finder_boundary)),
            _allow("CreateWeb", create, [a.role("web")], StringEquals=under(cat.web_boundary)),
            _allow("KeepThose", ["iam:DeleteRolePolicy"],
                   [a.role(n) for n in OWN]),
            _allow("OpenWeb",
                   ["lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig",
                    "lambda:DeleteFunctionUrlConfig"],
                   [web]),
            _allow("LetCloudFrontAndTheScheduleIn",
                   ["lambda:AddPermission", "lambda:RemovePermission"],
                   [web, a.function("collector")]),
            _allow("KeepAlerts",
                   ["sns:CreateTopic", "sns:DeleteTopic", "sns:SetTopicAttributes",
                    "sns:Subscribe", "sns:Unsubscribe", "sns:TagResource", "sns:UntagResource"],
                   [a.topic()]),
            _allow("KeepSchedule",
                   ["events:PutRule", "events:DeleteRule", "events:PutTargets",
                    "events:RemoveTargets", "events:TagResource", "events:UntagResource"],
                   [a.rule()]),
            _allow("KeepSite",
                   ["s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPolicy",
                    "s3:DeleteBucketPolicy", "s3:PutBucketPublicAccessBlock",
                    "s3:PutObject", "s3:DeleteObject", "s3:PutBucketTagging",
                    "s3:TagResource", "s3:UntagResource"],
                   [arn for bucket in (a.site, a.code) for arn in (bucket, f"{bucket}/*")]),
            # An agent has no name yet while AWS checks these. Every agent comes with an endpoint.
            _allow("CreateAgent",
                   ["bedrock-agentcore:CreateAgentRuntime",
                    "bedrock-agentcore:CreateAgentRuntimeEndpoint",
                    "bedrock-agentcore:TagResource"],
                   ["*"]),
            _allow("KeepAgent",
                   ["bedrock-agentcore:UpdateAgentRuntime", "bedrock-agentcore:DeleteAgentRuntime",
                    "bedrock-agentcore:DeleteAgentRuntimeEndpoint",
                    "bedrock-agentcore:UntagResource"],
                   [a.runtime()]),
            # AgentCore registers one of these for every agent, on behalf of whoever creates it.
            _allow("RegisterAgent",
                   ["bedrock-agentcore:CreateWorkloadIdentity",
                    "bedrock-agentcore:DeleteWorkloadIdentity"],
                   [f"{identities}/default", identity]),
            _allow("PassAgentRole", ["iam:PassRole"], [a.role("agent")],
                   StringEquals=agentcore_only),
            _allow("KeepBudget",
                   ["budgets:ModifyBudget", "budgets:TagResource", "budgets:UntagResource"],
                   _deployed(a)["Budget"]),
            _allow("CreateFrontDoor",
                   ["cloudfront:CreateDistribution", "cloudfront:CreateOriginAccessControl"],
                   ["*"]),
            _allow("KeepFrontDoor",
                   ["cloudfront:UpdateDistribution", "cloudfront:DeleteDistribution",
                    "cloudfront:TagResource", "cloudfront:UntagResource",
                    "cloudfront:UpdateOriginAccessControl",
                    "cloudfront:DeleteOriginAccessControl"],
                   _front_door(a)),
            # The pool and its sign-in page, but not the people in it: no right to add a user, set a
            # password or list who is there.
            _allow("CreateSignIn", ["cognito-idp:CreateUserPool"], ["*"]),
            _allow("KeepSignIn",
                   [f"cognito-idp:{verb}{what}" for what in
                    ("UserPoolClient", "UserPoolDomain", "ResourceServer", "ManagedLoginBranding")
                    for verb in ("Create", "Update", "Delete")]
                   + ["cognito-idp:UpdateUserPool", "cognito-idp:DeleteUserPool",
                      "cognito-idp:SetUserPoolMfaConfig", "cognito-idp:TagResource",
                      "cognito-idp:UntagResource"],
                   [a.user_pools()]),
            _allow("CreateGroup", ["resource-groups:CreateGroup"], ["*"]),
            _allow("KeepGroup",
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
        cat.agent_boundary: agent(a),
        cat.collector_boundary: collector(a),
        cat.finder_boundary: finder(a),
        cat.reset_boundary: reset(a),
        cat.web_boundary: web(a),
        **{cat.read_policy(t): read_table(a, t) for t in cat.tables},
        **{cat.baseline_policy(r): reader_baseline(a, r) for r in cat.readers},
        cat.role("plan"): plan(a),
        cat.role("deploy"): deploy(a),
        cat.role("deploy-page"): deploy_page(a),
    }


INLINE = {
    "agent": agent,
    "collector": collector,
    "repo-finder": finder,
    "reset": reset,
    "web": web,
}


def render_all(cat: Catalog) -> dict[str, str]:
    """Every policy file under infra/, by relative path."""
    a = Arns(cat, "${account_id}", "${region}")
    docs = {f"bootstrap/{name}.json": doc for name, doc in managed(a).items()}
    for name, policy in INLINE.items():
        docs[f"generated/{name}.json.tftpl"] = policy(a)
    return {path: json.dumps(doc, indent=2) + "\n" for path, doc in docs.items()}
