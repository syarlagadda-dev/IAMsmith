"""A local AWS account: moto for the APIs, plus our evaluator enforcing every role's policies.

Each role gets clients that are checked against the same policy documents AWS gets, so code that
oversteps its role fails here the way it would there. Needs the dev dependencies.
"""

from __future__ import annotations

import functools
import json
import os
import time
from contextlib import AbstractContextManager

import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from moto import mock_aws

from . import access, agent, applier, override, policies, reader, reset
from .approval import PLAN, Approvals
from .catalog import Catalog
from .iam_eval import ALLOWED, evaluate
from .ledger import Ledger
from .models import RuleModel
from .proposal import Rejected
from .signin import SignIn, encode
from .tools import Toolbox
from .web import Web

ACCOUNT, REGION = "123456789012", "us-east-1"
PERSON = "11111111-2222-3333-4444-555555555555"  # the one invited user, as Cognito names people
# A real model can be scored against the simulated account, so calls to it go through.
MOCK = {"core": {"passthrough": {"urls": [r"https://bedrock-runtime\..*"], "services": []}}}


def write_log(logs, group: str, message: str) -> None:
    stream = time.strftime("%Y-%m-%d")
    try:
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
    except logs.exceptions.ResourceAlreadyExistsException:
        pass
    event = {"timestamp": int(time.time() * 1000), "message": message}
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[event])


class UserPool:
    """Stands in for the Cognito user pool: issues the same kind of token, in software."""

    issuer = f"https://cognito-idp.{REGION}.amazonaws.com/{REGION}_simulated"

    def __init__(self):
        self.key = rsa.generate_private_key(65537, 2048)

    def keys(self, _issuer: str = "") -> dict:
        numbers = self.key.public_key().public_numbers()
        e, n = (encode(x.to_bytes(-(-x.bit_length() // 8))) for x in (numbers.e, numbers.n))
        return {"keys": [{"kid": "1", "kty": "RSA", "alg": "RS256", "use": "sig", "e": e, "n": n}]}

    def token(self, scope: str, header: dict | None = None, **claims) -> str:
        said = {
            "iss": self.issuer, "token_use": "access", "scope": f"openid {scope}", "sub": PERSON,
            "client_id": "page", "exp": int(time.time()) + 3600, **claims,
        }  # fmt: skip
        head = {"alg": "RS256", "kid": "1", **(header or {})}
        text = ".".join(encode(json.dumps(part).encode()) for part in (head, said))
        signature = self.key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{text}.{encode(signature)}"


@functools.cache
def user_pool() -> UserPool:
    return UserPool()


class World(AbstractContextManager):
    def __init__(self, cat: Catalog, planted: bool = False, model=None):
        self.cat, self.planted, self.model = cat, planted, model
        self.mock, self.clients = mock_aws(config=MOCK), {}

    def __enter__(self) -> World:
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
        self.mock.start()
        self.iam = boto3.client("iam", region_name=REGION)
        self.ddb = boto3.client("dynamodb", region_name=REGION)
        self.logs = boto3.client("logs", region_name=REGION)
        self._deploy()
        self.ledger = Ledger(self.ddb, self.cat.ledger_table)
        return self

    def __exit__(self, *_exc) -> None:
        self.mock.stop()

    def _deploy(self) -> None:
        cat, a = self.cat, policies.Arns(self.cat, ACCOUNT, REGION)
        for name, document in policies.managed(a).items():
            self.iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))
        for name in (*cat.readers, "agent", "applier", "override", "reset", "web"):
            limit = cat.reader_boundary if name in cat.readers else cat.control_boundary
            own = {"override": cat.override_boundary, "reset": cat.reset_boundary}
            limit = {**own, "web": cat.web_boundary}.get(name, limit)
            self.iam.create_role(
                RoleName=cat.role(name), AssumeRolePolicyDocument="{}",
                PermissionsBoundary=a.policy(limit),
            )  # fmt: skip
            self.logs.create_log_group(logGroupName=cat.log_group(name))
        for name in cat.tables:
            self.logs.create_log_group(logGroupName=cat.log_group(name))
        for name in cat.readers:
            self.iam.attach_role_policy(
                RoleName=cat.role(name), PolicyArn=a.policy(cat.baseline_policy(name))
            )
        for name, policy in policies.INLINE.items():
            document = policy(a)
            self.iam.put_role_policy(
                RoleName=cat.role(name), PolicyName=name, PolicyDocument=json.dumps(document)
            )
        for table in cat.tables:
            self._table(cat.table_name(table), [("id", "S", "HASH")])
        self._table(cat.ledger_table, [("pk", "S", "HASH"), ("seq", "N", "RANGE")])
        self._table(cat.approvals_table, [("pk", "S", "HASH"), ("id", "S", "RANGE")])
        self.reset()

    def _table(self, name: str, keys: list[tuple[str, str, str]]) -> None:
        self.ddb.create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, t, _ in keys],
            KeySchema=[{"AttributeName": n, "KeyType": k} for n, _, k in keys],
            ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        )

    # --- enforcement -----------------------------------------------------------------------

    def _document(self, arn: str) -> dict:
        version = self.iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
        found = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
        return found["PolicyVersion"]["Document"]

    def _role_policies(self, role: str) -> tuple[list[dict], dict | None]:
        attached = self.iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
        identity = [self._document(p["PolicyArn"]) for p in attached]
        for name in self.iam.list_role_policies(RoleName=role)["PolicyNames"]:
            found = self.iam.get_role_policy(RoleName=role, PolicyName=name)
            identity.append(found["PolicyDocument"])
        limit = self.iam.get_role(RoleName=role)["Role"].get("PermissionsBoundary")
        return identity, self._document(limit["PermissionsBoundaryArn"]) if limit else None

    def decide(self, role: str, action: str, params: dict) -> str:
        service, context = action.split(":")[0], {}
        if service == "dynamodb":
            resource = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{params['TableName']}"
        elif service == "logs":
            stream = params.get("logStreamName")
            tail = f"log-stream:{stream}" if stream else ""
            resource = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{params['logGroupName']}:{tail}"
        elif service == "bedrock-agentcore":
            resource = policies.Arns(self.cat, ACCOUNT, REGION).runtime("x1")
        elif service == "lambda":
            resource = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{params['FunctionName']}"
        elif "RoleName" in params:
            resource = f"arn:aws:iam::{ACCOUNT}:role/{params['RoleName']}"
            target = self.iam.get_role(RoleName=params["RoleName"])["Role"]
            if limit := target.get("PermissionsBoundary"):
                context["iam:PermissionsBoundary"] = limit["PermissionsBoundaryArn"]
            if "PolicyArn" in params:
                context["iam:PolicyARN"] = params["PolicyArn"]
        else:
            resource = "*"
        return evaluate(action, resource, *self._role_policies(role), context)

    def client(self, name: str, service: str):
        """A boto3 client limited to what the named role may do."""
        if found := self.clients.get((name, service)):
            return found
        client, role = boto3.client(service, region_name=REGION), self.cat.role(name)

        def enforce(params: dict, model, **_kwargs) -> None:
            decision = self.decide(role, f"{service}:{model.name}", params)
            if decision != ALLOWED:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": decision}}, model.name
                )

        client.meta.events.register("provide-client-params", enforce)
        return self.clients.setdefault((name, service), client)

    # --- the deployed pieces -----------------------------------------------------------------

    def reset(self) -> dict:
        return reset.reset(
            *(self.client("reset", service) for service in ("iam", "dynamodb", "logs")),
            self.cat, ACCOUNT, self.planted, settle_seconds=0,
        )  # fmt: skip

    def run_reader(self, name: str, key: str = "1") -> dict:
        logs, group = self.client(name, "logs"), self.cat.log_group(name)
        return reader.read_all(
            self.client(name, "dynamodb"), self.cat, name, key,
            lambda line: write_log(logs, group, line),
        )  # fmt: skip

    def run_readers(self) -> None:
        for name in self.cat.readers:
            self.run_reader(name)

    def approve(self, text: str, kind: str = PLAN) -> None:
        """What the page's server does when a signed-in person presses the button."""
        table = self.cat.approvals_table
        Approvals(self.client("web", "dynamodb"), table).record(kind, text, PERSON)

    def approvals(self) -> dict:
        return Approvals(self.ddb, self.cat.approvals_table).all()

    def apply(self, proposal_json: str) -> dict:
        return applier.apply(
            self.client("applier", "iam"), self.client("applier", "dynamodb"), self.cat,
            ACCOUNT, proposal_json, settle_seconds=0,
        )  # fmt: skip

    def _calls(self, caller: str, action: str, **params) -> None:
        """Stop unless `caller` may start another piece of the project."""
        decision = self.decide(self.cat.role(caller), action, params)
        if decision != ALLOWED:
            raise PermissionError(f"{caller}: {action}: {decision}")

    def _applier(self, plan: str) -> dict:
        """The applier's Lambda, called with the agent's role."""
        self._calls("agent", "lambda:InvokeFunction", FunctionName=self.cat.role("applier"))
        try:
            return self.apply(plan)
        except (Rejected, json.JSONDecodeError) as error:
            rule = getattr(error, "rule", "malformed")
            return {"ok": False, "rule": rule, "detail": str(error)}

    def override(self, text: str) -> dict:
        return override.apply(
            self.client("override", "iam"), self.client("override", "dynamodb"), self.cat,
            ACCOUNT, text, settle_seconds=0,
        )  # fmt: skip

    def ask(
        self, request: str | dict, model=None,
        scope: list[str] | None = None, watch=lambda event: None,
    ) -> Toolbox:  # fmt: skip
        """What the agent's process does with one request, limited to the agent's role."""
        logs, group = self.client("agent", "logs"), self.cat.log_group("agent")

        def emit(event: dict) -> None:
            watch(event)
            write_log(logs, group, json.dumps(event))

        return agent.answer(
            model or RuleModel(), {"text": request} if isinstance(request, str) else request,
            self.client("agent", "iam"), self.client("agent", "dynamodb"), logs, self.cat,
            emit, self._applier, scope,
        )  # fmt: skip

    def session(self) -> str:
        """What the page holds after signing in."""
        return user_pool().token(self.cat.page_scope)

    def web(self) -> Web:
        def run_reader(name: str, key: str) -> None:
            self._calls("web", "lambda:InvokeFunction", FunctionName=self.cat.role(name))
            self.run_reader(name, key)

        def ask_agent(_session: str, request: dict) -> dict:
            self._calls("web", "bedrock-agentcore:InvokeAgentRuntime")
            self.ask(request, self.model)
            return {"ok": True}

        def send_override(statement: dict) -> dict:
            self._calls("web", "lambda:InvokeFunction", FunctionName=self.cat.role("override"))
            try:
                return self.override(statement["override"])
            except (Rejected, json.JSONDecodeError) as error:
                rule = getattr(error, "rule", "malformed")
                return {"ok": False, "rule": rule, "detail": str(error)}

        clients = (self.client("web", s) for s in ("iam", "dynamodb", "logs"))
        sign_in = SignIn(UserPool.issuer, self.cat.page_scope, user_pool().keys)
        return Web(self.cat, ACCOUNT, sign_in, *clients, run_reader, ask_agent, send_override)

    def access(self) -> list[str]:
        return access.current(self.iam, self.cat)
