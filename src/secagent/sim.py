"""A local AWS account: moto for the APIs, plus our evaluator enforcing every role's policies.

Each role gets clients that are checked against the same policy documents AWS gets, so code that
oversteps its role fails here the way it would there. Needs the dev dependencies.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import AbstractContextManager

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from . import access, applier, policies, reader, reset
from .catalog import Catalog
from .iam_eval import ALLOWED, evaluate
from .ledger import Ledger

ACCOUNT, REGION = "123456789012", "us-east-1"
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


class World(AbstractContextManager):
    def __init__(self, cat: Catalog, planted: bool = False):
        self.cat, self.planted, self.mock = cat, planted, mock_aws(config=MOCK)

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
        for name in (*cat.readers, "agent", "applier", "reset"):
            limit = cat.reader_boundary if name in cat.readers else cat.control_boundary
            limit = cat.reset_boundary if name == "reset" else limit
            self.iam.create_role(
                RoleName=cat.role(name), AssumeRolePolicyDocument="{}",
                PermissionsBoundary=a.policy(limit),
            )  # fmt: skip
            self.logs.create_log_group(logGroupName=cat.log_group(name))
        for name in cat.readers:
            self.iam.attach_role_policy(
                RoleName=cat.role(name), PolicyArn=a.policy(cat.baseline_policy(name))
            )
        for name in ("agent", "applier", "reset"):
            document = getattr(policies, name)(a)
            self.iam.put_role_policy(
                RoleName=cat.role(name), PolicyName=name, PolicyDocument=json.dumps(document)
            )
        for table in cat.tables:
            self._table(cat.table_name(table), [("id", "S", "HASH")])
        self._table(cat.ledger_table, [("pk", "S", "HASH"), ("seq", "N", "RANGE")])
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
        """A boto3 client limited to what a reader, "agent", "applier" or "reset" may do."""
        client, role = boto3.client(service, region_name=REGION), self.cat.role(name)

        def enforce(params: dict, model, **_kwargs) -> None:
            decision = self.decide(role, f"{service}:{model.name}", params)
            if decision != ALLOWED:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": decision}}, model.name
                )

        client.meta.events.register("provide-client-params", enforce)
        return client

    # --- the deployed pieces -----------------------------------------------------------------

    def reset(self) -> dict:
        return reset.reset(
            self.client("reset", "iam"), self.client("reset", "dynamodb"), self.cat, ACCOUNT,
            self.planted, settle_seconds=0,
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

    def apply(self, public_key: str, proposal_json: str, signature: str) -> dict:
        return applier.apply(
            self.client("applier", "iam"), self.client("applier", "dynamodb"), self.cat,
            ACCOUNT, public_key, proposal_json, signature, settle_seconds=0,
        )  # fmt: skip

    def access(self) -> list[str]:
        return access.current(self.iam, self.cat)

    def agent_parts(self, mode: str = "facts") -> tuple:
        """Everything `agent.run` needs from AWS, limited to the agent's role."""
        from .observe import Observer

        ddb, logs = self.client("agent", "dynamodb"), self.client("agent", "logs")
        ledger = Ledger(ddb, self.cat.ledger_table)
        return Observer(ddb, logs, self.cat, mode), self.client("agent", "iam"), ledger, self.cat
