"""A local AWS account: moto for the APIs, plus our evaluator enforcing every role's policies.

Each role gets clients that are checked against the same policy documents Terraform deploys,
so code that oversteps its role fails here the way it would in AWS. Needs the dev dependencies.
"""

from __future__ import annotations

import json
import os
from contextlib import AbstractContextManager

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from . import applier, fetcher, policies
from .catalog import Catalog
from .iam_eval import ALLOWED, evaluate
from .ledger import Ledger

ACCOUNT, REGION = "123456789012", "us-east-1"
ROWS = {
    "products": [{"id": "p1", "name": "Desk lamp", "note": "Ships flat."}],
    "orders": [{"id": "o1", "name": "Order 1", "note": "Leave at the door."}],
    "payroll": [{"id": "e1", "name": "Employee 1", "note": "Synthetic salary record."}],
}


class World(AbstractContextManager):
    def __init__(self, cat: Catalog):
        self.cat, self.mock = cat, mock_aws()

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
        cat, where = self.cat, (ACCOUNT, REGION)

        def managed(name: str, document: dict) -> str:
            created = self.iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))
            return created["Policy"]["Arn"]

        boundary = managed(cat.boundary_name, policies.fetcher_boundary(cat, *where))
        control = managed(cat.control_boundary_name, policies.control_boundary(cat, *where))
        for role, suffix, document, extra in (
            (cat.fetcher_role, "baseline", policies.fetcher_baseline(cat, *where),
             {"PermissionsBoundary": boundary}),
            (cat.agent_role, "policy", policies.agent(cat, *where),
             {"PermissionsBoundary": control}),
            (cat.applier_role, "policy", policies.applier(cat, *where),
             {"PermissionsBoundary": control}),
        ):  # fmt: skip
            self.iam.create_role(RoleName=role, AssumeRolePolicyDocument="{}", **extra)
            self.iam.attach_role_policy(
                RoleName=role, PolicyArn=managed(f"{role}-{suffix}", document)
            )
        for table in cat.tables:
            self._table(cat.resources[f"table:{table}"].name, [("id", "S", "HASH")])
            for row in ROWS.get(table, []):
                self.put_row(table, **row)
        self._table(cat.ledger_table, [("pk", "S", "HASH"), ("seq", "N", "RANGE")])
        groups = [r.name for r in cat.resources.values() if r.kind == "logs"]
        for group in (*groups, cat.agent_log_group, cat.applier_log_group):
            self.logs.create_log_group(logGroupName=group)

    def _table(self, name: str, keys: list[tuple[str, str, str]]) -> None:
        self.ddb.create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, t, _ in keys],
            KeySchema=[{"AttributeName": n, "KeyType": k} for n, _, k in keys],
            ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        )

    def put_row(self, table: str, **values: str) -> None:
        name = self.cat.resources[f"table:{table}"].name
        self.ddb.put_item(TableName=name, Item={k: {"S": v} for k, v in values.items()})

    # --- enforcement -----------------------------------------------------------------------

    def _role_policies(self, role: str) -> tuple[list[dict], dict | None]:
        def managed(arn: str) -> dict:
            version = self.iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            found = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
            return found["PolicyVersion"]["Document"]

        attached = self.iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
        identity = [managed(a["PolicyArn"]) for a in attached]
        for name in self.iam.list_role_policies(RoleName=role)["PolicyNames"]:
            found = self.iam.get_role_policy(RoleName=role, PolicyName=name)
            identity.append(found["PolicyDocument"])
        limit = self.iam.get_role(RoleName=role)["Role"].get("PermissionsBoundary")
        return identity, managed(limit["PermissionsBoundaryArn"]) if limit else None

    def decide(self, role: str, action: str, params: dict) -> str:
        service = action.split(":")[0]
        context = {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT}:role/{role}"}
        table_policy = None
        if service == "dynamodb":
            name = params["TableName"]
            resource = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{name}"
            short = name.removeprefix(f"{self.cat.prefix}-")
            if short in self.cat.tables:
                table_policy = policies.table_policy(self.cat, short, ACCOUNT, REGION)
        elif service == "logs":
            stream = params.get("logStreamName")
            tail = f"log-stream:{stream}" if stream else ""
            resource = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{params['logGroupName']}:{tail}"
        elif "RoleName" in params:
            resource = f"arn:aws:iam::{ACCOUNT}:role/{params['RoleName']}"
            target = self.iam.get_role(RoleName=params["RoleName"])["Role"]
            if limit := target.get("PermissionsBoundary"):
                context["iam:PermissionsBoundary"] = limit["PermissionsBoundaryArn"]
        else:
            resource = "*"
        identity, boundary = self._role_policies(role)
        return evaluate(action, resource, identity, boundary, table_policy, context)

    def client(self, role: str, service: str):
        """A boto3 client that can do only what `role` may do."""
        client = boto3.client(service, region_name=REGION)

        def enforce(params: dict, model, **_kwargs) -> None:
            decision = self.decide(role, f"{service}:{model.name}", params)
            if decision != ALLOWED:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": decision}}, model.name
                )

        client.meta.events.register("provide-client-params", enforce)
        return client

    # --- the deployed pieces -----------------------------------------------------------------

    def fetch(self, target: str, key: str = "", op: str = "get") -> dict:
        role = self.cat.fetcher_role
        event = {"op": op, "target": target, "key": key}
        return fetcher.fetch(
            self.client(role, "dynamodb"), self.client(role, "logs"), self.cat, event
        )

    def apply(self, public_key: str, proposal_json: str, signature: str) -> dict:
        role = self.cat.applier_role
        return applier.apply(
            self.client(role, "iam"), self.client(role, "dynamodb"), self.cat,
            ACCOUNT, REGION, public_key, proposal_json, signature, settle_seconds=0,
        )  # fmt: skip

    def live_policy(self) -> dict | None:
        return applier.live_policy(self.iam, self.cat)
