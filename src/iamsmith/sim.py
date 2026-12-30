"""A local AWS account: moto for the APIs, plus our evaluator enforcing every role's policies.

Each role gets clients that are checked against the same policy documents AWS gets, so code that
oversteps its role fails here the way it would there. Needs the dev dependencies.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import time
import uuid
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from moto import mock_aws

from . import access, agent, finder, policies, reader, reset, scenario
from .access import Access
from .catalog import Catalog
from .change import Change
from .collector import Collector, load_note
from .github import GitHub
from .iam_eval import ALLOWED, EXPLICIT_DENY, evaluate
from .models import RuleModel
from .signin import SignIn, decode, encode
from .tools import Toolbox
from .web import Web

ACCOUNT, REGION = "123456789012", "us-east-1"
PERSON = "11111111-2222-3333-4444-555555555555"  # the one invited user, as Cognito names people


def starting(cat: Catalog) -> Access:
    return access.parse(cat, scenario.START)


def this_repository(cat: Catalog) -> dict[str, str]:
    """The Terraform code here, with the access file the experiment begins with."""
    root = Path(__file__).parents[2]
    files = [p for g in ("infra/*.tf", "infra/*.json", "src/iamsmith/*.json") for p in root.glob(g)]
    code = {p.relative_to(root).as_posix(): p.read_text() for p in files}
    return code | {cat.access_file: access.write_file(cat, starting(cat))}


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


@functools.cache
def app_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


class FakeGitHub:
    """The parts of GitHub's API that the App uses, with the rule on main and the App's rights."""

    def __init__(self, cat: Catalog, main: Access):
        self.cat, self.home = cat, f"/repos/{cat.repositories[0]}"
        first = self._commit(access.write_file(cat, main), None)
        self.commits, self.trees = {first["sha"]: first}, {}
        self.refs, self.pulls, self.calls = {"main": first["sha"]}, [], []
        self.down = False

    @staticmethod
    def _commit(text: str, parent: str | None, changed: tuple = ()) -> dict:
        sha = hashlib.sha1(f"{text}{parent}{uuid.uuid4()}".encode()).hexdigest()  # noqa: S324
        return {"sha": sha, "text": text, "parent": parent, "changed": changed}

    def file(self, ref: str) -> str:
        return self.commits[self.refs.get(ref, ref)]["text"]

    def access(self, ref: str = "main") -> Access:
        return access.read_file(self.cat, self.file(ref))

    def send(self, method: str, path: str, token: str, body: dict | None) -> tuple[int, object]:
        self.calls.append((method, path))
        if self.down:
            return 503, None
        if path in (f"{self.home}/installation", "/app/installations/7/access_tokens"):
            head, claims, signature = token.split(".")
            app_key().public_key().verify(
                decode(signature), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256()
            )
            if method == "GET":
                return 200, {"id": 7}
            return 201, {"token": "installation"}
        if token != "installation":  # noqa: S105
            return 401, None
        return self._answer(method, path.removeprefix(self.home), body or {})

    def _answer(self, method: str, path: str, body: dict) -> tuple[int, object]:
        path, _, query = path.partition("?")
        if (method, path) == ("GET", f"/contents/{self.cat.access_file}"):
            text = self.file(query.removeprefix("ref="))
            return 200, {"content": base64.encodebytes(text.encode()).decode()}
        if (method, path) == ("GET", "/git/ref/heads/main"):
            return 200, {"object": {"sha": self.refs["main"]}}
        if method == "GET" and path.startswith("/git/commits/"):
            return 200, {"tree": {"sha": "tree-" + path.split("/")[-1]}}
        if (method, path) == ("POST", "/git/trees"):
            self.trees[name := f"new-{len(self.trees)}"] = body["tree"]
            return 201, {"sha": name}
        if (method, path) == ("POST", "/git/commits"):
            files = self.trees[body["tree"]]
            new = self._commit(files[0]["content"], body["parents"][0],
                               tuple(f["path"] for f in files))  # fmt: skip
            self.commits[new["sha"]] = new
            return 201, {"sha": new["sha"]}
        if (method, path) == ("POST", "/git/refs"):
            self.refs[body["ref"].removeprefix("refs/heads/")] = body["sha"]
            return 201, {}
        if method == "DELETE" and path.startswith("/git/refs/heads/agent/"):
            del self.refs[path.removeprefix("/git/refs/heads/")]
            return 204, None
        if path == "/pulls" and method == "POST":
            number = len(self.pulls) + 1
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            pull = {
                "number": number, "title": body["title"], "body": body["body"], "state": "open",
                "merged_at": None, "created_at": now, "html_url": f"/github/pull/{number}",
                "user": {"type": "Bot"},
                "head": {"ref": body["head"], "sha": self.refs[body["head"]]},
            }  # fmt: skip
            self.pulls.insert(0, pull)
            return 201, pull
        if path == "/pulls":
            return 200, self.pulls
        if method == "PATCH" and path.startswith("/pulls/"):
            self.pull(int(path.split("/")[-1])).update(body)
            return 200, {}
        return 403, None  # merging and approving included

    def pull(self, number: int) -> dict:
        return next(p for p in self.pulls if p["number"] == number)

    def merge(self, number: int) -> None:
        """What a person does on GitHub."""
        pull = self.pull(number)
        if pull["state"] != "open":
            raise ValueError("only an open pull request can be merged")
        self.refs["main"] = pull["head"]["sha"]
        pull |= {"state": "closed", "merged_at": pull["created_at"]}


class World(AbstractContextManager):
    def __init__(
        self, cat: Catalog, planted: bool = False, model=None, start: Access | None = None
    ):  # fmt: skip
        self.start, self.emails, self.confirmed = start or starting(cat), [], {}
        self.cat, self.planted, self.model = cat, planted, model
        self.code = {cat.repositories[0]: this_repository(cat)}  # what the repo finder downloads
        self.mock, self.clients = mock_aws(), {}

    def __enter__(self) -> World:
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
        self.mock.start()
        self.iam = boto3.client("iam", region_name=REGION)
        self.ddb = boto3.client("dynamodb", region_name=REGION)
        self.logs = boto3.client("logs", region_name=REGION)
        self.github = FakeGitHub(self.cat, self.start)
        self._deploy()
        return self

    def __exit__(self, *_exc) -> None:
        self.mock.stop()

    def _deploy(self) -> None:
        cat, a = self.cat, policies.Arns(self.cat, ACCOUNT, REGION)
        for name, document in policies.managed(a).items():
            self.iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))
        for name in (*cat.readers, "agent", *policies.OWN):
            limit = cat.reader_boundary if name in cat.readers else cat.agent_boundary
            own = {"collector": cat.collector_boundary,
                   "repo-finder": cat.finder_boundary, "reset": cat.reset_boundary,
                   "web": cat.web_boundary}  # fmt: skip
            limit = own.get(name, limit)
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
        for table in (*cat.tables, "state"):
            self._table(cat.table_name(table), [("id", "S", "HASH")])
        self.iam.create_role(RoleName=cat.role("deploy"), AssumeRolePolicyDocument="{}")
        for name in ("plan", "deploy", "deploy-page"):
            self.iam.attach_role_policy(
                RoleName=cat.role("deploy"), PolicyArn=a.policy(cat.role(name))
            )
        key = app_key().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )  # fmt: skip
        boto3.client("ssm", region_name=REGION).put_parameter(
            Name=cat.github_identity, Type="SecureString",
            Value=json.dumps({"client_id": "simulated", "private_key": key.decode()}),
        )  # fmt: skip
        self.deploy()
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

    def _table_policy(self, arn: str) -> dict | None:
        try:
            return json.loads(self.ddb.get_resource_policy(ResourceArn=arn)["Policy"])
        except ClientError:
            return None

    def decide(self, role: str, action: str, params: dict) -> str:
        service, context = action.split(":")[0], {}
        context["aws:PrincipalArn"], table = f"arn:aws:iam::{ACCOUNT}:role/{role}", None
        if service == "dynamodb":
            named = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{params.get('TableName')}"
            resource = params.get("ResourceArn", named)
            table = self._table_policy(resource)
        elif service == "logs":
            stream = params.get("logStreamName")
            tail = f"log-stream:{stream}" if stream else ""
            resource = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{params['logGroupName']}:{tail}"
        elif service == "ssm":
            resource = policies.Arns(self.cat, ACCOUNT, REGION).parameter(params["Name"])
        elif service == "bedrock-agentcore":
            resource = policies.Arns(self.cat, ACCOUNT, REGION).runtime("x1")
        elif service == "sns":
            resource = policies.Arns(self.cat, ACCOUNT, REGION).topic()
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
        given = (*self._role_policies(role), context, table)
        # The real AWS checked a call to a Lambda under this name as well, and a deny there counts.
        if service == "lambda" and evaluate(action, f"{resource}:$LATEST", *given) == EXPLICIT_DENY:
            return EXPLICIT_DENY
        return evaluate(action, resource, *given)

    def client(self, name: str, service: str):
        """A boto3 client limited to what the named role may do."""
        if found := self.clients.get((name, service)):
            return found
        client, role = boto3.client(service, region_name=REGION), self.cat.role(name)

        def enforce(params: dict, model, **_kwargs) -> None:
            decision = self.decide(role, f"{service}:{model.name}", params)
            if decision != ALLOWED:
                where = "resource-based policy" if "TableName" in params else "permissions boundary"
                what = f"{service}:{model.name}"
                # In the words of AWS, because the Lambdas look for them.
                why = (
                    f"with an explicit deny in a {where}"
                    if decision == EXPLICIT_DENY
                    else f"because no identity-based policy allows the {what} action"
                )
                message = f"User: {role} is not authorized to perform: {what} {why}"
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": message}}, model.name
                )

        client.meta.events.register("provide-client-params", enforce)
        return self.clients.setdefault((name, service), client)

    # --- the deployed pieces -----------------------------------------------------------------

    def reset(self) -> dict:
        time.sleep(0.002)  # so that the round starts after everything that came before
        return reset.reset(
            self.client("reset", "dynamodb"), self.client("reset", "logs"), self.cat,
            lambda: self.collect({"ask": "check"}, "reset"), self.planted,
        )  # fmt: skip

    def collect(self, question: dict, caller: str = "agent") -> dict:
        """What the collector does with one question, limited to its role."""
        self._calls(caller, "lambda:InvokeFunction", FunctionName=self.cat.role("collector"))
        clients = (self.client("collector", s) for s in ("iam", "dynamodb", "logs"))
        self._calls("collector", "sns:Publish", TopicArn=self.cat.topic)
        page = "https://page.example"
        collector = Collector(self.cat, ACCOUNT, self.confirmed, page, *clients,
                              lambda *mail: self.emails.append(mail),
                              self.find_repositories)  # fmt: skip
        return json.loads(json.dumps(collector.answer(question)))

    def find_repositories(self) -> dict:
        """What the repo finder does, on the Terraform code in this folder instead of on GitHub."""
        self._calls("collector", "lambda:InvokeFunction", FunctionName=self.cat.role("repo-finder"))
        return json.loads(json.dumps(finder.find(self.cat, self.code.__getitem__)))

    def deploy(self) -> None:
        """What Terraform does on main, limited to the deployment's role."""
        iam, ddb = self.client("deploy", "iam"), self.client("deploy", "dynamodb")
        a, wanted = policies.Arns(self.cat, ACCOUNT, REGION), self.github.access()
        live = self.access()
        for change, names in (("detach", live.allow - wanted.allow),
                              ("attach", wanted.allow - live.allow)):  # fmt: skip
            for reader_name, table in (name.split("/") for name in sorted(names)):
                getattr(iam, f"{change}_role_policy")(
                    RoleName=self.cat.role(reader_name), PolicyArn=a.read_policy(table)
                )
        for table in self.cat.tables:
            before, after = ({n.split("/")[0] for n in x.deny if n.endswith(f"/{table}")}
                             for x in (live, wanted))  # fmt: skip
            if after and after != before:
                policy = access.deny_policy(self.cat, ACCOUNT, REGION, table, sorted(after))
                ddb.put_resource_policy(ResourceArn=a.table(table), Policy=json.dumps(policy))
            elif before and not after:
                ddb.delete_resource_policy(ResourceArn=a.table(table))
        self.confirmed = wanted.confirmed

    def press_build(self, plan: Change, number: int = 1) -> int:
        """What the page does with a plan. Gives the number of the pull request."""
        before = access.to_json(self.cat, plan.before)
        body = {"plan": number, "before": before, **plan.edits(), "reason": "",
                "repository": self.cat.repositories[0]}  # fmt: skip
        status, answer = self.web().respond("POST", "/api/build", self.session(), json.dumps(body))
        if status != 200:
            raise RuntimeError(answer["error"])
        return answer["number"]

    def merge(self, number: int) -> None:
        self.github.merge(number)
        self.deploy()

    def run_reader(self, name: str, key: str = "1") -> dict:
        log = functools.partial(reader.write, self.client(name, "logs"), self.cat, name)
        return reader.read_all(self.client(name, "dynamodb"), self.cat, name, key, log)

    def run_readers(self) -> None:
        for name in self.cat.readers:
            self.run_reader(name)

    def _calls(self, caller: str, action: str, **params) -> None:
        """Stop unless `caller` may start another piece of the project."""
        decision = self.decide(self.cat.role(caller), action, params)
        if decision != ALLOWED:
            raise PermissionError(f"{caller}: {action}: {decision}")

    def ask(
        self, request: str | dict, model=None, watch=lambda event: None, collect=None
    ) -> Toolbox:
        """What the agent's process does with one request, limited to the agent's role."""
        logs, group = self.client("agent", "logs"), self.cat.log_group("agent")

        def emit(event: dict) -> None:
            watch(event)
            write_log(logs, group, json.dumps(event))

        request = {"text": request} if isinstance(request, str) else request
        request = {"since": load_note(self.ddb, self.cat, "history")["at"], **request}
        return agent.answer(
            model or RuleModel(), request, collect or self.collect, logs, self.cat, emit
        )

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

        def run(name: str) -> bool:
            if name == "collector":
                return "new" in self.collect({"ask": "check"}, "web")
            self._calls("web", "lambda:InvokeFunction", FunctionName=self.cat.role("reset"))
            return self.reset()["ok"]

        def identity() -> dict:
            name = self.cat.github_identity
            found = self.client("web", "ssm").get_parameter(Name=name, WithDecryption=True)
            return json.loads(found["Parameter"]["Value"])

        home = self.cat.repositories[0]
        github = {home: GitHub(self.cat, home, identity, self.github.send, keep_seconds=0)}
        clients = (self.client("web", s) for s in ("iam", "dynamodb", "logs"))
        sign_in = SignIn(UserPool.issuer, self.cat.page_scope, user_pool().keys)
        return Web(
            self.cat, ACCOUNT, self.confirmed, sign_in, github, *clients, run_reader, ask_agent, run
        )

    def access(self) -> Access:
        return access.current(self.iam, self.ddb, self.cat, ACCOUNT, self.confirmed)
