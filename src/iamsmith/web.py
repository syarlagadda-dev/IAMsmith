"""The server behind the web page. It shows things and passes requests on.

Nobody gets an answer without a valid sign-in from Amazon Cognito. When a signed-in person presses
Build, this opens a pull request with exactly the plan that was on their screen. It is the only part
of the project that can, because AWS lets nothing else read the GitHub App's key. If it were
hijacked, it could open pull requests nobody asked for. It still could not merge one, change access
or read table rows.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import time
from collections.abc import Callable

from . import access, audit
from .catalog import Catalog, load
from .change import VERBS, Rejected, build, check_target, describe
from .collector import load_note, round_lines, together
from .github import GitHub, GitHubError, Moved
from .signin import NotSignedIn, SignIn
from .tools import REVIEW

MAX_LINES = 200
MAX_TEXT = 2000
AGENT_MINUTES = 15  # the longest it can work on one message


FILES = {"/": "index.html", **{f"/{f}": f for f in ("app.js", "style.css", "catalog.json")}}
SECURITY = {  # what CloudFront adds when it is in front
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
}


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class Web:
    def __init__(
        self, cat: Catalog, account: str, confirmed: dict[str, str], sign_in: SignIn,
        github: dict[str, GitHub], iam, ddb, logs,
        run_reader: Callable[[str, str], None], ask_agent: Callable[[str, dict], dict],
        run: Callable[[str], bool],
    ):  # fmt: skip
        self.cat, self.account, self.confirmed = cat, account, confirmed
        self.iam, self.ddb, self.logs = iam, ddb, logs
        self.sign_in, self.github = sign_in, github
        self.run_reader, self.ask_agent, self.run = run_reader, ask_agent, run

    def respond(self, method: str, path: str, session: str, body: str) -> tuple[int, dict]:
        routes = {
            ("GET", "/api/state"): self.state,
            ("POST", "/api/run"): self.run_readers,
            ("POST", "/api/review"): self.review,
            ("POST", "/api/chat"): self.chat,
            ("POST", "/api/build"): self.build,
            ("POST", "/api/reset"): self.reset,
            ("POST", "/api/check"): self.check,
        }
        try:
            self.sign_in.check(session)
            if (method, path) not in routes:
                raise Refused(404, "not_found")
            return 200, routes[method, path](body)
        except NotSignedIn:
            return 401, {"error": "sign_in"}
        except Refused as refused:
            return refused.status, {"error": refused.code}

    # --- routes ------------------------------------------------------------------------------

    def state(self, _body: str) -> dict:
        since = self._round()
        live, (wanted, pulls), case, problems, agent, *found = together(
            lambda: access.current(self.iam, self.ddb, self.cat, self.account, self.confirmed),
            self._look_if_connected,
            lambda: load_note(self.ddb, self.cat, "case"),
            lambda: audit.check_live(self.iam, self.ddb, self.cat, self.account),
            lambda: self._agent(since),
            *(functools.partial(self._table, table, since) for table in self.cat.tables),
        )
        return {
            "now": int(time.time() * 1000),
            "since": since,
            "access": access.to_json(self.cat, live),
            "wanted": wanted and access.to_json(self.cat, wanted),
            "case": case,
            "pulls": pulls and self._this_round(pulls, since),
            "github": pulls is not None,
            "agent": [e["message"].strip() for e in agent][-MAX_LINES:],
            "tables": dict(zip(self.cat.tables, found, strict=True)),
            "problems": problems,
        }

    def run_readers(self, _body: str) -> dict:
        for reader in self.cat.readers:
            for row in ("1", "2"):
                self.run_reader(reader, row)
        return {"ok": True}

    def review(self, _body: str) -> dict:
        return self._ask(REVIEW)

    def chat(self, body: str) -> dict:
        try:
            text = str(json.loads(body)["text"]).strip()
        except (ValueError, KeyError, TypeError) as error:
            raise Refused(400, "malformed") from error
        if not 0 < len(text) <= MAX_TEXT:
            raise Refused(400, "malformed")
        return self._ask(text)

    def build(self, body: str) -> dict:
        """The person pressed Build. Open a pull request with the plan that is on their screen."""
        try:
            plan = json.loads(body)
            number, reason = int(plan["plan"]), str(plan["reason"])
            repository = str(plan["repository"])
            edits, fine = {verb: plan[verb] for verb in VERBS}, set(plan.get("fine", []))
            if not fine <= set(self.cat.accesses):
                raise ValueError
            if not all(isinstance(n, str) for names in edits.values() for n in names):
                raise ValueError
            change = build(self.cat, access.parse(self.cat, plan["before"]), **edits)
        except (Rejected, ValueError, KeyError, TypeError, AttributeError) as error:
            raise Refused(400, "malformed") from error
        sources = load_note(self.ddb, self.cat, "case").get("sources", {})
        try:
            check_target(self.cat, change, repository, sources)
        except Rejected as error:
            raise Refused(409, "wrong_repository") from error
        title, text = describe(self.cat, number, change, reason, sources, fine)
        try:
            return self.github[repository].propose(change.before, change.after, title, text)
        except Moved as error:
            raise Refused(409, "outdated") from error
        except GitHubError as error:
            print(json.dumps({"event": "github", "error": str(error)}))
            raise Refused(502, "github") from error

    def reset(self, _body: str) -> dict:
        """Takes longer than CloudFront waits, so the page looks until there are findings."""
        if not self.run("reset"):
            raise Refused(502, "reset")
        return {"ok": True}

    def check(self, _body: str) -> dict:
        """The daily check, now. Emails what is new."""
        if not self.run("collector"):
            raise Refused(502, "check")
        return {"ok": True}

    # --- helpers -----------------------------------------------------------------------------

    def _look(self) -> tuple[access.Access, list[dict]]:
        """The first repository on the list holds the access file of what is deployed here."""
        looks = [github.look() for github in self.github.values()]
        return looks[0][0], [pull for _, pulls in looks for pull in pulls]

    def _look_if_connected(self) -> tuple[access.Access | None, list[dict] | None]:
        try:
            return self._look()
        except GitHubError as error:
            print(json.dumps({"event": "github", "error": str(error)}))
            return None, None

    def _round(self) -> int:
        """When the last reset ran. Older logs and pull requests no longer count."""
        return load_note(self.ddb, self.cat, "history").get("at", 0)

    @staticmethod
    def _this_round(pulls: list[dict], since: int) -> list[dict]:
        shown = ("number", "plan", "state", "url")
        return [{k: p[k] for k in shown} for p in pulls if p["opened_ms"] >= since - since % 1000]

    def _ask(self, text: str) -> dict:
        """Each round has its own session, so a reset leaves the old one behind."""
        since = self._round()
        log = self._agent(since)
        if self._working(log):
            raise Refused(409, "busy")
        try:
            pulls = self._this_round(self._look()[1], since)
        except GitHubError:
            pulls = []
        turn = len({e["logStreamName"] for e in log})  # in a Lambda, each has its own stream
        request = {"text": text, "since": since, "pulls": pulls, "turn": turn}
        if not self.ask_agent(f"round-{since:032d}", request).get("ok"):
            raise Refused(409, "busy")
        return {"ok": True}

    @staticmethod
    def _working(log: list[dict]) -> bool:
        """Has the agent begun something in the last minutes that it has not finished?"""
        kinds = [(json.loads(e["message"]).get("event"), e["timestamp"]) for e in log]
        begun = max((at for kind, at in kinds if kind == "asked"), default=0)
        recent = begun > (time.time() - AGENT_MINUTES * 60) * 1000
        return recent and kinds[-1][0] != "end"

    def _agent(self, since_ms: int) -> list[dict]:
        """The agent's steps in this round, as they are in its log."""
        pages = self.logs.get_paginator("filter_log_events").paginate(
            logGroupName=self.cat.log_group("agent"), startTime=since_ms
        )
        return [e for page in pages for e in page["events"] if e["message"][:1] == "{"]

    def _table(self, name: str, since_ms: int) -> list[dict]:
        """The newest attempts to read one table, the made-up ones of this round included."""
        found = round_lines(self.logs, self.cat, since_ms, int(time.time() * 1000), name)
        return sorted(found, key=lambda line: line["at"])[-MAX_LINES:]


@functools.cache
def _sign_in(issuer: str, scope: str) -> SignIn:
    """Kept between requests, so Cognito's keys are not fetched every time."""
    return SignIn(issuer, scope)


@functools.cache
def _github() -> dict[str, GitHub]:
    """Kept as well, so that not every request signs in to GitHub again."""
    import boto3

    cat = load()

    def identity() -> dict[str, str]:
        ssm = boto3.client("ssm")
        try:
            found = ssm.get_parameter(Name=cat.github_identity, WithDecryption=True)
        except ssm.exceptions.ParameterNotFound as error:
            raise GitHubError("the App's key is not stored yet") from error
        return json.loads(found["Parameter"]["Value"])

    return {repository: GitHub(cat, repository, identity) for repository in cat.repositories}


def page_file(cat: Catalog, name: str) -> dict:
    """One of the page's files, which anyone may see. Asked for only without CloudFront in front."""
    import boto3

    bucket = f"{cat.prefix}-site-{os.environ['ACCOUNT_ID']}"
    found = boto3.client("s3").get_object(Bucket=bucket, Key=name)
    return _reply(200, found["ContentType"], found["Body"].read().decode())


def _reply(status: int, kind: str, body: str) -> dict:
    headers = {"content-type": kind, "cache-control": "no-store", **SECURITY}
    return {"statusCode": status, "headers": headers, "body": body}


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    method, path = event["requestContext"]["http"]["method"], event["rawPath"]
    if method == "GET" and path in FILES:
        return page_file(cat, FILES[path])
    functions = boto3.client("lambda")

    def run_reader(name: str, key: str) -> None:
        payload = json.dumps({"key": key}).encode()
        functions.invoke(FunctionName=cat.role(name), Payload=payload, InvocationType="Event")

    def ask_agent(session: str, request: dict) -> dict:
        payload, arn = json.dumps(request).encode(), os.environ["AGENT_ARN"]
        if not arn:  # it runs in a Lambda, see infra/agent.tf
            name = cat.role("agent")
            functions.invoke(FunctionName=name, Payload=payload, InvocationType="Event")
            return {"ok": True}
        reply = boto3.client("bedrock-agentcore").invoke_agent_runtime(
            agentRuntimeArn=arn, runtimeSessionId=session, payload=payload,
            contentType="application/json", accept="application/json",
        )  # fmt: skip
        return json.loads(reply["response"].read())

    def run(name: str) -> bool:
        """The reset runs in the background, the check while we wait."""
        if name == "reset":
            now = json.dumps({"at": int(time.time() * 1000)}).encode()
            reply = functions.invoke(
                FunctionName=cat.role(name), Payload=now, InvocationType="Event"
            )
        else:
            question = json.dumps({"ask": "check"}).encode()
            reply = functions.invoke(FunctionName=cat.role(name), Payload=question)
        return "FunctionError" not in reply

    sign_in = _sign_in(os.environ["ISSUER"], cat.page_scope)
    clients = [boto3.client(name) for name in ("iam", "dynamodb", "logs")]
    confirmed = json.loads(os.environ["CONFIRMED"])
    web = Web(cat, os.environ["ACCOUNT_ID"], confirmed, sign_in, _github(), *clients,
              run_reader, ask_agent, run)  # fmt: skip
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    # Not in the Authorization header, because CloudFront replaces that one with its own.
    status, answer = web.respond(method, path, event["headers"].get("x-iamsmith-session", ""), body)
    print(json.dumps({"event": "request", "method": method, "path": path[:200], "status": status}))
    return _reply(status, "application/json", json.dumps(answer))
