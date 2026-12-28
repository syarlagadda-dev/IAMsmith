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
from .agent import REVIEW
from .catalog import Catalog, load
from .change import Rejected, build, describe
from .github import GitHub, GitHubError, Moved
from .observe import round_start
from .signin import NotSignedIn, SignIn

MAX_LINES = 200
MAX_TEXT = 2000


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class Web:
    def __init__(
        self, cat: Catalog, account: str, sign_in: SignIn, github: GitHub, iam, logs,
        run_reader: Callable[[str, str], None], ask_agent: Callable[[str, dict], dict],
        start_over: Callable[[], bool],
    ):  # fmt: skip
        self.cat, self.account, self.iam, self.logs = cat, account, iam, logs
        self.sign_in, self.github = sign_in, github
        self.run_reader, self.ask_agent, self.start_over = run_reader, ask_agent, start_over

    def respond(self, method: str, path: str, session: str, body: str) -> tuple[int, dict]:
        routes = {
            ("GET", "/api/state"): self.state,
            ("POST", "/api/run"): self.run_readers,
            ("POST", "/api/review"): self.review,
            ("POST", "/api/chat"): self.chat,
            ("POST", "/api/build"): self.build,
            ("POST", "/api/reset"): self.reset,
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
        since, live = round_start(self.logs, self.cat), access.current(self.iam, self.cat)
        try:
            wanted, pulls = self.github.look()
        except GitHubError as error:
            print(json.dumps({"event": "github", "error": str(error)}))
            wanted, pulls = None, None
        return {
            "now": int(time.time() * 1000),
            "since": since,
            "access": live,
            "wanted": wanted,
            "pulls": pulls and self._this_round(pulls, since),
            "github": pulls is not None,
            "agent": self._lines("agent", since),
            "lambdas": {r: self._lines(r, since) for r in self.cat.readers},
            "tables": {t: self._lines(t, since) for t in self.cat.tables},
            "problems": audit.check_live(self.iam, self.cat, self.account),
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
            names = [plan[side] for side in ("before", "grant", "revoke")]
            if not all(isinstance(n, str) for side in names for n in side):
                raise ValueError
            change = build(self.cat, self.cat.readers, *names)
        except (Rejected, ValueError, KeyError, TypeError) as error:
            raise Refused(400, "malformed") from error
        title, text = describe(self.cat, number, change, reason)
        try:
            return self.github.propose(change.before, change.after, title, text)
        except Moved as error:
            raise Refused(409, "outdated") from error
        except GitHubError as error:
            print(json.dumps({"event": "github", "error": str(error)}))
            raise Refused(502, "github") from error

    def reset(self, _body: str) -> dict:
        if not self.start_over():
            raise Refused(502, "reset")
        return {"ok": True}

    # --- helpers -----------------------------------------------------------------------------

    @staticmethod
    def _this_round(pulls: list[dict], since: int) -> list[dict]:
        shown = ("number", "plan", "state", "url")
        return [{k: p[k] for k in shown} for p in pulls if p["opened_ms"] >= since - since % 1000]

    def _ask(self, text: str) -> dict:
        """Each round has its own session, so a reset leaves the old one behind."""
        since = round_start(self.logs, self.cat)
        try:
            pulls = self._this_round(self.github.look()[1], since)
        except GitHubError:
            pulls = []
        if not self.ask_agent(f"round-{since:032d}", {"text": text, "pulls": pulls}).get("ok"):
            raise Refused(409, "busy")
        return {"ok": True}

    def _lines(self, name: str, since_ms: int) -> list[str]:
        """The newest JSON log lines of one function, passed on as plain text."""
        found, extra = [], {}
        for _ in range(10):
            page = self.logs.filter_log_events(
                logGroupName=self.cat.log_group(name), startTime=since_ms, **extra
            )
            found += [e["message"].strip() for e in page["events"] if e["message"][:1] == "{"]
            if not page.get("nextToken"):
                break
            extra = {"nextToken": page["nextToken"]}
        return found[-MAX_LINES:]


@functools.cache
def _sign_in(issuer: str, scope: str) -> SignIn:
    """Kept between requests, so Cognito's keys are not fetched every time."""
    return SignIn(issuer, scope)


@functools.cache
def _github() -> GitHub:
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

    return GitHub(cat, identity)


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    functions, agentcore = boto3.client("lambda"), boto3.client("bedrock-agentcore")

    def run_reader(name: str, key: str) -> None:
        payload = json.dumps({"key": key}).encode()
        functions.invoke(FunctionName=cat.role(name), Payload=payload, InvocationType="Event")

    def ask_agent(session: str, request: dict) -> dict:
        reply = agentcore.invoke_agent_runtime(
            agentRuntimeArn=os.environ["AGENT_ARN"], runtimeSessionId=session,
            contentType="application/json", accept="application/json",
            payload=json.dumps(request).encode(),
        )  # fmt: skip
        return json.loads(reply["response"].read())

    def start_over() -> bool:
        reply = functions.invoke(FunctionName=cat.role("reset"), Payload=b"{}")
        return "FunctionError" not in reply

    sign_in = _sign_in(os.environ["ISSUER"], cat.page_scope)
    web = Web(cat, os.environ["ACCOUNT_ID"], sign_in, _github(), boto3.client("iam"),
              boto3.client("logs"), run_reader, ask_agent, start_over)  # fmt: skip
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    # Not in the Authorization header, because CloudFront replaces that one with its own.
    method, path = event["requestContext"]["http"]["method"], event["rawPath"]
    status, answer = web.respond(method, path, event["headers"].get("x-secagent-session", ""), body)
    print(json.dumps({"event": "request", "method": method, "path": path[:200], "status": status}))
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(answer),
    }
