"""The server behind the web page. It shows things and passes requests on.

Nobody gets an answer without a valid sign-in from Amazon Cognito. When a signed-in person presses
Build, this records their approval of that one plan. It is the only part of the project that can, so
it has to be trusted: if it were hijacked, it could approve things in the person's name. It still
could not change access itself, call the applier or read table rows, because AWS refuses.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import time
from collections.abc import Callable

from . import access, audit, override
from .agent import REVIEW
from .approval import EXCEPTION, PLAN, Approvals
from .catalog import Catalog, load
from .ledger import Entry, Ledger
from .proposal import Proposal
from .signin import NotSignedIn, SignIn

MAX_LINES = 200
MAX_TEXT = 2000


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class Web:
    def __init__(
        self, cat: Catalog, account: str, sign_in: SignIn, iam, ddb, logs,
        run_reader: Callable[[str, str], None], ask_agent: Callable[[str, dict], dict],
        send_override: Callable[[dict], dict],
    ):  # fmt: skip
        self.cat, self.account, self.iam, self.logs = cat, account, iam, logs
        self.sign_in = sign_in
        self.ledger = Ledger(ddb, cat.ledger_table)
        self.approvals = Approvals(ddb, cat.approvals_table)
        self.run_reader, self.ask_agent, self.send_override = run_reader, ask_agent, send_override

    def respond(self, method: str, path: str, session: str, body: str) -> tuple[int, dict]:
        routes = {
            ("GET", "/api/state"): self.state,
            ("POST", "/api/run"): self.run_readers,
            ("POST", "/api/review"): self.review,
            ("POST", "/api/chat"): self.chat,
            ("POST", "/api/approve"): self.approve,
            ("POST", "/api/override"): self.override,
        }
        try:
            who = self.sign_in.check(session)
            if (method, path) not in routes:
                raise Refused(404, "not_found")
            return 200, routes[method, path](who, body)
        except NotSignedIn:
            return 401, {"error": "sign_in"}
        except Refused as refused:
            return refused.status, {"error": refused.code}

    # --- routes ------------------------------------------------------------------------------

    def state(self, who: str, _body: str) -> dict:
        entries = self.ledger.entries()
        since = entries[-1].at if entries else 0
        reset = next((e.at for e in reversed(entries) if e.status == "reset"), 0)
        opened = self.ledger.round_start()
        return {
            "now": int(time.time() * 1000),
            "you": who,
            "access": access.current(self.iam, self.cat),
            "exceptions": sorted(override.active(entries)),
            "round": entries[-1].round if entries else 0,
            "agent": self._lines("agent", reset),
            "lambdas": {r: self._lines(r, since) for r in self.cat.readers},
            "tables": {t: self._lines(t, opened) for t in self.cat.tables},
            "history": [self._entry(e) for e in entries],
            "unfinished": self._unfinished(entries),
            "problems": audit.check_chain(entries, self.approvals.all())
            + audit.check_live(self.iam, self.ledger, self.cat, self.account),
        }

    def run_readers(self, _who, _body: str) -> dict:
        for reader in self.cat.readers:
            for row in ("1", "2"):
                self.run_reader(reader, row)
        return {"ok": True}

    def review(self, _who, _body: str) -> dict:
        return self._ask({"text": REVIEW})

    def chat(self, _who, body: str) -> dict:
        text = self._fields(body, "text")["text"].strip()
        if not 0 < len(text) <= MAX_TEXT:
            raise Refused(400, "malformed")
        return self._ask({"text": text})

    def approve(self, who: str, body: str) -> dict:
        """The person pressed Build. Put it on record, then have the agent call the applier.

        The agent gets the plan, not the approval, and never the sign-in token.
        """
        plan = self._fields(body, "proposal")["proposal"]
        self.approvals.record(PLAN, plan, who)
        return self._ask({"approved": plan})

    def override(self, who: str, body: str) -> dict:
        """The person allowed an exception. No agent is involved in those."""
        statement = self._fields(body, "override")
        self.approvals.record(EXCEPTION, statement["override"], who)
        return self.send_override(statement)

    # --- helpers -----------------------------------------------------------------------------

    @staticmethod
    def _fields(body: str, *names: str) -> dict[str, str]:
        try:
            sent = json.loads(body)
            return {name: str(sent[name]) for name in names}
        except (ValueError, KeyError, TypeError) as error:
            raise Refused(400, "malformed") from error

    def _ask(self, request: dict) -> dict:
        """Each ledger entry starts a new session, so a reset leaves the old one behind."""
        last = self.ledger.last()
        name = last.hash if last else "0" * 64
        if not self.ask_agent(name, request).get("ok"):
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

    @staticmethod
    def _entry(e: Entry) -> dict:
        shown = {"seq": e.seq, "round": e.round, "at": e.at, "status": e.status,
                 "by": e.approved_by}  # fmt: skip
        if e.status in ("intent", "applied"):
            p = Proposal.from_json(e.proposal)
            shown |= {"plan": p.id, "added": p.added, "removed": p.removed}
        if e.status in ("overriding", "override"):
            shown |= {"access": override.Override.from_json(e.proposal).access}
        return shown

    @staticmethod
    def _unfinished(entries: list[Entry]) -> dict | None:
        """An approved change that stopped halfway. Sending the same text again finishes it."""
        if entries and entries[-1].status == "intent":
            return {"proposal": entries[-1].proposal}
        if entries and entries[-1].status == "overriding":
            return {"override": entries[-1].proposal}
        return None


@functools.cache
def _sign_in(issuer: str, scope: str) -> SignIn:
    """Kept between requests, so Cognito's keys are not fetched every time."""
    return SignIn(issuer, scope)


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

    def send_override(statement: dict) -> dict:
        payload = json.dumps(statement).encode()
        reply = functions.invoke(FunctionName=cat.role("override"), Payload=payload)
        if "FunctionError" in reply:
            return {"ok": False, "rule": "failed", "detail": "the exception did not finish"}
        return json.loads(reply["Payload"].read())

    names = ("iam", "dynamodb", "logs")
    sign_in = _sign_in(os.environ["ISSUER"], cat.page_scope)
    web = Web(cat, os.environ["ACCOUNT_ID"], sign_in, *(boto3.client(n) for n in names),
              run_reader, ask_agent, send_override)  # fmt: skip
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
