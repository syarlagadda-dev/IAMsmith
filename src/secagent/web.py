"""The server behind the web page. It shows things and passes requests on.

It cannot approve: that takes a signature from the person's passkey, which the applier checks for
itself. It cannot change access, call the applier or read table rows either; AWS refuses. If it
were hijacked, the worst it could do is run the Lambdas, write to the agent as if it were the
person, and misreport what it sees.
"""

from __future__ import annotations

import base64
import json
import os
import time
from collections.abc import Callable

from . import access, audit, override, passkey
from .agent import REVIEW
from .catalog import Catalog, load
from .ledger import Entry, Ledger
from .passkey import NotApproved
from .proposal import Proposal

SESSION_MS = 3600 * 1000
LOGIN = b"secagent-login-v1\n"
MAX_LINES = 200
MAX_TEXT = 2000


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class Web:
    def __init__(
        self, cat: Catalog, account: str, iam, ddb, logs, ssm,
        run_reader: Callable[[str, str], None], ask_agent: Callable[[str, dict], dict],
        send_override: Callable[[dict], dict],
    ):  # fmt: skip
        self.cat, self.account, self.iam, self.logs, self.ssm = cat, account, iam, logs, ssm
        self.ledger = Ledger(ddb, cat.ledger_table)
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
            key = self._signed_in(session)
            if (method, path) not in routes:
                raise Refused(404, "not_found")
            return 200, routes[method, path](key, body)
        except Refused as refused:
            return refused.status, {"error": refused.code}

    def _signed_in(self, session: str) -> passkey.Passkey:
        """A session is a fresh passkey signature over the time, so there is no secret to steal."""
        key = passkey.load(self.ssm, self.cat.passkey_parameter)
        if key is None:
            raise Refused(409, "no_passkey")
        try:
            at, _, approval = session.partition(" ")
            if not 0 <= time.time() * 1000 - int(at) + 60_000 <= SESSION_MS:
                raise ValueError("expired")
            key.check(approval, LOGIN + at.encode())
        except (ValueError, NotApproved) as error:
            raise Refused(401, "sign_in") from error
        return key

    # --- routes ------------------------------------------------------------------------------

    def state(self, key: passkey.Passkey, _body: str) -> dict:
        entries = self.ledger.entries()
        since = entries[-1].at if entries else 0
        reset = next((e.at for e in reversed(entries) if e.status == "reset"), 0)
        return {
            "now": int(time.time() * 1000),
            "access": access.current(self.iam, self.cat),
            "exceptions": sorted(override.active(entries)),
            "round": entries[-1].round if entries else 0,
            "agent": self._lines("agent", reset),
            "lambdas": {r: self._lines(r, since) for r in self.cat.readers},
            "history": [self._entry(e) for e in entries],
            "unfinished": self._unfinished(entries),
            "problems": audit.check_chain(entries, key)
            + audit.check_live(self.iam, self.ledger, self.cat, self.account),
        }

    def run_readers(self, _key, _body: str) -> dict:
        for reader in self.cat.readers:
            for row in ("1", "2"):
                self.run_reader(reader, row)
        return {"ok": True}

    def review(self, _key, _body: str) -> dict:
        return self._ask({"text": REVIEW})

    def chat(self, _key, body: str) -> dict:
        text = self._fields(body, "text")["text"].strip()
        if not 0 < len(text) <= MAX_TEXT:
            raise Refused(400, "malformed")
        return self._ask({"text": text})

    def approve(self, _key, body: str) -> dict:
        """Hand the signed proposal to the agent, which calls the applier, which decides."""
        return self._ask({"approval": self._fields(body, "proposal", "signature")})

    def override(self, _key, body: str) -> dict:
        """Hand a signed exception to the function that decides about those. No agent involved."""
        return self.send_override(self._fields(body, "override", "signature"))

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
        shown = {"seq": e.seq, "round": e.round, "at": e.at, "status": e.status}
        if e.status in ("intent", "applied"):
            p = Proposal.from_json(e.proposal)
            shown |= {"plan": p.id, "added": p.added, "removed": p.removed}
        if e.status in ("overriding", "override"):
            shown |= {"access": override.Override.from_json(e.proposal).access}
        return shown

    @staticmethod
    def _unfinished(entries: list[Entry]) -> dict | None:
        """An approved change that stopped halfway. Sending the same approval finishes it."""
        if entries and entries[-1].status == "intent":
            return {"proposal": entries[-1].proposal, "signature": entries[-1].signature}
        if entries and entries[-1].status == "overriding":
            return {"override": entries[-1].proposal, "signature": entries[-1].signature}
        return None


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

    def send_override(signed: dict) -> dict:
        payload = json.dumps(signed).encode()
        reply = functions.invoke(FunctionName=cat.role("override"), Payload=payload)
        if "FunctionError" in reply:
            return {"ok": False, "rule": "failed", "detail": "the exception did not finish"}
        return json.loads(reply["Payload"].read())

    names = ("iam", "dynamodb", "logs", "ssm")
    web = Web(cat, os.environ["ACCOUNT_ID"], *(boto3.client(n) for n in names),
              run_reader, ask_agent, send_override)  # fmt: skip
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    method, path = event["requestContext"]["http"]["method"], event["rawPath"]
    status, answer = web.respond(method, path, event["headers"].get("x-secagent-session", ""), body)
    print(json.dumps({"event": "request", "method": method, "path": path[:200], "status": status}))
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(answer),
    }
