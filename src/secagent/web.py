"""The server behind the web page. It shows things and passes requests on.

It cannot approve: that takes a signature from the person's passkey, which the applier checks for
itself. It cannot change access or read table rows either; AWS refuses. If it were hijacked, the
worst it could do is start the project's own functions and misreport what it sees.
"""

from __future__ import annotations

import base64
import json
import os
import time
from collections.abc import Callable

from . import access, audit, passkey
from .catalog import Catalog, load
from .ledger import Entry, Ledger
from .passkey import NotApproved
from .proposal import Proposal

SESSION_MS = 3600 * 1000
LOGIN = b"secagent-login-v1\n"
MAX_LINES = 200


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class Web:
    def __init__(
        self, cat: Catalog, account: str, iam, ddb, logs, ssm,
        invoke: Callable[[str, dict, bool], dict | None],
    ):  # fmt: skip
        self.cat, self.account, self.iam, self.logs, self.ssm = cat, account, iam, logs, ssm
        self.ledger, self.invoke = Ledger(ddb, cat.ledger_table), invoke

    def respond(self, method: str, path: str, session: str, body: str) -> tuple[int, dict]:
        routes = {
            ("GET", "/api/state"): self.state,
            ("POST", "/api/run"): self.run_readers,
            ("POST", "/api/review"): self.review,
            ("POST", "/api/approve"): self.approve,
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
        return {
            "now": int(time.time() * 1000),
            "access": access.current(self.iam, self.cat),
            "round": entries[-1].round if entries else 0,
            "agent": self._lines("agent", since),
            "lambdas": {r: self._lines(r, since) for r in self.cat.readers},
            "history": [self._entry(e) for e in entries],
            "unfinished": self._unfinished(entries),
            "problems": audit.check_chain(entries, key)
            + audit.check_live(self.iam, self.ledger, self.cat, self.account),
        }

    def run_readers(self, _key, _body: str) -> dict:
        for reader in self.cat.readers:
            for row in ("1", "2"):
                self.invoke(reader, {"key": row}, False)
        return {"ok": True}

    def review(self, _key, _body: str) -> dict:
        self.invoke("agent", {}, False)
        return {"ok": True}

    def approve(self, _key, body: str) -> dict:
        """Hand the signed proposal to the applier, which decides."""
        try:
            sent = json.loads(body)
            payload = {k: str(sent[k]) for k in ("proposal", "signature")}
        except (ValueError, KeyError, TypeError) as error:
            raise Refused(400, "malformed") from error
        return self.invoke("applier", payload, True)

    # --- helpers -----------------------------------------------------------------------------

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
            shown |= {"added": p.added, "removed": p.removed}
        return shown

    @staticmethod
    def _unfinished(entries: list[Entry]) -> dict | None:
        """An approved change that stopped halfway. Sending the same approval finishes it."""
        if entries and entries[-1].status == "intent":
            return {"proposal": entries[-1].proposal, "signature": entries[-1].signature}
        return None


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    client = boto3.client("lambda")

    def invoke(name: str, payload: dict, wait: bool) -> dict | None:
        reply = client.invoke(
            FunctionName=cat.role(name), Payload=json.dumps(payload).encode(),
            InvocationType="RequestResponse" if wait else "Event",
        )  # fmt: skip
        if not wait:
            return None
        if "FunctionError" in reply:
            return {"ok": False, "rule": "failed", "detail": "the change did not finish"}
        return json.loads(reply["Payload"].read())

    names = ("iam", "dynamodb", "logs", "ssm")
    web = Web(cat, os.environ["ACCOUNT_ID"], *(boto3.client(n) for n in names), invoke)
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
