"""Lets the person go above the access chart, one Lambda and one table at a time. No model here.

The agent and the applier cannot do this: AWS refuses them. This function has a role of its own that
only the page's server may call, and it does nothing without an approval on record for a statement
that names the access and says it goes above the chart. An approval of a plan does not work here,
and one from here does not work on a plan.

The page writes the statement itself after the person confirms, so nothing the agent, a log or a
table row says can become one. The exception is recorded in the ledger and lasts until a plan
revokes it or the experiment is reset.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterable
from dataclasses import dataclass, fields

from . import access
from .approval import EXCEPTION, Approvals
from .catalog import Catalog, load
from .ledger import Entry, Ledger
from .proposal import TTL_SECONDS, Rejected

SAYS = "I allow this even though it is above the access chart."  # the same in app.js


@dataclass(frozen=True)
class Override:
    id: str
    says: str
    access: str
    base_seq: int  # ledger position this was written for
    before: tuple[str, ...]
    created_at: int
    expires_at: int

    @classmethod
    def from_json(cls, text: str) -> Override:
        raw = json.loads(text)
        if not isinstance(raw, dict) or set(raw) != {f.name for f in fields(cls)}:
            raise Rejected("malformed", "unexpected fields")
        before = raw["before"]
        if (
            not isinstance(before, list)
            or not all(isinstance(raw[k], str) for k in ("id", "says", "access"))
            or not all(isinstance(a, str) for a in before)
            or any(type(raw[k]) is not int for k in ("base_seq", "created_at", "expires_at"))
        ):
            raise Rejected("malformed", "wrong types")
        return cls(**{**raw, "before": tuple(before)})


def check(cat: Catalog, o: Override, head_seq: int, live: Iterable[str]) -> None:
    now = time.time()
    if o.says != SAYS:
        raise Rejected("malformed", "the statement does not say it goes above the chart")
    if o.access not in cat.accesses:
        raise Rejected("unknown_access", o.access[:80])
    if cat.cleared(o.access):
        raise Rejected("not_needed", "this is within clearance, so it belongs in a plan")
    if o.base_seq != head_seq or list(o.before) != list(live):
        raise Rejected("stale", "permissions changed since this was written")
    if not o.created_at - 300 <= now <= o.expires_at <= o.created_at + TTL_SECONDS:
        raise Rejected("expired", "approval window has passed")


def active(entries: Iterable[Entry]) -> set[str]:
    """The exceptions in force after these ledger entries."""
    found: set[str] = set()
    for e in entries:
        if e.status == "resetting":
            found.clear()
        elif e.status == "override":
            found.add(json.loads(e.proposal)["access"])
        elif e.status == "applied":
            found &= set(e.access)
    return found


def apply(iam, ddb, cat: Catalog, account: str, text: str, settle_seconds: float = 10) -> dict:
    approvals = Approvals(ddb, cat.approvals_table)
    approvals.find(EXCEPTION, text)
    o = Override.from_json(text)
    ledger, live = Ledger(ddb, cat.ledger_table), access.current(iam, cat)
    last = ledger.last()
    if last and last.unfinished:
        if (last.status, last.proposal) != ("overriding", text):
            raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
        if o.access not in cat.accesses:
            raise Rejected("unknown_access", o.access[:80])
        opened = last
    else:
        check(cat, o, last.seq if last else 0, live)
        approval = approvals.find_fresh(EXCEPTION, text)
        opened = ledger.append(last, "overriding", text, approval.by)
    if o.access not in live:  # or it was already there, and is now allowed to stay
        access.grant(iam, cat, account, o.access)
    deadline = time.monotonic() + settle_seconds
    while access.current(iam, cat) != opened.access:  # IAM reads are eventually consistent
        if time.monotonic() > deadline:
            raise RuntimeError("IAM does not show the exception yet; retry to finish")
        time.sleep(1)
    entry = ledger.append(opened, "override", text, opened.approved_by)
    return {"ok": True, "seq": entry.seq, "access": o.access}


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    try:
        result = apply(
            boto3.client("iam"), boto3.client("dynamodb"), cat, os.environ["ACCOUNT_ID"],
            str(event.get("override", "")),
        )  # fmt: skip
    except (Rejected, json.JSONDecodeError) as error:
        result = {"ok": False, "rule": getattr(error, "rule", "malformed"), "detail": str(error)}
    print(json.dumps({"event": "override", **result}))
    return result
