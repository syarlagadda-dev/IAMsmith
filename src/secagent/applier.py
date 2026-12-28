"""The only code that can change permissions. No model, no free text, no judgement.

Runs as a Lambda under its own role. The agent calls it like an API and writes the call itself:
everything to grant, revoke and keep, and the history entry that is based on. It trusts neither the
agent nor whoever invoked it. The whole call must be what a person approved, or nothing happens, and
it is checked again against live state. It does not judge the plan: what the person
approved goes, on the access chart or not. If this code were wrong, AWS would still refuse anything
but reading these three tables, for these three Lambdas.
"""

from __future__ import annotations

import json
import os
import time

from . import access
from .approval import Approvals
from .catalog import Catalog, load
from .ledger import Ledger
from .proposal import Call, Rejected, build, check


def apply(iam, ddb, cat: Catalog, account: str, sent: object, settle_seconds: float = 10) -> dict:
    call = Call.read(sent)
    text = call.text()
    if unknown := sorted({*call.grant, *call.revoke, *call.keep} - set(cat.accesses)):
        raise Rejected("unknown_access", str(unknown))
    approvals = Approvals(ddb, cat.approvals_table)
    approvals.find(text)

    ledger = Ledger(ddb, cat.ledger_table)
    last = ledger.last()
    live = access.current(iam, cat)
    if last and last.unfinished:
        # A previous run died between recording intent and finishing. Only that same
        # approved call may be completed; anything else waits.
        if last.call != text:
            raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
        intent = last
    else:
        approval = approvals.find_fresh(text)
        if live != approval.before:
            raise Rejected("stale", "access is not what the person saw when approving")
        p = build("", cat.readers, call.based_on, live, call.grant, call.revoke, "", call.keep)
        check(cat, p, last.seq if last else 0, live)
        if p.call != call:
            raise Rejected("malformed", "part of this is the case already, or contradicts itself")
        intent = ledger.append(last, "intent", list(p.after), text, approval.by)

    for item in call.revoke:  # tighten before loosening
        if item in live:
            access.revoke(iam, cat, account, item)
    for item in call.grant:
        if item not in live:
            access.grant(iam, cat, account, item)

    deadline = time.monotonic() + settle_seconds
    while access.current(iam, cat) != intent.access:  # IAM reads are eventually consistent
        if time.monotonic() > deadline:
            raise RuntimeError("IAM does not show the approved state yet; retry to finish")
        time.sleep(1)
    entry = ledger.append(intent, "applied", intent.access, text, intent.approved_by)
    return {"ok": True, "seq": entry.seq, "granted": list(call.grant), "revoked": list(call.revoke)}


def handler(event: object, _context) -> dict:
    import boto3

    clients = boto3.client("iam"), boto3.client("dynamodb")
    try:
        result = apply(*clients, load(), os.environ["ACCOUNT_ID"], event)
    except Rejected as error:
        result = {"ok": False, "rule": error.rule, "detail": str(error)}
    print(json.dumps({"event": "apply", **result}))
    return result
