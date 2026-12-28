"""The only code that can change permissions. No model, no free text, no judgement.

Runs as a Lambda under its own role. It trusts neither the agent nor whoever invoked it:
it needs a person's approval on record and re-runs every guard rule against live state. It does not
judge the plan: what the person approved goes, on the access chart or not. If this code were wrong,
AWS would still refuse anything but reading these three tables, for these three Lambdas.
"""

from __future__ import annotations

import json
import os
import time

from . import access
from .approval import Approvals
from .catalog import Catalog, load
from .ledger import Ledger
from .proposal import Proposal, Rejected, check


def apply(
    iam, ddb, cat: Catalog, account: str, proposal_json: str, settle_seconds: float = 10
) -> dict:
    p = Proposal.from_json(proposal_json)
    canonical = p.to_json()
    approvals = Approvals(ddb, cat.approvals_table)
    approvals.find(canonical)

    ledger = Ledger(ddb, cat.ledger_table)
    last = ledger.last()
    live = access.current(iam, cat)
    if last and last.status == "intent":
        # A previous run died between recording intent and finishing. Only that same
        # approved change may be completed; anything else waits.
        if last.proposal != canonical:
            raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
        # The catalog may have changed since the approval.
        if unknown := [a for a in (*p.added, *p.removed) if a not in cat.accesses]:
            raise Rejected("unknown_access", str(unknown))
        intent = last
    elif last and last.unfinished:
        raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
    else:
        check(cat, p, last.seq if last else 0, live)
        approval = approvals.find_fresh(canonical)
        intent = ledger.append(last, "intent", canonical, approval.by)

    for item in p.removed:  # tighten before loosening
        if item in live:
            access.revoke(iam, cat, account, item)
    for item in p.added:
        if item not in live:
            access.grant(iam, cat, account, item)

    deadline = time.monotonic() + settle_seconds
    while access.current(iam, cat) != list(p.after):  # IAM reads are eventually consistent
        if time.monotonic() > deadline:
            raise RuntimeError("IAM does not show the approved state yet; retry to finish")
        time.sleep(1)
    entry = ledger.append(intent, "applied", canonical, intent.approved_by)
    return {"ok": True, "seq": entry.seq, "granted": p.added, "revoked": p.removed}


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    try:
        result = apply(
            boto3.client("iam"), boto3.client("dynamodb"), cat, os.environ["ACCOUNT_ID"],
            str(event.get("proposal", "")),
        )  # fmt: skip
    except (Rejected, json.JSONDecodeError) as error:
        result = {"ok": False, "rule": getattr(error, "rule", "malformed"), "detail": str(error)}
    print(json.dumps({"event": "apply", **result}))
    return result
