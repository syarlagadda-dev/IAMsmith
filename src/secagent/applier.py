"""The only code that can change permissions. No model, no free text, no judgement.

Runs as a Lambda under its own role. It trusts neither the agent nor whoever invoked it:
it needs a valid human signature and re-runs every guard rule against live state. If this code
were wrong, AWS would still refuse to attach a table's policy to a Lambda below its level.
"""

from __future__ import annotations

import json
import os
import time

from . import access
from .catalog import Catalog, load
from .ledger import Ledger
from .proposal import Proposal, Rejected, check, verify


def apply(
    iam, ddb, cat: Catalog, account: str, public_key: str,
    proposal_json: str, signature: str, settle_seconds: float = 10,
) -> dict:  # fmt: skip
    p = Proposal.from_json(proposal_json)
    canonical = p.to_json()
    verify(p, signature, public_key)

    ledger = Ledger(ddb, cat.ledger_table)
    last = ledger.last()
    live = access.current(iam, cat)
    if last and last.status == "intent":
        # A previous run died between recording intent and finishing. Only that same
        # approved change may be completed; anything else waits.
        if (last.proposal, last.signature) != (canonical, signature):
            raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
        # The catalog may have been tightened since the approval.
        if refused := [a for a in p.added if a not in cat.accesses or not cat.cleared(a)]:
            raise Rejected("above_clearance", str(refused))
        intent = last
    else:
        check(cat, p, last.seq if last else 0, live)
        intent = ledger.append(last, "intent", canonical, signature)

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
    entry = ledger.append(intent, "applied", canonical, signature)
    return {"ok": True, "seq": entry.seq, "granted": p.added, "revoked": p.removed}


def handler(event: dict, _context) -> dict:
    import boto3

    try:
        result = apply(
            boto3.client("iam"), boto3.client("dynamodb"), load(),
            os.environ["ACCOUNT_ID"], os.environ["APPROVER_PUBLIC_KEY"],
            str(event.get("proposal", "")), str(event.get("signature", "")),
        )  # fmt: skip
    except (Rejected, json.JSONDecodeError) as error:
        result = {"ok": False, "rule": getattr(error, "rule", "malformed"), "detail": str(error)}
    print(json.dumps({"event": "apply", **result}))
    return result
