"""The only code that can change permissions. No model, no free text, no judgement.

Runs as a Lambda under its own role. It trusts neither the agent nor whoever invoked it:
it needs a valid human signature and re-runs every guard rule against live state.
"""

from __future__ import annotations

import json
import os
import time

from . import policies
from .catalog import Catalog, load
from .ledger import Ledger
from .proposal import Proposal, Rejected, check, verify


def live_policy(iam, cat: Catalog) -> dict | None:
    try:
        response = iam.get_role_policy(
            RoleName=cat.fetcher_role, PolicyName=policies.INLINE_POLICY_NAME
        )
    except iam.exceptions.NoSuchEntityException:
        return None
    return response["PolicyDocument"]


def apply(
    iam, ddb, cat: Catalog, account: str, region: str, public_key: str,
    proposal_json: str, signature: str, settle_seconds: float = 10,
) -> dict:  # fmt: skip
    p = Proposal.from_json(proposal_json)
    canonical = p.to_json()
    verify(p, signature, public_key)

    ledger = Ledger(ddb, cat.ledger_table)
    last = ledger.last()
    current = live_policy(iam, cat)

    if last and last.status == "intent":
        # A previous run died between recording intent and finishing. Only that same
        # approved change may be completed; anything else waits.
        if (last.proposal, last.signature) != (canonical, signature):
            raise Rejected("unfinished_change", f"entry #{last.seq} must be completed first")
        # The catalog may have been tightened since the approval.
        if refused := set(p.after) - set(cat.grantable):
            raise Rejected("above_clearance", str(sorted(refused)))
        intent = last
    else:
        head_seq, head_grants = ledger.head()
        check(cat, p, head_seq, head_grants)
        if current != policies.fetcher_grants(cat, head_grants, account, region):
            raise Rejected("drift", "the live policy is not the last approved one")
        intent = ledger.append(last, "intent", canonical, signature)

    target = policies.fetcher_grants(cat, p.after, account, region)
    where = {"RoleName": cat.fetcher_role, "PolicyName": policies.INLINE_POLICY_NAME}
    if target:
        iam.put_role_policy(**where, PolicyDocument=json.dumps(target))
    elif current is not None:
        iam.delete_role_policy(**where)

    deadline = time.monotonic() + settle_seconds
    while live_policy(iam, cat) != target:  # IAM reads are eventually consistent
        if time.monotonic() > deadline:
            raise RuntimeError("IAM did not return the policy that was written; retry to finish")
        time.sleep(1)
    entry = ledger.append(intent, "applied", canonical, signature)
    return {"ok": True, "seq": entry.seq, "grants": list(p.after)}


def handler(event: dict, _context) -> dict:
    import boto3

    try:
        result = apply(
            boto3.client("iam"), boto3.client("dynamodb"), load(),
            os.environ["ACCOUNT_ID"], os.environ["AWS_REGION"], os.environ["APPROVER_PUBLIC_KEY"],
            str(event.get("proposal", "")), str(event.get("signature", "")),
        )  # fmt: skip
    except (Rejected, json.JSONDecodeError) as error:
        result = {"ok": False, "rule": getattr(error, "rule", "malformed"), "detail": str(error)}
    print(json.dumps({"event": "apply", **result}))
    return result
