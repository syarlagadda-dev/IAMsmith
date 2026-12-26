"""After-the-fact evidence: does the record hold together, and does AWS agree with it?"""

from __future__ import annotations

import json

from . import policies
from .applier import live_policy
from .catalog import Catalog
from .ledger import GENESIS, Entry, Ledger, digest
from .proposal import Proposal, Rejected, verify


def check_chain(entries: list[Entry], public_key: str) -> list[str]:
    """Problems found by re-deriving every hash, signature and transition."""
    problems, prev_hash, grants, applied_seq = [], GENESIS, (), 0
    pending: Entry | None = None
    for position, e in enumerate(entries, start=1):
        if e.seq != position or e.prev_hash != prev_hash:
            problems.append(f"#{e.seq}: chain is broken")
        if e.hash != digest(e.seq, e.status, e.proposal, e.signature, e.prev_hash):
            problems.append(f"#{e.seq}: entry was altered")
        prev_hash = e.hash
        try:
            p = Proposal.from_json(e.proposal)
            verify(p, e.signature, public_key)
        except (Rejected, json.JSONDecodeError) as error:
            problems.append(f"#{e.seq}: {error}")
            continue
        if e.status == "intent" and pending is None:
            if p.before != grants or p.base_seq != applied_seq:
                problems.append(f"#{e.seq}: does not follow from the previous state")
            pending = e
        elif e.status == "applied" and pending and pending.proposal == e.proposal:
            pending, grants, applied_seq = None, p.after, e.seq
        else:
            problems.append(f"#{e.seq}: unexpected {e.status} entry")
    if pending:
        problems.append(f"#{pending.seq}: change was started but never completed")
    return problems


def check_live(iam, ledger: Ledger, cat: Catalog, account: str, region: str) -> list[str]:
    """Compare the deployed role with the ledger."""
    problems = []
    _, grants = ledger.head()
    if live_policy(iam, cat) != policies.fetcher_grants(cat, grants, account, region):
        problems.append("live policy differs from the last approved one")
    role = iam.get_role(RoleName=cat.fetcher_role)["Role"]
    boundary = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    if boundary != f"arn:aws:iam::{account}:policy/{cat.boundary_name}":
        problems.append("the permissions boundary is missing or different")
    inline = set(iam.list_role_policies(RoleName=cat.fetcher_role)["PolicyNames"])
    attached = iam.list_attached_role_policies(RoleName=cat.fetcher_role)["AttachedPolicies"]
    extra = inline - {policies.INLINE_POLICY_NAME}
    extra |= {a["PolicyName"] for a in attached} - {f"{cat.fetcher_role}-baseline"}
    if extra:
        problems.append(f"unexpected policies on the fetcher role: {sorted(extra)}")
    return problems


def check_cloudtrail(cloudtrail, cat: Catalog, account: str) -> list[str]:
    """Look for permission edits to the fetcher made by anyone but the applier.

    Uses CloudTrail event history, which is free and covers the last 90 days.
    """
    problems = []
    expected = f"arn:aws:sts::{account}:assumed-role/{cat.applier_role}/"
    pages = cloudtrail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": cat.fetcher_role}]
    )
    for page in pages:
        for found in page["Events"]:
            if found["EventName"] not in ("PutRolePolicy", "DeleteRolePolicy"):
                continue
            detail = json.loads(found["CloudTrailEvent"])
            actor = detail.get("userIdentity", {}).get("arn", "unknown")
            if detail.get("errorCode") is None and not actor.startswith(expected):
                problems.append(f"{found['EventName']} by {actor} at {found['EventTime']}")
    return problems
