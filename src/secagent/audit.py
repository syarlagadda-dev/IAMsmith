"""After-the-fact evidence: does the record hold together, and does AWS agree with it?"""

from __future__ import annotations

import json

from . import access
from .catalog import Catalog
from .ledger import GENESIS, Entry, Ledger, digest
from .proposal import Proposal, Rejected, verify


def check_chain(entries: list[Entry], public_key: str) -> list[str]:
    """Problems found by re-deriving every hash, signature and transition."""
    problems, prev_hash, applied_seq = [], GENESIS, 0
    known: tuple | None = None  # access after the last approved change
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
            if p.base_seq != applied_seq:
                problems.append(f"#{e.seq}: does not follow from the previous entry")
            if known is not None and p.before != known:
                problems.append(f"#{e.seq}: access was changed outside this process before it")
            pending = e
        elif e.status == "applied" and pending and pending.proposal == e.proposal:
            pending, known, applied_seq = None, p.after, e.seq
        else:
            problems.append(f"#{e.seq}: unexpected {e.status} entry")
    if pending:
        problems.append(f"#{pending.seq}: change was started but never completed")
    return problems


def check_live(iam, ledger: Ledger, cat: Catalog, account: str) -> list[str]:
    """Compare the deployed roles with the ledger."""
    problems, last = [], ledger.last()
    if last and access.current(iam, cat) != json.loads(last.proposal)["after"]:
        problems.append("live access differs from the last approved state")
    for reader in cat.readers:
        role = iam.get_role(RoleName=cat.role(reader))["Role"]
        boundary = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        if boundary != f"arn:aws:iam::{account}:policy/{cat.reader_boundary}":
            problems.append(f"{reader}: the permissions boundary is missing or different")
        expected = {cat.read_policy(t) for t in cat.tables} | {cat.baseline_policy(reader)}
        extra = set(access.attached(iam, cat, reader)) - expected
        extra |= set(iam.list_role_policies(RoleName=cat.role(reader))["PolicyNames"])
        if extra:
            problems.append(f"{reader}: unexpected policies {sorted(extra)}")
    return problems


def outside_changes(cloudtrail, cat: Catalog, account: str) -> list[str]:
    """Changes to table access made by anyone but the applier, such as setting up the scenario.

    Uses CloudTrail event history, which is free and covers the last 90 days.
    """
    found = []
    applier = f"arn:aws:sts::{account}:assumed-role/{cat.role('applier')}/"
    reads = {f"arn:aws:iam::{account}:policy/{cat.read_policy(t)}" for t in cat.tables}
    for reader in cat.readers:
        pages = cloudtrail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": cat.role(reader)}]
        )
        for event in (e for page in pages for e in page["Events"]):
            detail = json.loads(event["CloudTrailEvent"])
            params = detail.get("requestParameters") or {}
            actor = detail.get("userIdentity", {}).get("arn", "unknown")
            touches_access = event["EventName"] in ("PutRolePolicy", "DeleteRolePolicy") or (
                event["EventName"] in ("AttachRolePolicy", "DetachRolePolicy")
                and params.get("policyArn") in reads
            )
            if touches_access and not detail.get("errorCode") and not actor.startswith(applier):
                what = f"{event['EventName']} on {reader} by {actor}"
                found.append(f"{event['EventTime']} {what} {params.get('policyArn', '')}".rstrip())
    return sorted(found)
