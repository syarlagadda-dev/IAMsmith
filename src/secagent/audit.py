"""After-the-fact evidence: does the record hold together, and does AWS agree with it?"""

from __future__ import annotations

import json
import time

from . import access, override
from .approval import EXCEPTION, FRESH_SECONDS, KEEP_SECONDS, PLAN, Approval, name
from .catalog import Catalog
from .ledger import GENESIS, Entry, Ledger
from .proposal import Proposal, Rejected

FINISHES = {("intent", "applied"), ("resetting", "reset"), ("overriding", "override")}


def check_chain(entries: list[Entry], approvals: dict[str, Approval]) -> list[str]:
    """Problems found by re-deriving every hash and transition, and matching every approval."""
    problems, prev_hash, prev_at, done_seq, current_round = [], GENESIS, 0, 0, 0
    # Older approvals have been cleaned up, so only recent ones can still be compared.
    compared_since = (time.time() - KEEP_SECONDS + FRESH_SECONDS) * 1000
    known: list | None = None  # access after the last reset or approved change
    pending: Entry | None = None
    for position, e in enumerate(entries, start=1):
        if e.seq != position or e.prev_hash != prev_hash:
            problems.append(f"#{e.seq}: chain is broken")
        if e.hash != e.digest():
            problems.append(f"#{e.seq}: entry was altered")
        if e.at < prev_at:
            problems.append(f"#{e.seq}: is dated before the entry it follows")
        prev_hash, prev_at = e.hash, e.at
        current_round += e.status == "resetting"
        if e.round != current_round:
            problems.append(f"#{e.seq}: is in the wrong round")
        if e.status == "resetting":
            pending = e  # a reset may also cut off a change that never finished
            continue
        if e.status != "reset":
            try:
                exception = e.status in ("overriding", "override")
                p = (override.Override if exception else Proposal).from_json(e.proposal)
            except (Rejected, json.JSONDecodeError) as error:
                problems.append(f"#{e.seq}: {error}")
                continue
            approval = approvals.get(name(EXCEPTION if exception else PLAN, e.proposal))
            missing = not approval and e.at > compared_since
            if missing or (approval and approval.by != e.approved_by):
                problems.append(f"#{e.seq}: there is no matching approval on record")
        if e.status in ("intent", "overriding") and pending is None:
            if p.base_seq != done_seq:
                problems.append(f"#{e.seq}: does not follow from the previous entry")
            if known is not None and list(p.before) != known:
                problems.append(f"#{e.seq}: access was changed outside this process before it")
            pending = e
        elif pending and (pending.status, e.status) in FINISHES and pending.proposal == e.proposal:
            pending, known, done_seq = None, e.access, e.seq
        else:
            problems.append(f"#{e.seq}: unexpected {e.status} entry")
    if pending:
        problems.append(f"#{pending.seq}: {pending.status} was started but never completed")
    return problems


def check_live(iam, ledger: Ledger, cat: Catalog, account: str) -> list[str]:
    """Compare the deployed roles with the ledger."""
    problems, last = [], ledger.last()
    if last and access.current(iam, cat) != last.access:
        problems.append("live access differs from the last recorded state")
    if last and last.status == "reset" and last.access != list(cat.start):
        problems.append("the last reset did not use the starting access in the catalog")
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
    """Changes to table access made by anyone but this project's own functions.

    Uses CloudTrail event history, which is free and covers the last 90 days.
    """
    found = []
    ours = tuple(
        f"arn:aws:sts::{account}:assumed-role/{cat.role(n)}/"
        for n in ("applier", "reset", "override")
    )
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
            if touches_access and not detail.get("errorCode") and not actor.startswith(ours):
                what = f"{event['EventName']} on {reader} by {actor}"
                found.append(f"{event['EventTime']} {what} {params.get('policyArn', '')}".rstrip())
    return sorted(found)
