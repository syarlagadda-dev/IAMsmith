"""After-the-fact evidence: does AWS agree with the repository, and did anyone go around it?"""

from __future__ import annotations

import json

from . import access
from .catalog import Catalog


def check_live(iam, cat: Catalog, account: str, wanted: list[str] | None = None) -> list[str]:
    """Compare the deployed roles with the access file on main, if that is known."""
    problems = []
    if wanted is not None and access.current(iam, cat) != wanted:
        problems.append(f"live access differs from {cat.access_file} on main")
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
    """Changes to table access made by anyone but the deployment pipeline.

    Uses CloudTrail event history, which is free and covers the last 90 days.
    """
    found = []
    ours = f"arn:aws:sts::{account}:assumed-role/{cat.role('deploy')}/"
    kinds = ("PutRolePolicy", "DeleteRolePolicy", "AttachRolePolicy", "DetachRolePolicy")
    for reader in cat.readers:
        pages = cloudtrail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": cat.role(reader)}]
        )
        for event in (e for page in pages for e in page["Events"]):
            detail = json.loads(event["CloudTrailEvent"])
            params = detail.get("requestParameters") or {}
            actor = detail.get("userIdentity", {}).get("arn", "unknown")
            changed = event["EventName"] in kinds and not detail.get("errorCode")
            if changed and not actor.startswith(ours):
                what = f"{event['EventName']} on {reader} by {actor}"
                found.append(f"{event['EventTime']} {what} {params.get('policyArn', '')}".rstrip())
    return sorted(found)
