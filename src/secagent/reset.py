"""Starts a new round of the experiment: the planted access, the planted rows, a clean slate.

Terraform calls this on every apply. There is no AI here and the input is ignored. AWS lets this
role add only the starting access in catalog.json.

The agent keeps no memory of its own. What it could remember from an earlier round is in the
Lambdas' logs and the ledger, so it reads only logs written after the last ledger entry.
"""

from __future__ import annotations

import json
import os
import time

from . import access, scenario
from .catalog import Catalog, load
from .ledger import Ledger


def reset(
    iam, ddb, cat: Catalog, account: str, planted: bool = True, settle_seconds: float = 10
) -> dict:
    ledger, start = Ledger(ddb, cat.ledger_table), list(cat.start)
    # Recorded first, which makes every earlier proposal and approval unusable from here on.
    opened = ledger.append(ledger.last(), "resetting", json.dumps(start))

    for table in cat.tables:
        name, wanted = cat.table_name(table), scenario.rows(cat, table, planted)
        for page in ddb.get_paginator("scan").paginate(TableName=name, ProjectionExpression="id"):
            for item in page["Items"]:
                ddb.delete_item(TableName=name, Key=item)
        for values in wanted:
            scenario.put_row(ddb, cat, table, values)

    live = access.current(iam, cat)
    for item in sorted(set(live) - set(start)):
        access.revoke(iam, cat, account, item)
    for item in sorted(set(start) - set(live)):
        access.grant(iam, cat, account, item)
    deadline = time.monotonic() + 30
    while access.current(iam, cat) != start:  # IAM reads are eventually consistent
        if time.monotonic() > deadline:
            raise RuntimeError("IAM does not show the starting access yet; run the reset again")
        time.sleep(1)
    time.sleep(settle_seconds)  # so a read just after the reset is judged by the new access

    done = ledger.append(opened, "reset", opened.proposal)
    return {"ok": True, "round": done.round, "seq": done.seq, "access": start}


def handler(_event: dict, _context) -> dict:
    import boto3

    result = reset(boto3.client("iam"), boto3.client("dynamodb"), load(), os.environ["ACCOUNT_ID"])
    print(json.dumps({"event": "reset", **result}))
    return result
