"""Starts a new round of the experiment: the planted rows, and a clean slate.

Runs when somebody presses "Start over" on the page. There is no AI here and the input is ignored.
It does not touch permissions, because those are in the repository: to have the wrong ones back,
revert the pull request that fixed them.

The agent keeps no memory of its own. What it could remember from an earlier round is in the logs,
and it reads only what was written after the last line this function logs.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable

from . import scenario
from .catalog import Catalog, load


def reset(
    ddb, logs, cat: Catalog, log: Callable[[str], None], planted: bool = True
) -> dict:  # fmt: skip
    started = int(time.time() * 1000)
    for table in cat.tables:
        name, wanted = cat.table_name(table), scenario.rows(cat, table, planted)
        for page in ddb.get_paginator("scan").paginate(TableName=name, ProjectionExpression="id"):
            for item in page["Items"]:
                ddb.delete_item(TableName=name, Key=item)
        for values in wanted:
            scenario.put_row(ddb, cat, table, values)
        scenario.log_rows(logs, cat, table, wanted)
    log(json.dumps({"event": "reset", "at": started}))
    return {"ok": True, "at": started}


def handler(_event: dict, _context) -> dict:
    import boto3

    return reset(boto3.client("dynamodb"), boto3.client("logs"), load(), print)
