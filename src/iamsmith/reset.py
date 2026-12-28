"""Starts a new round of the experiment: the planted rows, and a clean slate.

Runs when somebody presses "Start over" on the page. There is no AI here and the input is ignored.
It does not touch permissions, because those are in the repository: to have the wrong ones back,
revert the pull request that fixed them.

"Never seen before" means nothing without a past, so it also writes a made-up month of activity: the
last week as log lines, and older days as daily counts. Both come from one record in scenario.py.
Then it starts the daily check, which works out the first findings from that and emails them. The
collector, the page and the agent ignore whatever is left of earlier rounds.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable

from . import scenario
from .catalog import Catalog, load
from .collector import MADE_UP, SETTINGS, round_lines, save_note

PATIENCE = 90  # seconds that new log lines may take to become searchable


def reset(
    ddb, logs, cat: Catalog, check: Callable[[], None], planted: bool = True
) -> dict:  # fmt: skip
    for table in cat.tables:
        name = cat.table_name(table)
        for page in ddb.get_paginator("scan").paginate(TableName=name, ProjectionExpression="id"):
            for item in page["Items"]:
                ddb.delete_item(TableName=name, Key=item)
        for values in scenario.rows(cat, table, planted):
            scenario.put_row(ddb, cat, table, values)

    start, wrote = int(time.time() * 1000), {}
    for table in cat.tables:
        where = {"logGroupName": cat.log_group(table), "logStreamName": f"{MADE_UP}{start}"}
        logs.create_log_stream(**where)
        days = scenario.log_lines(cat, table, start, planted)
        for day in days:
            logs.put_log_events(**where, logEvents=day)
        wrote[table] = sum(map(len, days))

    save_note(ddb, cat, "emailed", {"ids": []})
    save_note(ddb, cat, "case", {})
    counts = scenario.older_counts(cat, SETTINGS["window_days"])
    save_note(ddb, cat, "history", {"at": start, "days": counts, "note": "made up by the reset"})

    end = time.monotonic() + PATIENCE
    for table, lines in wrote.items():
        while _arrived(logs, cat, table, start) < lines:
            if time.monotonic() > end:
                raise RuntimeError("the new log lines are not searchable yet, so press Check now")
            time.sleep(2)
    check()
    return {"ok": True, "at": start}


def _arrived(logs, cat: Catalog, table: str, start: int) -> int:
    now = int(time.time() * 1000)
    return sum(line["made_up"] for line in round_lines(logs, cat, table, start, now))


def handler(_event: dict, _context) -> dict:
    import boto3

    cat, functions = load(), boto3.client("lambda")

    def check() -> None:
        reply = functions.invoke(FunctionName=cat.role("collector"), Payload=b'{"ask": "check"}')
        if "FunctionError" in reply:
            raise RuntimeError("the check failed. Its log says why")

    result = reset(boto3.client("dynamodb"), boto3.client("logs"), cat, check)
    print(json.dumps({"event": "reset", **result}))
    return result
