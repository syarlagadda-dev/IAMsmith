"""Starts a new round of the experiment: the planted rows, and a clean slate.

Runs when somebody presses "Start over" on the page. No AI is involved, and the input is the time.
It does not touch permissions, because those are in the repository: to have the wrong ones back,
revert the pull request that fixed them.

"Never seen before" means nothing without a past, so it also writes a made-up month of activity: the
last week as log lines, and older days as daily counts. Both come from one record in scenario.py.
The lines are written with today's date and say themselves when they are supposed to have happened,
because the real CloudWatch had not found backdated lines after 90 seconds.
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

HOUR = 60 * 60 * 1000
PATIENCE = 200  # seconds to wait until new log lines can be searched, before Lambda tries again


def reset(
    ddb, logs, cat: Catalog, check: Callable[[], None], planted: bool = True, at: int = 0
) -> dict:  # fmt: skip
    """Start the round that began `at` that time, or now. Lambda repeats a failed request up to two
    times. Those go on waiting for the same round, and do not write its lines again."""
    for table in cat.tables:
        name = cat.table_name(table)
        for page in ddb.get_paginator("scan").paginate(TableName=name, ProjectionExpression="id"):
            for item in page["Items"]:
                ddb.delete_item(TableName=name, Key=item)
        for values in scenario.rows(cat, table, planted):
            scenario.put_row(ddb, cat, table, values)

    start, wrote = at or int(time.time() * 1000), {}
    for table in cat.tables:
        where = {"logGroupName": cat.log_group(table), "logStreamName": f"{MADE_UP}{start}"}
        lines = scenario.log_lines(cat, table, start, planted)
        wrote[table] = len(lines)
        try:
            logs.create_log_stream(**where)
        except logs.exceptions.ResourceAlreadyExistsException:
            continue  # this is another try
        events = [{"timestamp": start, "message": json.dumps(line)} for line in lines]
        if refused := logs.put_log_events(**where, logEvents=events).get("rejectedLogEventsInfo"):
            raise RuntimeError(f"CloudWatch refused log lines of {table}: {refused}")

    save_note(ddb, cat, "emailed", {"ids": []})
    save_note(ddb, cat, "case", {})
    counts = scenario.older_counts(cat, SETTINGS["window_days"])
    save_note(ddb, cat, "history", {"at": start, "days": counts, "note": "made up by the reset"})

    end = time.monotonic() + PATIENCE
    for table, lines in wrote.items():
        while _arrived(logs, cat, table, start) < lines:
            if time.monotonic() > end:
                raise RuntimeError(f"the new log lines of {table} cannot be searched yet")
            time.sleep(2)
    check()
    return {"ok": True, "at": start}


def _arrived(logs, cat: Catalog, table: str, start: int) -> int:
    now = int(time.time() * 1000)
    return sum(line["made_up"] for line in round_lines(logs, cat, start, now, table))


def _asked_at(event: dict) -> int:
    """When the page asked, which is the same each time that Lambda tries again."""
    at = event.get("at")
    return at if type(at) is int and abs(time.time() * 1000 - at) < HOUR else 0


def handler(event: dict, _context) -> dict:
    import boto3

    cat, functions = load(), boto3.client("lambda")

    def check() -> None:
        reply = functions.invoke(FunctionName=cat.role("collector"), Payload=b'{"ask": "check"}')
        if "FunctionError" in reply:
            raise RuntimeError("the check failed. Its log says why")

    result = reset(boto3.client("dynamodb"), boto3.client("logs"), cat, check,
                   at=_asked_at(event))  # fmt: skip
    print(json.dumps({"event": "reset", **result}))
    return result
