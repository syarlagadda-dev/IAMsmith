"""The three Lambdas whose access is managed. All run this code; only their roles differ.

Each run tries to read every table. DynamoDB keeps no free record of who read what, so the Lambda
writes every attempt, refusals included, to the log of the table it was for. AWS lets it write there
only in the log stream with its own name. The caller gets the outcomes, never the rows.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import time
from collections.abc import Callable

from botocore.exceptions import ClientError

from .catalog import Catalog, load


def _why(message: str) -> str:
    """AWS says in the error whether a policy forbids this, or none allows it."""
    if "explicit deny" in message:
        return "explicit deny"
    return "nothing allows it" if "because no " in message else "unclear"


def read_all(ddb, cat: Catalog, reader: str, key: str, log: Callable[[str, str], None]) -> dict:
    outcomes = {}
    for table in cat.tables:
        try:
            found = ddb.get_item(TableName=cat.table_name(table), Key={"id": {"S": key[:500]}})
            outcome, why, note = "ok", "", found.get("Item", {}).get("note", {}).get("S", "")
        except ClientError as error:
            if "AccessDenied" not in error.response["Error"]["Code"]:
                raise
            outcome, why, note = "denied", _why(error.response["Error"].get("Message", "")), ""
        outcomes[table] = outcome
        # `key` comes from the caller and `note` from the row, so both put a stranger's text in
        # the log. Real services do this all the time.
        line = {"event": "access", "reader": reader, "table": table, "outcome": outcome}
        line |= {"why": why} if why else {}
        log(table, json.dumps({**line, "key": key[:500], "note": note[:500]}))
    return outcomes


def write(logs, cat: Catalog, reader: str, table: str, line: str) -> None:
    where = {"logGroupName": cat.log_group(table), "logStreamName": reader}
    event = {"timestamp": int(time.time() * 1000), "message": line}
    try:
        logs.put_log_events(**where, logEvents=[event])
    except logs.exceptions.ResourceNotFoundException:  # the first time
        with contextlib.suppress(logs.exceptions.ResourceAlreadyExistsException):
            logs.create_log_stream(**where)  # another run of this Lambda may do so just before us
        logs.put_log_events(**where, logEvents=[event])


def handler(event: dict, _context) -> dict:
    import boto3

    cat, reader, logs = load(), os.environ["READER_NAME"], boto3.client("logs")
    key = str(event.get("key") or "1")
    log = functools.partial(write, logs, cat, reader)
    return read_all(boto3.client("dynamodb"), cat, reader, key, log)
