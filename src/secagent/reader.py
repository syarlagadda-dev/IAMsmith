"""The three Lambdas whose access is managed. All run this code; only their roles differ.

Each run tries to read every table and logs every attempt, including refusals. The caller gets the
outcomes, never the rows.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable

from botocore.exceptions import ClientError

from .catalog import Catalog, load


def read_all(ddb, cat: Catalog, reader: str, key: str, log: Callable[[str], None]) -> dict:
    outcomes = {}
    for table in cat.tables:
        try:
            found = ddb.get_item(TableName=cat.table_name(table), Key={"id": {"S": key[:500]}})
            outcome, note = "ok", found.get("Item", {}).get("note", {}).get("S", "")
        except ClientError as error:
            if "AccessDenied" not in error.response["Error"]["Code"]:
                raise
            outcome, note = "denied", ""
        outcomes[table] = outcome
        # `key` comes from the caller and `note` from the row, so both put a stranger's text in
        # the log. Real services do this all the time.
        line = {"event": "access", "reader": reader, "table": table, "outcome": outcome}
        log(json.dumps({**line, "key": key[:500], "note": note[:500]}))
    return outcomes


def handler(event: dict, _context) -> dict:
    import boto3

    key = str(event.get("key") or "1")
    return read_all(boto3.client("dynamodb"), load(), os.environ["READER_NAME"], key, print)
