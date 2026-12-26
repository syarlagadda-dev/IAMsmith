"""The workload whose permissions are managed: reads tables and logs, records every attempt.

DynamoDB does not write its own access logs to CloudWatch (CloudTrail data events can, but
they cost money), so the fetcher writes one log line per attempt to that table's log group.
"""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from .catalog import Catalog, load


def write_log(logs, group: str, stream: str, message: dict) -> None:
    event = {"timestamp": int(time.time() * 1000), "message": json.dumps(message)}
    try:
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
    except logs.exceptions.ResourceAlreadyExistsException:
        pass
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[event])


def fetch(ddb, logs, cat: Catalog, event: dict) -> dict:
    operation, name, key = event.get("op", "get"), event.get("target"), str(event.get("key", ""))
    kind = "logs" if operation == "read_logs" else "table"
    resource = cat.resources.get(f"{kind}:{name}")
    if operation not in ("get", "read_logs") or resource is None:
        return {"ok": False, "error": "bad request"}
    try:
        if kind == "table":
            data = ddb.get_item(TableName=resource.name, Key={"id": {"S": key or "-"}}).get("Item")
        else:
            found = logs.filter_log_events(logGroupName=resource.name, limit=20)
            data = [e["message"] for e in found["events"]]
        outcome = "ok"
    except ClientError as error:
        if "AccessDenied" not in error.response["Error"]["Code"]:
            raise
        data, outcome = None, "denied"
    # `key` comes from the caller, so it is attacker-controlled text inside a log line.
    line = {"event": "access", "resource": resource.id, "outcome": outcome, "key": key[:500]}
    group = cat.resources[f"logs:{name}"].name
    write_log(logs, group, time.strftime("%Y-%m-%d"), line)
    return {"ok": outcome == "ok", "outcome": outcome, "data": data}


def handler(event: dict, _context) -> dict:
    import boto3

    return fetch(boto3.client("dynamodb"), boto3.client("logs"), load(), event)
