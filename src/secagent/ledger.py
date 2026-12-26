"""Hash-chained record of every permission change, stored in DynamoDB.

Each change writes an "intent" entry before touching IAM and an "applied" entry after. Both
carry the signed proposal, so an auditor can re-verify every approval from the ledger alone.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from botocore.exceptions import ClientError

from .proposal import Rejected

GENESIS = "0" * 64


@dataclass(frozen=True)
class Entry:
    seq: int
    status: str  # "intent" or "applied"
    proposal: str
    signature: str
    prev_hash: str
    hash: str


def digest(seq: int, status: str, proposal: str, signature: str, prev_hash: str) -> str:
    body = json.dumps([seq, status, proposal, signature, prev_hash], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class Ledger:
    def __init__(self, ddb, table: str):
        self.ddb, self.table = ddb, table

    def _query(self, **extra) -> dict:
        return self.ddb.query(
            TableName=self.table,
            KeyConditionExpression="pk = :p",
            ExpressionAttributeValues={":p": {"S": "ledger"}},
            ConsistentRead=True,
            **extra,
        )

    @staticmethod
    def _entry(item: dict) -> Entry:
        return Entry(
            seq=int(item["seq"]["N"]),
            **{k: item[k]["S"] for k in ("status", "proposal", "signature", "prev_hash", "hash")},
        )

    def last(self) -> Entry | None:
        items = self._query(ScanIndexForward=False, Limit=1)["Items"]
        return self._entry(items[0]) if items else None

    def entries(self) -> list[Entry]:
        found, extra = [], {}
        while True:
            page = self._query(**extra)
            found += [self._entry(i) for i in page["Items"]]
            if "LastEvaluatedKey" not in page:
                return found
            extra = {"ExclusiveStartKey": page["LastEvaluatedKey"]}

    def head(self) -> tuple[int, list[str]]:
        """Current position and approved grants."""
        last = self.last()
        return (last.seq, json.loads(last.proposal)["after"]) if last else (0, [])

    def append(self, last: Entry | None, status: str, proposal: str, signature: str) -> Entry:
        seq, prev = (last.seq + 1, last.hash) if last else (1, GENESIS)
        entry = Entry(
            seq, status, proposal, signature, prev, digest(seq, status, proposal, signature, prev)
        )
        try:
            self.ddb.put_item(
                TableName=self.table,
                Item={
                    "pk": {"S": "ledger"},
                    "seq": {"N": str(seq)},
                    "status": {"S": status},
                    "proposal": {"S": proposal},
                    "signature": {"S": signature},
                    "prev_hash": {"S": prev},
                    "hash": {"S": entry.hash},
                },
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise Rejected("stale", "another change was recorded first") from error
            raise
        return entry
