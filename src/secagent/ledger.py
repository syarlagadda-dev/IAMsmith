"""Hash-chained record of every permission change, stored in DynamoDB.

Each change writes an "intent" entry before touching IAM and an "applied" entry after. Both
carry the approved proposal and who approved it. The approvals are kept in another table, which the
functions that write here cannot write to, so an auditor can compare the two.

A reset writes "resetting" and "reset" the same way and starts a new round. History is kept.
Proposals name the entry they follow, so a reset also makes every earlier proposal stale.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable
from dataclasses import dataclass, replace

from botocore.exceptions import ClientError

from .catalog import Catalog
from .proposal import Proposal, Rejected

GENESIS = "0" * 64


@dataclass(frozen=True)
class Entry:
    seq: int
    round: int
    at: int  # milliseconds since 1970
    status: str  # "intent" then "applied", or "resetting" then "reset"
    proposal: str  # for a reset, the starting access
    approved_by: str  # empty for a reset
    prev_hash: str
    hash: str = ""

    @property
    def unfinished(self) -> bool:
        return self.status in ("intent", "resetting")

    @property
    def access(self) -> list[str]:
        """The access this entry leads to."""
        content = json.loads(self.proposal)
        if self.status in ("resetting", "reset"):
            return content
        return content["after"]

    def digest(self) -> str:
        body = [self.seq, self.round, self.at, self.status, self.proposal, self.approved_by,
                self.prev_hash]  # fmt: skip
        return hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()


def choices(entries: Iterable[Entry], cat: Catalog) -> set[str]:
    """Where access differs from the chart because the person approved it, this round.

    Reviews leave these alone. A later plan or a reset ends them.
    """
    found: set[str] = set()
    for e in entries:
        if e.status == "resetting":
            found.clear()
        elif e.status == "applied":
            p = Proposal.from_json(e.proposal)
            decided = {*p.added, *p.removed, *p.keep}
            found -= decided
            found |= {a for a in decided if (a in p.after) != cat.cleared(a)}
    return found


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
            **{k: int(item[k]["N"]) for k in ("seq", "round", "at")},
            **{k: item[k]["S"] for k in ("status", "proposal", "approved_by", "prev_hash", "hash")},
        )

    def round_start(self) -> int:
        """When the newest reset began, in milliseconds."""
        return next((e.at for e in reversed(self.entries()) if e.status == "resetting"), 0)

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

    def append(
        self, last: Entry | None, status: str, proposal: str, approved_by: str = ""
    ) -> Entry:
        seq, number, prev = (last.seq + 1, last.round, last.hash) if last else (1, 0, GENESIS)
        number += status == "resetting"
        entry = Entry(seq, number, int(time.time() * 1000), status, proposal, approved_by, prev)
        entry = replace(entry, hash=entry.digest())
        numbers = {k: {"N": str(getattr(entry, k))} for k in ("seq", "round", "at")}
        texts = ("status", "proposal", "approved_by", "prev_hash", "hash")
        try:
            self.ddb.put_item(
                TableName=self.table,
                Item={
                    "pk": {"S": "ledger"},
                    **numbers,
                    **{k: {"S": getattr(entry, k)} for k in texts},
                },
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise Rejected("stale", "another change was recorded first") from error
            raise
        return entry
