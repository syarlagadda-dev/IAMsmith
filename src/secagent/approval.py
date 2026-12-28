"""What a person approved: one record per press of a button, in a table of its own.

Only the page's server can write here, and it does so only for someone who is signed in. The agent
can neither read nor write the table, so it cannot approve anything. The applier and the override
function can look a record up but not make one. Each record is named after the exact text that was
on the screen and says whether that was a plan or an exception, so it fits nothing else.

Records delete themselves after a week. The history keeps who approved what for good.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from .proposal import Rejected

PLAN, EXCEPTION = "plan", "exception"
FRESH_SECONDS = 600  # how soon after the press the change has to start
KEEP_SECONDS = 7 * 86400  # then DynamoDB deletes the record, some time in the next few days


@dataclass(frozen=True)
class Approval:
    by: str  # the person's id in Cognito, which is random and not an email address
    at: int  # milliseconds since 1970


def name(kind: str, text: str) -> str:
    return hashlib.sha256(f"{kind}\n{text}".encode()).hexdigest()


class Approvals:
    def __init__(self, ddb, table: str):
        self.ddb, self.table = ddb, table

    @staticmethod
    def _read(item: dict) -> Approval:
        return Approval(item["by"]["S"], int(item["at"]["N"]))

    def record(self, kind: str, text: str, by: str) -> None:
        key = {"pk": {"S": "approval"}, "id": {"S": name(kind, text)}}
        now = time.time()
        item = {**key, "by": {"S": by}, "at": {"N": str(int(now * 1000))},
                "expires": {"N": str(int(now) + KEEP_SECONDS)}}  # fmt: skip
        self.ddb.put_item(TableName=self.table, Item=item)

    def find(self, kind: str, text: str) -> Approval:
        key = {"pk": {"S": "approval"}, "id": {"S": name(kind, text)}}
        found = self.ddb.get_item(TableName=self.table, Key=key, ConsistentRead=True)
        if "Item" not in found:
            raise Rejected("not_approved", f"nobody approved exactly this {kind}")
        return self._read(found["Item"])

    def find_fresh(self, kind: str, text: str) -> Approval:
        approval = self.find(kind, text)
        if time.time() * 1000 - approval.at > FRESH_SECONDS * 1000:
            raise Rejected("approval_expired", "it was approved too long ago, so approve it again")
        return approval

    def all(self) -> dict[str, Approval]:
        found, extra = {}, {}
        while True:
            page = self.ddb.query(
                TableName=self.table,
                KeyConditionExpression="pk = :p",
                ExpressionAttributeValues={":p": {"S": "approval"}},
                ConsistentRead=True,
                **extra,
            )
            found |= {i["id"]["S"]: self._read(i) for i in page["Items"]}
            if "LastEvaluatedKey" not in page:
                return found
            extra = {"ExclusiveStartKey": page["LastEvaluatedKey"]}
