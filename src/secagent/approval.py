"""What a person approved: one record per press of a button, in a table of its own.

Only the page's server can write here, and it does so only for someone who is signed in. The agent
can neither read nor write the table, so it cannot approve anything. The applier can look a record
up but not make one. Each record is named after exactly what the plan on the screen changes and the
history entry it is based on, so it fits nothing else.

Records delete themselves after a week. The history keeps who approved what for good.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from .proposal import Proposal, Rejected

FRESH_SECONDS = 600  # how soon after the press the change has to start
KEEP_SECONDS = 7 * 86400  # then DynamoDB deletes the record, some time in the next few days


WHOLE_PLAN = (
    "nobody approved exactly this, so nothing was changed. A call must have the same based_on, and "
    "every grant, revoke and keep of one approved plan, with nothing missing, added or different"
)


@dataclass(frozen=True)
class Approval:
    by: str  # the person's id in Cognito, which is random and not an email address
    at: int  # milliseconds since 1970
    before: list[str]  # the access that the plan on the screen started from


def name(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Approvals:
    def __init__(self, ddb, table: str):
        self.ddb, self.table = ddb, table

    @staticmethod
    def _read(item: dict) -> Approval:
        return Approval(item["by"]["S"], int(item["at"]["N"]), json.loads(item["before"]["S"]))

    def record(self, plan: Proposal, by: str) -> None:
        key = {"pk": {"S": "approval"}, "id": {"S": name(plan.call.text())}}
        now = time.time()
        item = {**key, "by": {"S": by}, "at": {"N": str(int(now * 1000))},
                "before": {"S": json.dumps(plan.before)},
                "expires": {"N": str(int(now) + KEEP_SECONDS)}}  # fmt: skip
        self.ddb.put_item(TableName=self.table, Item=item)

    def find(self, text: str) -> Approval:
        key = {"pk": {"S": "approval"}, "id": {"S": name(text)}}
        found = self.ddb.get_item(TableName=self.table, Key=key, ConsistentRead=True)
        if "Item" not in found:
            raise Rejected("not_approved", WHOLE_PLAN)
        return self._read(found["Item"])

    def find_fresh(self, text: str) -> Approval:
        approval = self.find(text)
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
