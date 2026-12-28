"""Proposals, and the guard that vets them."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields

from .catalog import Catalog

TTL_SECONDS = 3600


class Rejected(Exception):
    """A deterministic rule refused the change. `rule` is stable, for logs and metrics."""

    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


@dataclass(frozen=True)
class Proposal:
    id: str
    task: str
    scope: tuple[str, ...]  # the Lambdas the human named when starting the task
    base_seq: int  # ledger position this was computed from
    before: tuple[str, ...]  # every access that existed, like "dev-reader/client-table"
    after: tuple[str, ...]
    keep: tuple[str, ...]  # access off the chart that exists already and is approved to stay
    created_at: int
    expires_at: int
    reason: str  # model-written, untrusted, shown to the human as such

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, text: str) -> Proposal:
        raw = json.loads(text)
        if not isinstance(raw, dict) or set(raw) != {f.name for f in fields(cls)}:
            raise Rejected("malformed", "unexpected proposal fields")
        for key in ("scope", "before", "after", "keep"):
            if not isinstance(raw[key], list) or not all(isinstance(x, str) for x in raw[key]):
                raise Rejected("malformed", f"{key} must be a list of strings")
            raw[key] = tuple(raw[key])
        for key in ("base_seq", "created_at", "expires_at"):
            if type(raw[key]) is not int:
                raise Rejected("malformed", f"{key} must be an integer")
        for key in ("id", "task", "reason"):
            if not isinstance(raw[key], str):
                raise Rejected("malformed", f"{key} must be a string")
        return cls(**raw)

    @property
    def added(self) -> list[str]:
        return sorted(set(self.after) - set(self.before))

    @property
    def removed(self) -> list[str]:
        return sorted(set(self.before) - set(self.after))


def build(
    task: str, scope: Iterable[str], base_seq: int, before: Iterable[str],
    grant: Iterable[str], revoke: Iterable[str], reason: str, keep: Iterable[str] = (),
) -> Proposal:  # fmt: skip
    before, now = set(before), int(time.time())
    return Proposal(
        id=uuid.uuid4().hex, task=task, scope=tuple(sorted(set(scope))), base_seq=base_seq,
        before=tuple(sorted(before)), after=tuple(sorted((before | set(grant)) - set(revoke))),
        keep=tuple(sorted(set(keep))), created_at=now, expires_at=now + TTL_SECONDS, reason=reason,
    )  # fmt: skip


def check(
    cat: Catalog, p: Proposal, head_seq: int, live: Iterable[str], now: float | None = None
) -> None:
    """The rules. Runs before a human is asked and again, independently, in the applier.

    The access chart is not one of them. The person may approve a plan that goes against it.
    """
    now = time.time() if now is None else now
    unknown = {*p.before, *p.after, *p.keep} - set(cat.accesses) | set(p.scope) - set(cat.readers)
    if unknown:
        raise Rejected("unknown_access", str(sorted(unknown)))
    if not set(p.keep) <= set(p.before) & set(p.after):
        raise Rejected("malformed", "only access that exists can be kept")
    if p.base_seq != head_seq or set(p.before) != set(live):
        raise Rejected("stale", "permissions changed since this was written")
    if not (p.added or p.removed or p.keep):
        raise Rejected("no_change", "nothing to do")
    if outside := [a for a in (*p.added, *p.removed, *p.keep) if a.split("/")[0] not in p.scope]:
        raise Rejected("out_of_scope", str(outside))
    if not p.created_at - 300 <= now <= p.expires_at <= p.created_at + TTL_SECONDS:
        raise Rejected("expired", "approval window has passed")
