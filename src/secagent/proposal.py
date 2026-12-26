"""Proposals, the guard that vets them, and human approval by Ed25519 signature."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import policies
from .catalog import Catalog

TTL_SECONDS = 3600
_DOMAIN = b"secagent-approval-v1\n"


class Rejected(Exception):
    """A deterministic rule refused the change. `rule` is stable, for logs and metrics."""

    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


@dataclass(frozen=True)
class Proposal:
    id: str
    task: str
    scope: tuple[str, ...]  # resources the human named when starting the task
    base_seq: int  # ledger position this was computed from
    before: tuple[str, ...]
    after: tuple[str, ...]
    policy_sha256: str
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
        for key in ("scope", "before", "after"):
            if not isinstance(raw[key], list) or not all(isinstance(x, str) for x in raw[key]):
                raise Rejected("malformed", f"{key} must be a list of strings")
            raw[key] = tuple(raw[key])
        for key in ("base_seq", "created_at", "expires_at"):
            if type(raw[key]) is not int:
                raise Rejected("malformed", f"{key} must be an integer")
        for key in ("id", "task", "policy_sha256", "reason"):
            if not isinstance(raw[key], str):
                raise Rejected("malformed", f"{key} must be a string")
        return cls(**raw)

    @property
    def added(self) -> list[str]:
        return sorted(set(self.after) - set(self.before))

    @property
    def removed(self) -> list[str]:
        return sorted(set(self.before) - set(self.after))


def policy_hash(cat: Catalog, grants: Iterable[str]) -> str:
    doc = policies.fetcher_grants(cat, grants, "${account_id}", "${region}")
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def build(
    cat: Catalog, task: str, scope: Iterable[str], base_seq: int, before: Iterable[str],
    grant: Iterable[str], revoke: Iterable[str], reason: str,
) -> Proposal:  # fmt: skip
    before, grant, revoke = set(before), set(grant), set(revoke)
    if unknown := (grant | revoke) - set(cat.resources):
        raise Rejected("unknown_resource", str(sorted(unknown)))
    if grant & revoke:
        raise Rejected("contradiction", str(sorted(grant & revoke)))
    after = (before | grant) - revoke
    now = int(time.time())
    return Proposal(
        id=uuid.uuid4().hex, task=task, scope=tuple(sorted(set(scope))), base_seq=base_seq,
        before=tuple(sorted(before)), after=tuple(sorted(after)),
        policy_sha256=policy_hash(cat, after), created_at=now, expires_at=now + TTL_SECONDS,
        reason=reason,
    )  # fmt: skip


def check(
    cat: Catalog, p: Proposal, head_seq: int, head_grants: Iterable[str], now: float | None = None
) -> None:
    """The rules. Runs before a human is asked and again, independently, in the applier."""
    now = time.time() if now is None else now
    mentioned = {*p.before, *p.after, *p.scope}
    if unknown := mentioned - set(cat.resources):
        raise Rejected("unknown_resource", str(sorted(unknown)))
    if too_high := [r for r in p.after if cat.resources[r].level > cat.ceiling]:
        raise Rejected("above_clearance", str(too_high))
    if p.base_seq != head_seq or set(p.before) != set(head_grants):
        raise Rejected("stale", f"based on #{p.base_seq}, ledger is at #{head_seq}")
    if not (p.added or p.removed):
        raise Rejected("no_change", "nothing to do")
    if outside := {*p.added, *p.removed} - set(p.scope):
        raise Rejected("out_of_scope", str(sorted(outside)))
    if p.policy_sha256 != policy_hash(cat, p.after):
        raise Rejected("policy_mismatch", "policy differs from what these grants compile to")
    if not p.created_at - 300 <= now <= p.expires_at <= p.created_at + TTL_SECONDS:
        raise Rejected("expired", "approval window has passed")


def sign(p: Proposal, key: Ed25519PrivateKey) -> str:
    return key.sign(_DOMAIN + p.to_json().encode()).hex()


def verify(p: Proposal, signature: str, public_key_hex: str) -> None:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature), _DOMAIN + p.to_json().encode())
    except (InvalidSignature, ValueError, TypeError) as error:
        raise Rejected("bad_signature", "not approved by the configured key") from error
