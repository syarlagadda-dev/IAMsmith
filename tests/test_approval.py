"""Guard rules, signatures, the applier and the ledger."""

import dataclasses
import json
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secagent import audit, policies
from secagent.cli import describe
from secagent.ledger import Ledger
from secagent.proposal import Proposal, Rejected, build, check, policy_hash, sign
from secagent.sim import ACCOUNT, REGION

PAYROLL = ["table:payroll"]


def orders(cat, **changes):
    p = build(cat, "t", ["table:orders"], 0, [], ["table:orders"], [], "r")
    return dataclasses.replace(p, **changes)


@pytest.mark.parametrize(
    "rule,make",
    [
        ("above_clearance", lambda c: build(c, "t", PAYROLL, 0, [], PAYROLL, [], "")),
        ("out_of_scope", lambda c: orders(c, scope=("table:products",))),
        ("stale", lambda c: orders(c, base_seq=4)),
        ("stale", lambda c: orders(c, before=("logs:orders",))),
        ("no_change", lambda c: orders(c, after=())),
        ("unknown_resource", lambda c: orders(c, after=("table:*",))),
        ("policy_mismatch", lambda c: orders(c, policy_sha256=policy_hash(c, ["logs:orders"]))),
        ("expired", lambda c: orders(c, created_at=1, expires_at=2)),
        ("expired", lambda c: orders(c, expires_at=2**40)),
    ],
)  # fmt: skip
def test_applier_rejects_even_signed_rule_breakers(cat, world, approver, rule, make):
    p = make(cat)
    with pytest.raises(Rejected) as caught:
        approver.apply(world, p)
    assert caught.value.rule == rule
    assert world.live_policy() is None and world.ledger.entries() == []


def test_signature_must_match_key_and_content(cat, world, approver):
    p = orders(cat)
    signature = sign(p, approver.key)
    tampered = dataclasses.replace(p, reason="something else")
    attempts = [
        (p, sign(p, Ed25519PrivateKey.generate())),
        (tampered, signature),
        (p, ""),
        (p, "zz"),
    ]
    for proposal, sig in attempts:
        with pytest.raises(Rejected, match="bad_signature"):
            world.apply(approver.public, proposal.to_json(), sig)
    assert world.live_policy() is None


def test_approved_change_applies_once(cat, world, approver):
    assert world.fetch("orders", "o1")["outcome"] == "denied"
    p, result = approver.change(world, grant=["table:orders"])
    assert result["seq"] == 2
    assert world.fetch("orders", "o1")["ok"]
    assert world.fetch("products", "p1")["outcome"] == "denied"
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, p)


def test_revoking_everything_removes_the_policy(world, approver):
    approver.change(world, grant=["table:orders", "logs:orders"])
    assert world.fetch("orders", op="read_logs")["ok"]
    approver.change(world, revoke=["table:orders", "logs:orders"])
    assert world.live_policy() is None
    assert world.fetch("orders", "o1")["outcome"] == "denied"


def test_drift_blocks_new_changes_and_is_reported(cat, world, approver):
    document = policies.fetcher_grants(cat, ["table:products"], ACCOUNT, REGION)
    world.iam.put_role_policy(
        RoleName=cat.fetcher_role,
        PolicyName=policies.INLINE_POLICY_NAME,
        PolicyDocument=json.dumps(document),
    )
    with pytest.raises(Rejected, match="drift"):
        approver.change(world, grant=["table:orders"])
    assert "differs" in audit.check_live(world.iam, world.ledger, cat, ACCOUNT, REGION)[0]


def test_audit_reports_extra_policies_on_the_role(cat, world):
    document = json.dumps(policies.fetcher_grants(cat, ["table:orders"], ACCOUNT, REGION))
    world.iam.put_role_policy(
        RoleName=cat.fetcher_role, PolicyName="extra", PolicyDocument=document
    )
    found = audit.check_live(world.iam, world.ledger, cat, ACCOUNT, REGION)
    assert found == ["unexpected policies on the fetcher role: ['extra']"]


def test_crash_between_intent_and_write_can_only_be_finished(world, approver, monkeypatch):
    seq, grants = world.ledger.head()
    p = build(world.cat, "t", ["table:orders"], seq, grants, ["table:orders"], [], "r")
    real_client = world.client

    def crashing(role, service):
        client = real_client(role, service)
        if service == "iam":
            client.put_role_policy = lambda **_kwargs: 1 / 0
        return client

    with monkeypatch.context() as m:
        m.setattr(world, "client", crashing)
        with pytest.raises(ZeroDivisionError):
            approver.apply(world, p)
    assert [e.status for e in world.ledger.entries()] == ["intent"]
    assert "never completed" in audit.check_chain(world.ledger.entries(), approver.public)[0]

    other = build(world.cat, "t", ["logs:orders"], 0, [], ["logs:orders"], [], "r")
    with pytest.raises(Rejected, match="unfinished_change"):
        approver.apply(world, other)
    assert approver.apply(world, p)["ok"]
    assert audit.check_chain(world.ledger.entries(), approver.public) == []


def test_two_changes_from_the_same_state_cannot_both_land(cat, world, approver):
    first, second = orders(cat), orders(cat)
    approver.apply(world, first)
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, second)
    ledger = Ledger(world.ddb, cat.ledger_table)
    with pytest.raises(Rejected, match="stale"):
        ledger.append(ledger.entries()[0], "applied", "{}", "")


def test_ledger_tampering_is_detected(cat, world, approver):
    approver.change(world, grant=["table:orders"])
    entries = world.ledger.entries()
    assert audit.check_chain(entries, approver.public) == []
    p = Proposal.from_json(entries[0].proposal)
    forged = dataclasses.replace(p, after=("table:products",)).to_json()
    edited = [dataclasses.replace(entries[0], proposal=forged), entries[1]]
    assert any("altered" in x for x in audit.check_chain(edited, approver.public))
    assert audit.check_chain(entries[1:], approver.public)
    assert audit.check_chain(entries, "00" * 32)


def test_applier_role_needs_the_boundary_in_place(cat, world, approver):
    world.iam.delete_role_permissions_boundary(RoleName=cat.fetcher_role)
    with pytest.raises(ClientError, match="implicitDeny"):
        approver.change(world, grant=["table:orders"])
    assert world.live_policy() is None


def test_approver_screen_neutralises_model_text(cat):
    p = orders(cat, reason="ok\x1b[2K\r\u202e\nChange: none")
    screen = describe(cat, p)
    assert "+ table:orders  (internal)" in screen
    assert not {"\x1b", "\r", "\u202e"} & set(screen)
    assert '"ok[2KChange: none"' in screen


def test_malformed_proposals_are_rejected():
    for text in ("[]", "{}", json.dumps({"id": 1})):
        with pytest.raises(Rejected, match="malformed"):
            Proposal.from_json(text)


def test_cloudtrail_check_flags_other_actors(cat):
    good = f"arn:aws:sts::{ACCOUNT}:assumed-role/{cat.applier_role}/x"
    bad = f"arn:aws:iam::{ACCOUNT}:user/mallory"

    def event(arn):
        detail = {"userIdentity": {"arn": arn}}
        return {"EventName": "PutRolePolicy", "EventTime": datetime.now(UTC),
                "CloudTrailEvent": json.dumps(detail)}  # fmt: skip

    class Trail:
        def get_paginator(self, _name):
            return self

        def paginate(self, **_kwargs):
            return [{"Events": [event(good), event(bad)]}]

    problems = audit.check_cloudtrail(Trail(), cat, ACCOUNT)
    assert len(problems) == 1 and "mallory" in problems[0]


def test_check_accepts_the_honest_case(cat):
    check(cat, orders(cat), 0, [])
