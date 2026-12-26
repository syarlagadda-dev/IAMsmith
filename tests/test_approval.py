"""Guard rules, signatures, the applier and the ledger."""

import dataclasses
import json
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secagent import access, audit
from secagent.catalog import load
from secagent.cli import describe
from secagent.proposal import Proposal, Rejected, sign
from secagent.sim import ACCOUNT

FIX = "dev-reader/dev-table"
EXCESS = "client-reader/admin-table"


@pytest.mark.parametrize(
    "rule,changes",
    [
        ("above_clearance", {"after": ("dev-reader/admin-table",)}),
        ("out_of_scope", {"scope": ("client-reader",)}),
        ("stale", {"base_seq": 1}),
        ("stale", {"before": tuple(sorted(set(load().start) - {"client-reader/client-table"}))}),
        ("no_change", {"after": None}),
        ("unknown_access", {"after": ("dev-reader/*",)}),
        ("unknown_access", {"scope": ("other",)}),
        ("expired", {"created_at": 1, "expires_at": 2}),
        ("expired", {"expires_at": 2**40}),
    ],
)
def test_applier_rejects_even_signed_rule_breakers(world, approver, rule, changes):
    p, before = approver.propose(world, [FIX]), world.access()
    if "after" in changes:
        changes = {"after": tuple(sorted({*p.before, *(changes["after"] or ())}))}
    with pytest.raises(Rejected) as caught:
        approver.apply(world, dataclasses.replace(p, **changes))
    assert caught.value.rule == rule
    assert world.access() == before and world.ledger.last().status == "reset"


def test_signature_must_match_key_and_content(world, approver):
    p, before = approver.propose(world, [FIX]), world.access()
    signature = sign(p, approver.key)
    attempts = [
        (p, sign(p, Ed25519PrivateKey.generate())),
        (dataclasses.replace(p, reason="something else"), signature),
        (p, ""),
        (p, "zz"),
    ]
    for proposal, sig in attempts:
        with pytest.raises(Rejected, match="bad_signature"):
            world.apply(approver.public, proposal.to_json(), sig)
    assert world.access() == before


def test_approved_change_applies_once(world, approver):
    assert world.run_reader("dev-reader")["dev-table"] is None
    assert world.run_reader("client-reader")["admin-table"]
    p, result = approver.change(world, [FIX], [EXCESS])
    assert result["seq"] == 4
    assert world.run_reader("dev-reader")["dev-table"]
    assert world.run_reader("client-reader")["admin-table"] is None
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, p)


def test_aws_refuses_a_hijacked_applier(cat, world):
    """No signature, no guard, straight to IAM: clearance still holds."""
    iam = world.client("applier", "iam")
    for item in cat.accesses:
        if cat.cleared(item):
            access.grant(iam, cat, ACCOUNT, item)
        else:
            with pytest.raises(ClientError, match="AccessDenied"):
                access.grant(iam, cat, ACCOUNT, item)
    with pytest.raises(ClientError, match="AccessDenied"):
        iam.attach_role_policy(
            RoleName=cat.role("client-reader"),
            PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
        )


def test_admin_access_attached_by_someone_else_is_capped_by_the_boundary(cat, world):
    everything = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    document = json.dumps({"Version": "2012-10-17", "Statement": [everything]})
    role = cat.role("client-reader")
    world.iam.put_role_policy(RoleName=role, PolicyName="extra", PolicyDocument=document)
    with pytest.raises(ClientError, match="AccessDenied"):
        world.client("client-reader", "dynamodb").scan(TableName=cat.table_name("dev-table"))
    found = audit.check_live(world.iam, world.ledger, cat, ACCOUNT)
    assert found == ["client-reader: unexpected policies ['extra']"]


def test_outside_changes_make_a_proposal_stale_and_show_in_the_audit(cat, world, approver):
    approver.change(world, [FIX])
    p = approver.propose(world, revoke=[EXCESS])
    access.grant(world.iam, cat, ACCOUNT, "admin-reader/dev-table")
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, p)
    assert "differs" in audit.check_live(world.iam, world.ledger, cat, ACCOUNT)[0]
    approver.change(world, revoke=[EXCESS])
    problems = audit.check_chain(world.ledger.entries(), approver.public)
    assert problems == ["#5: access was changed outside this process before it"]


def test_crash_halfway_can_only_be_finished(cat, world, approver, monkeypatch):
    p, real = approver.propose(world, [FIX], [EXCESS]), access.grant
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            approver.apply(world, p)
    assert access.grant is real
    assert EXCESS not in world.access() and FIX not in world.access()
    assert "never completed" in audit.check_chain(world.ledger.entries(), approver.public)[0]
    with pytest.raises(Rejected, match="unfinished_change"):
        approver.apply(world, approver.propose(world, ["admin-reader/dev-table"]))
    assert approver.apply(world, p)["ok"]
    assert FIX in world.access()
    assert audit.check_chain(world.ledger.entries(), approver.public) == []


def test_reset_restores_the_start_and_keeps_history(cat, world, approver):
    used, _ = approver.change(world, [FIX], [EXCESS])
    access.grant(world.iam, cat, ACCOUNT, "dev-reader/admin-table")
    extra = {"id": {"S": "9"}, "note": {"S": "left over"}}
    world.ddb.put_item(TableName=cat.table_name("dev-table"), Item=extra)
    waiting = approver.propose(world, ["admin-reader/dev-table"])

    assert world.reset()["round"] == 2
    assert world.access() == list(cat.start)
    assert world.ddb.scan(TableName=cat.table_name("dev-table"))["Count"] == 1
    for old in (used, waiting):
        with pytest.raises(Rejected, match="stale"):
            approver.apply(world, old)
    entries = world.ledger.entries()
    assert [e.round for e in entries] == [1, 1, 1, 1, 2, 2]
    assert audit.check_chain(entries, approver.public) == []
    assert audit.check_live(world.iam, world.ledger, cat, ACCOUNT) == []
    assert approver.change(world, [FIX])[1]["ok"]


def test_reset_cuts_off_an_unfinished_change(world, approver, monkeypatch):
    p = approver.propose(world, [FIX], [EXCESS])
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            approver.apply(world, p)
    world.reset()
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, p)
    assert audit.check_chain(world.ledger.entries(), approver.public) == []


def test_aws_limits_a_hijacked_reset_to_the_starting_access(cat, world):
    iam = world.client("reset", "iam")
    for item in set(cat.accesses) - set(cat.start):
        with pytest.raises(ClientError, match="AccessDenied"):
            access.grant(iam, cat, ACCOUNT, item)


def test_two_writers_cannot_take_the_same_ledger_slot(world, approver):
    approver.change(world, [FIX])
    with pytest.raises(Rejected, match="stale"):
        world.ledger.append(world.ledger.entries()[0], "applied", "{}", "")


def test_ledger_tampering_is_detected(world, approver):
    approver.change(world, [FIX])
    entries = world.ledger.entries()
    assert audit.check_chain(entries, approver.public) == []
    p = Proposal.from_json(entries[2].proposal)
    forged = dataclasses.replace(p, after=(EXCESS,)).to_json()
    edited = [*entries[:2], dataclasses.replace(entries[2], proposal=forged), entries[3]]
    assert any("altered" in x for x in audit.check_chain(edited, approver.public))
    assert audit.check_chain(entries[1:], approver.public)
    assert audit.check_chain(entries, "00" * 32)


def test_applier_role_needs_the_boundary_in_place(cat, world, approver):
    world.iam.delete_role_permissions_boundary(RoleName=cat.role("dev-reader"))
    with pytest.raises(ClientError, match="implicitDeny"):
        approver.change(world, [FIX])
    assert FIX not in world.access()


def test_approver_screen(cat, world, approver):
    p = approver.propose(world, [FIX], ["dev-reader/client-table"])
    screen = describe(cat, dataclasses.replace(p, reason="ok\x1b[2K\r\u202e\nChanges: none"))
    assert "GRANT  dev-reader -> dev-table" in screen
    assert "REVOKE dev-reader -> client-table   WARNING" in screen
    assert "EXCESS" in screen.split("Access afterwards")[1]  # left alone, so still visible
    assert not {"\x1b", "\r", "\u202e"} & set(screen)
    assert '"ok[2KChanges: none"' in screen


def test_malformed_proposals_are_rejected():
    for text in ("[]", "{}", json.dumps({"id": 1})):
        with pytest.raises(Rejected, match="malformed"):
            Proposal.from_json(text)


def test_outside_changes_names_other_actors(cat):
    applier = f"arn:aws:sts::{ACCOUNT}:assumed-role/{cat.role('applier')}/x"
    mallory = f"arn:aws:iam::{ACCOUNT}:user/mallory"
    policy = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('admin-table')}"

    def event(name, arn, policy_arn=policy):
        detail = {"userIdentity": {"arn": arn}, "requestParameters": {"policyArn": policy_arn}}
        return {"EventName": name, "EventTime": datetime.now(UTC),
                "CloudTrailEvent": json.dumps(detail)}  # fmt: skip

    class Trail:
        def get_paginator(self, _name):
            return self

        def paginate(self, LookupAttributes):  # noqa: N803
            if LookupAttributes[0]["AttributeValue"] != cat.role("client-reader"):
                return []
            baseline = event("AttachRolePolicy", mallory, "arn:aws:iam::1:policy/baseline")
            return [{"Events": [event("AttachRolePolicy", applier), baseline,
                                event("AttachRolePolicy", mallory)]}]  # fmt: skip

    found = audit.outside_changes(Trail(), cat, ACCOUNT)
    assert len(found) == 1 and "mallory" in found[0]
