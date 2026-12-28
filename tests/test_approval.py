"""Guard rules, approvals, the applier and the ledger."""

import dataclasses
import json
import time
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError

from secagent import access, audit
from secagent.agent import REVIEW
from secagent.approval import FRESH_SECONDS, name
from secagent.catalog import load
from secagent.demo import describe
from secagent.ledger import choices
from secagent.proposal import Proposal, Rejected, check
from secagent.sim import ACCOUNT, PERSON

FIX = "dev-reader/dev-table"
EXCESS = "client-reader/admin-table"


@pytest.mark.parametrize(
    "rule,changes",
    [
        ("malformed", {"keep": ("dev-reader/admin-table",)}),  # which it does not have
        ("stale", {"base_seq": 1}),
        ("stale", {"before": tuple(sorted(set(load().start) - {"client-reader/client-table"}))}),
        ("no_change", {"after": None}),
        ("unknown_access", {"after": ("dev-reader/*",)}),
    ],
)
def test_applier_rejects_even_approved_rule_breakers(world, approver, rule, changes):
    p, before = approver.propose(world, [FIX]), world.access()
    if "after" in changes:
        changes = {"after": tuple(sorted({*p.before, *(changes["after"] or ())}))}
    with pytest.raises(Rejected) as caught:
        approver.apply(world, dataclasses.replace(p, **changes))
    assert caught.value.rule == rule
    assert world.access() == before and world.ledger.last().status == "reset"


@pytest.mark.parametrize(
    "rule,changes",
    [
        ("out_of_scope", {"scope": ("client-reader",)}),
        ("unknown_access", {"scope": ("other",)}),
        ("expired", {"created_at": 1, "expires_at": 2}),
        ("expired", {"expires_at": 2**40}),
    ],
)
def test_a_plan_that_breaks_a_rule_is_never_shown(cat, world, approver, rule, changes):
    p = dataclasses.replace(approver.propose(world, [FIX]), **changes)
    with pytest.raises(Rejected) as caught:
        check(cat, p, p.base_seq, world.access())
    assert caught.value.rule == rule


GRANT_TOO = ["client-reader/dev-table"]


@pytest.mark.parametrize(
    "rule,different",
    [
        ("not_approved", {"grant": [FIX, *GRANT_TOO]}),  # something added
        ("not_approved", {"revoke": []}),  # something left out
        ("not_approved", {"grant": GRANT_TOO}),  # something else
        ("not_approved", {"revoke": [], "keep": [EXCESS]}),
        ("not_approved", {"based_on": 1}),
        ("unknown_access", {"grant": ["dev-reader/*"]}),
        ("malformed", {"grant": FIX}),
        ("malformed", {"based_on": "2"}),
        ("malformed", {"approved_by": "Sushi"}),
    ],
)
def test_a_call_has_to_be_the_whole_approved_plan(world, approver, rule, different):
    p, before = approver.propose(world, [FIX], [EXCESS]), world.access()
    world.approve(p.to_json())
    call = {"based_on": p.base_seq, "grant": [FIX], "revoke": [EXCESS], "keep": []}
    with pytest.raises(Rejected) as caught:
        world.apply({**call, **different})
    assert caught.value.rule == rule and world.access() == before
    assert world.ledger.last().status == "reset"
    assert world.apply({**call, "grant": [FIX, FIX]})["ok"]  # the same thing, said twice


def test_only_an_approval_of_exactly_that_plan_counts(cat, world, approver):
    p, before = approver.propose(world, [FIX]), world.access()
    text = p.to_json()

    def refused(rule):
        with pytest.raises(Rejected) as caught:
            world.apply(text)
        assert caught.value.rule == rule and world.access() == before

    refused("not_approved")
    world.approve(approver.propose(world, [FIX], [EXCESS]).to_json())
    refused("not_approved")
    world.approve(text)
    late = {":t": {"N": str(int(time.time() - FRESH_SECONDS - 5) * 1000)}}
    key = {"pk": {"S": "approval"}, "id": {"S": name(p.call.text())}}
    world.ddb.update_item(
        TableName=cat.approvals_table, Key=key, UpdateExpression="SET #at = :t",
        ExpressionAttributeNames={"#at": "at"}, ExpressionAttributeValues=late,
    )  # fmt: skip
    refused("approval_expired")
    world.approve(text)
    assert world.apply(text)["ok"]
    assert world.ledger.last().approved_by == PERSON


def test_aws_lets_only_the_page_server_write_approvals(cat, world):
    everyone = (*cat.readers, "agent", "applier", "reset")
    item = {"pk": {"S": "approval"}, "id": {"S": "x"}, "by": {"S": "x"}, "at": {"N": "1"}}
    for role in everyone:
        with pytest.raises(ClientError, match="AccessDenied"):
            world.client(role, "dynamodb").put_item(TableName=cat.approvals_table, Item=item)
    world.client("web", "dynamodb").put_item(TableName=cat.approvals_table, Item=item)
    with pytest.raises(ClientError, match="AccessDenied"):  # the agent cannot even look
        world.client("agent", "dynamodb").query(
            TableName=cat.approvals_table,
            KeyConditionExpression="pk = :p",
            ExpressionAttributeValues={":p": {"S": "approval"}},
        )


def test_approved_change_applies_once(world, approver):
    assert world.run_reader("dev-reader")["dev-table"] == "denied"
    assert world.run_reader("client-reader")["admin-table"] == "ok"
    p, result = approver.change(world, [FIX], [EXCESS])
    assert result["seq"] == 4
    assert world.run_reader("dev-reader")["dev-table"] == "ok"
    assert world.run_reader("client-reader")["admin-table"] == "denied"
    with pytest.raises(Rejected, match="stale"):
        approver.apply(world, p)


def test_what_you_approve_goes_even_against_the_chart_and_stays(cat, world, approver):
    above, below = "client-reader/dev-table", "dev-reader/client-table"
    p, result = approver.change(world, [above], [below])
    assert result["ok"] and above in world.access() and below not in world.access()
    assert choices(world.ledger.entries(), cat) == {above, below}
    kept = world.ask("Let client-reader keep the admin-table").proposal
    assert kept.keep == (EXCESS,)
    approver.apply(world, kept)

    # Later reviews fix the rest and leave your decisions alone.
    world.run_readers()
    if p := world.ask(REVIEW).proposal:
        approver.apply(world, p)
    wanted = {a for a in cat.accesses if cat.cleared(a)} - {below} | {above, EXCESS}
    assert set(world.access()) == wanted
    assert world.ask(REVIEW).proposal is None
    assert audit.check_chain(world.ledger.entries(), world.approvals()) == []
    assert audit.check_live(world.iam, world.ledger, cat, ACCOUNT) == []

    # They end when you decide otherwise, or with a reset.
    approver.change(world, [below], [above])
    assert choices(world.ledger.entries(), cat) == {EXCESS}
    world.reset()
    assert choices(world.ledger.entries(), cat) == set()


def test_aws_limits_a_hijacked_applier_to_these_lambdas_and_tables(cat, world):
    """No approval, no guard, straight to IAM."""
    iam = world.client("applier", "iam")
    for item in cat.accesses:
        access.grant(iam, cat, ACCOUNT, item)
        access.revoke(iam, cat, ACCOUNT, item)
    read = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('client-table')}"
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    for role, policy in [("client-reader", admin), ("agent", read), ("applier", read)]:
        with pytest.raises(ClientError, match="AccessDenied"):
            iam.attach_role_policy(RoleName=cat.role(role), PolicyArn=policy)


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
    problems = audit.check_chain(world.ledger.entries(), world.approvals())
    assert problems == ["#5: access was changed outside this process before it"]


def test_crash_halfway_can_only_be_finished(cat, world, approver, monkeypatch):
    p, real = approver.propose(world, [FIX], [EXCESS]), access.grant
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            approver.apply(world, p)
    assert access.grant is real
    assert EXCESS not in world.access() and FIX not in world.access()
    assert "never completed" in audit.check_chain(world.ledger.entries(), world.approvals())[0]
    with pytest.raises(Rejected, match="unfinished_change"):
        approver.apply(world, approver.propose(world, ["admin-reader/dev-table"]))
    assert world.apply(p.to_json())["ok"]
    assert FIX in world.access()
    assert audit.check_chain(world.ledger.entries(), world.approvals()) == []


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
    assert audit.check_chain(entries, world.approvals()) == []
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
    assert audit.check_chain(world.ledger.entries(), world.approvals()) == []


def test_aws_limits_a_hijacked_reset_to_the_starting_access(cat, world):
    iam = world.client("reset", "iam")
    for item in set(cat.accesses) - set(cat.start):
        with pytest.raises(ClientError, match="AccessDenied"):
            access.grant(iam, cat, ACCOUNT, item)


def test_two_writers_cannot_take_the_same_ledger_slot(world, approver):
    approver.change(world, [FIX])
    with pytest.raises(Rejected, match="stale"):
        world.ledger.append(world.ledger.entries()[0], "applied", [])


def test_ledger_tampering_is_detected(world, approver, monkeypatch):
    approver.change(world, [FIX])
    entries = world.ledger.entries()
    assert audit.check_chain(entries, world.approvals()) == []
    forged = json.dumps([*entries[2].access, "dev-reader/admin-table"])
    edited = [*entries[:2], dataclasses.replace(entries[2], leads_to=forged), entries[3]]
    assert any("altered" in x for x in audit.check_chain(edited, world.approvals()))
    assert audit.check_chain(entries[1:], world.approvals())
    # A hijacked applier can write to the ledger, but not the approval that has to go with it.
    assert audit.check_chain(entries, {}) == [
        "#3: there is no matching approval on record",
        "#4: there is no matching approval on record",
    ]
    # After a week the record is gone, and that is no longer a problem.
    monkeypatch.setattr(audit, "KEEP_SECONDS", 0)
    assert audit.check_chain(entries, {}) == []
    backdated = [*entries[:3], dataclasses.replace(entries[3], at=1)]
    assert "#4: is dated before the entry it follows" in audit.check_chain(backdated, {})
    someone = {k: dataclasses.replace(v, by="someone") for k, v in world.approvals().items()}
    assert len(audit.check_chain(entries, someone)) == 2


def test_applier_role_needs_the_boundary_in_place(cat, world, approver):
    world.iam.delete_role_permissions_boundary(RoleName=cat.role("dev-reader"))
    with pytest.raises(ClientError, match="implicitDeny"):
        approver.change(world, [FIX])
    assert FIX not in world.access()


def test_approver_screen(cat, world, approver):
    p = approver.propose(world, [FIX], ["dev-reader/client-table"])
    screen = describe(cat, dataclasses.replace(p, reason="ok\x1b[2K\r\u202e\nChanges: none"))
    assert "GRANT  dev-reader -> dev-table" in screen
    assert "REVOKE dev-reader -> client-table   OFF THE CHART" in screen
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
