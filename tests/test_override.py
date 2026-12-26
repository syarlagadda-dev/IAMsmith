"""Going above the access chart: only the person can, and only with an approval made for it."""

import json
import time

import pytest
from botocore.exceptions import ClientError

from secagent import access, audit, override
from secagent.agent import REVIEW
from secagent.approval import EXCEPTION
from secagent.proposal import Rejected
from secagent.sim import ACCOUNT

ABOVE = "client-reader/dev-table"
KEPT = "client-reader/admin-table"  # starts with it


def statement(world, name=ABOVE, **changes):
    now = int(time.time())
    fields = {"id": "x", "says": override.SAYS, "access": name, "before": world.access(),
              "base_seq": world.ledger.last().seq, "created_at": now,
              "expires_at": now + 600}  # fmt: skip
    return json.dumps(fields | changes)


def allow(world, text):
    world.approve(text, EXCEPTION)
    return world.override(text)


def exceptions(world):
    return override.active(world.ledger.entries())


def test_an_exception_is_granted_recorded_and_left_alone(cat, world, approver):
    assert allow(world, statement(world))["ok"]
    assert ABOVE in world.access() and exceptions(world) == {ABOVE}
    assert allow(world, statement(world, KEPT))["ok"]  # already there, now allowed
    world.run_readers()
    p = world.ask(REVIEW).proposal
    assert p.removed == [] and ABOVE in p.after and KEPT in p.after
    approver.apply(world, p)
    assert exceptions(world) == {ABOVE, KEPT}
    assert audit.check_chain(world.ledger.entries(), world.approvals()) == []
    assert audit.check_live(world.iam, world.ledger, cat, ACCOUNT) == []

    approver.change(world, revoke=[ABOVE])  # an ordinary plan can end it
    assert exceptions(world) == {KEPT} and ABOVE not in world.access()
    world.reset()
    assert exceptions(world) == set()


def test_a_plan_and_an_exception_need_different_approvals(world, approver):
    text = statement(world)
    with pytest.raises(Rejected, match="not_approved"):
        world.override(text)
    world.approve(text)  # as if it were a plan
    world.approve(statement(world, KEPT), EXCEPTION)
    with pytest.raises(Rejected, match="not_approved"):
        world.override(text)
    p = approver.propose(world, ["dev-reader/dev-table"])
    with pytest.raises(Rejected, match="malformed"):
        allow(world, p.to_json())
    with pytest.raises(Rejected, match="not_approved"):
        world.apply(p.to_json())
    # The applier refuses above-chart access even in an approved plan.
    with pytest.raises(Rejected, match="above_clearance"):
        approver.change(world, [ABOVE])
    assert ABOVE not in world.access()


@pytest.mark.parametrize(
    "rule,changes",
    [
        ("malformed", {"says": "fine"}),
        ("malformed", {"extra": 1}),
        ("malformed", {"access": 3}),
        ("malformed", {"before": "x"}),
        ("unknown_access", {"access": "client-reader/*"}),
        ("not_needed", {"access": "dev-reader/dev-table"}),
        ("stale", {"base_seq": 1}),
        ("stale", {"before": []}),
        ("expired", {"created_at": 1, "expires_at": 2}),
        ("expired", {"expires_at": 2**40}),
    ],
)
def test_approved_but_wrong_statements_are_refused(world, rule, changes):
    before = world.access()
    with pytest.raises(Rejected) as caught:
        allow(world, statement(world, **changes))
    assert caught.value.rule == rule
    assert world.access() == before and world.ledger.last().status == "reset"


def test_it_works_once_and_a_crash_can_only_be_finished(world, approver, monkeypatch):
    text = statement(world)
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            allow(world, text)
    with pytest.raises(Rejected, match="unfinished_change"):
        approver.change(world, ["dev-reader/dev-table"])
    with pytest.raises(Rejected, match="unfinished_change"):
        allow(world, statement(world, KEPT))
    assert world.override(text)["ok"]
    with pytest.raises(Rejected, match="stale"):
        world.override(text)
    assert audit.check_chain(world.ledger.entries(), world.approvals()) == []


def test_aws_keeps_the_agent_away_and_limits_a_hijacked_override(cat, world):
    for name in ("agent", "applier"):
        with pytest.raises(PermissionError):
            world._calls(name, "lambda:InvokeFunction", FunctionName=cat.role("override"))
    iam = world.client("override", "iam")
    access.grant(iam, cat, ACCOUNT, ABOVE)
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    read = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('dev-table')}"
    forbidden = [
        lambda: access.revoke(iam, cat, ACCOUNT, ABOVE),
        lambda: iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn=admin),
        lambda: iam.attach_role_policy(RoleName=cat.role("agent"), PolicyArn=read),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()
    problems = audit.check_live(world.iam, world.ledger, cat, ACCOUNT)
    assert problems == ["live access differs from the last recorded state"]


def test_the_page_server_records_the_approval_and_passes_it_on(world):
    text = statement(world)
    body = json.dumps({"override": text})
    assert world.web().respond("POST", "/api/override", "", body)[0] == 401
    assert world.approvals() == {}
    assert world.web().respond("POST", "/api/override", world.session(), body)[1]["ok"]
    state = world.web().respond("GET", "/api/state", world.session(), "")[1]
    assert state["exceptions"] == [ABOVE] and state["problems"] == []
    assert state["history"][-1]["access"] == ABOVE
    assert state["history"][-1]["by"] == state["you"]
