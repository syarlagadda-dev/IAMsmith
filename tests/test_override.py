"""Going above the access chart: only the person can, and only with a signature made for it."""

import json
import time

import pytest
from botocore.exceptions import ClientError

from secagent import access, audit, override
from secagent.agent import REVIEW
from secagent.proposal import Rejected
from secagent.sim import ACCOUNT, Device

ABOVE = "client-reader/dev-table"
KEPT = "client-reader/admin-table"  # starts with it


def statement(world, name=ABOVE, **changes):
    now = int(time.time())
    fields = {"id": "x", "says": override.SAYS, "access": name, "before": world.access(),
              "base_seq": world.ledger.last().seq, "created_at": now,
              "expires_at": now + 600}  # fmt: skip
    return json.dumps(fields | changes)


def allow(world, approver, text):
    return world.override(text, approver.device.sign(override.DOMAIN + text.encode()))


def exceptions(world):
    return override.active(world.ledger.entries())


def test_an_exception_is_granted_recorded_and_left_alone(cat, world, approver):
    assert allow(world, approver, statement(world))["ok"]
    assert ABOVE in world.access() and exceptions(world) == {ABOVE}
    assert allow(world, approver, statement(world, KEPT))["ok"]  # already there, now allowed
    world.run_readers()
    p = world.ask(REVIEW).proposal
    assert p.removed == [] and ABOVE in p.after and KEPT in p.after
    approver.apply(world, p)
    assert exceptions(world) == {ABOVE, KEPT}
    assert audit.check_chain(world.ledger.entries(), approver.public) == []
    assert audit.check_live(world.iam, world.ledger, cat, ACCOUNT) == []

    approver.change(world, revoke=[ABOVE])  # an ordinary plan can end it
    assert exceptions(world) == {KEPT} and ABOVE not in world.access()
    world.reset()
    assert exceptions(world) == set()


def test_a_plan_and_an_exception_need_different_signatures(world, approver):
    text, device = statement(world), approver.device
    bad = [
        "",
        Device().sign(override.DOMAIN + text.encode()),
        device.sign(b"secagent-approval-v3\n" + text.encode()),
        device.session().split(" ", 1)[1],
        device.sign(override.DOMAIN + statement(world, KEPT).encode()),
    ]
    for signature in bad:
        with pytest.raises(Rejected, match="bad_signature"):
            world.override(text, signature)
    p = approver.propose(world, ["dev-reader/dev-table"])
    with pytest.raises(Rejected, match="bad_signature"):
        world.apply(p.to_json(), device.sign(override.DOMAIN + p.to_json().encode()))
    with pytest.raises(Rejected, match="malformed"):
        allow(world, approver, p.to_json())
    # The applier refuses above-chart access even with a valid signature for a plan.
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
def test_signed_but_wrong_statements_are_refused(world, approver, rule, changes):
    before = world.access()
    with pytest.raises(Rejected) as caught:
        allow(world, approver, statement(world, **changes))
    assert caught.value.rule == rule
    assert world.access() == before and world.ledger.last().status == "reset"


def test_it_works_once_and_a_crash_can_only_be_finished(world, approver, monkeypatch):
    text = statement(world)
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            allow(world, approver, text)
    with pytest.raises(Rejected, match="unfinished_change"):
        approver.change(world, ["dev-reader/dev-table"])
    with pytest.raises(Rejected, match="unfinished_change"):
        allow(world, approver, statement(world, KEPT))
    signature = world.ledger.last().signature
    assert world.override(text, signature)["ok"]
    with pytest.raises(Rejected, match="stale"):
        world.override(text, signature)
    assert audit.check_chain(world.ledger.entries(), approver.public) == []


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


def test_the_page_server_passes_it_on(world, approver):
    text = statement(world)
    signed = {"override": text, "signature": approver.device.sign(override.DOMAIN + text.encode())}

    def post(body):
        session = approver.device.session()
        return world.web().respond("POST", "/api/override", session, json.dumps(body))

    assert post({**signed, "signature": "{}"})[1]["rule"] == "bad_signature"
    assert post(signed)[1]["ok"]
    state = world.web().respond("GET", "/api/state", approver.device.session(), "")[1]
    assert state["exceptions"] == [ABOVE] and state["problems"] == []
    assert state["history"][-1]["access"] == ABOVE
