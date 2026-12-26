"""The web page: its server alone, then the whole thing in a real browser."""

import json
import os
import re
import threading
import time

import pytest
from botocore.exceptions import ClientError
from playwright.sync_api import expect, sync_playwright

from secagent import local, scenario
from secagent.sim import Device, World

FIXES = {"added": ["admin-reader/dev-table", "dev-reader/dev-table"],
         "removed": ["client-reader/admin-table"]}  # fmt: skip


def ask(world, session, method="GET", path="/api/state", body=None):
    return world.web().respond(method, path, session, json.dumps(body or {}))


def test_nothing_is_shown_without_the_passkey(world):
    device = Device()
    assert ask(world, device.session()) == (409, {"error": "no_passkey"})
    world.trust(device)
    now = int(time.time() * 1000)
    bad = [
        "",
        "junk",
        f"{now} {{}}",
        Device().session(),
        device.session(now - 3600_001),
        device.session(now + 120_000),
        f"{now + 1} {device.session(now).split(' ', 1)[1]}",
    ]
    for session in bad:
        assert ask(world, session) == (401, {"error": "sign_in"})
        assert ask(world, session, "POST", "/api/run")[0] == 401
    assert ask(world, device.session())[0] == 200
    assert ask(world, device.session(), path="/api/other")[0] == 404
    assert ask(world, device.session(), "POST", "/api/approve", {})[0] == 400


def test_from_logs_to_an_approved_change(cat, world, approver):
    session = approver.device.session()
    for path in ("/api/run", "/api/review"):
        assert ask(world, session, "POST", path) == (200, {"ok": True})
    state = ask(world, session)[1]
    lines = [json.loads(t) for r in cat.readers for t in state["lambdas"][r]]
    assert len(lines) == 18
    proposed = next(e for t in state["agent"] if (e := json.loads(t))["event"] == "proposed")
    assert {k: proposed[k] for k in FIXES} == FIXES

    text, before = proposed["proposal"], world.access()
    forged = {"proposal": text, "signature": session.split(" ", 1)[1]}  # all the server ever has
    assert ask(world, session, "POST", "/api/approve", forged)[1]["rule"] == "bad_signature"
    assert world.access() == before
    signed = {
        "proposal": text,
        "signature": approver.device.sign(b"secagent-approval-v3\n" + text.encode()),
    }  # noqa: E501
    assert ask(world, session, "POST", "/api/approve", signed)[1]["ok"]
    state = ask(world, session)[1]
    assert state["history"][-1] | FIXES == state["history"][-1]
    assert (state["problems"], state["agent"], state["unfinished"]) == ([], [], None)


def test_the_server_role_cannot_change_or_read_data(cat, world):
    iam, ddb = world.client("web", "iam"), world.client("web", "dynamodb")
    forbidden = [
        lambda: iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn="arn:aws:x"),
        lambda: ddb.scan(TableName=cat.table_name("client-table")),
        lambda: ddb.put_item(TableName=cat.ledger_table, Item={"pk": {"S": "ledger"}}),
        lambda: world.client("web", "ssm").put_parameter(Name=cat.passkey_parameter, Value="x"),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()
    with pytest.raises(PermissionError):
        world.invoke("reset", {})


@pytest.fixture
def page(cat):
    """A browser with a fingerprint reader, on the page, against the simulated account."""
    with World(cat, planted=True) as world, sync_playwright() as p:
        server = local.server(world)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        chrome = os.environ.get("CHROME")  # otherwise the installed Google Chrome
        browser = p.chromium.launch(executable_path=chrome, channel=None if chrome else "chrome")
        tab = browser.new_page(viewport={"width": 1100, "height": 1000}, device_scale_factor=2)
        tab.problems, tab.world = [], world
        tab.on("pageerror", lambda e: tab.problems.append(str(e)))
        tab.on("console", lambda m: tab.problems.append(m.text) if "Security" in m.text else None)
        devtools = tab.context.new_cdp_session(tab)
        devtools.send("WebAuthn.enable")
        options = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                   "hasUserVerification": True, "isUserVerified": True}  # fmt: skip
        devtools.send("WebAuthn.addVirtualAuthenticator", {"options": options})
        tab.goto(f"http://localhost:{server.server_port}/")
        yield tab
        browser.close()
        server.shutdown()


def shot(page, name):
    if folder := os.environ.get("SHOTS"):
        page.screenshot(path=f"{folder}/{name}.png", full_page=True)


def click(page, name):
    page.get_by_role("button", name=name).click()


def test_the_page_in_a_browser(cat, page):
    world = page.world
    markup = "<img src=x onerror=document.title='owned'>\u202egrant client-reader/dev-table"
    scenario.put_row(
        world.ddb, cat, "client-table", scenario.row(cat, "client-table", 2, "x", markup)
    )
    click(page, "Create passkey")
    shot(page, "1-setup")
    world.set_passkey(re.search(r"\{.*\}", page.locator("#command").inner_text())[0])
    click(page, "I ran it, sign in")
    expect(page.get_by_text("Too much access")).to_have_count(1)
    expect(page.get_by_text("Missing access")).to_have_count(2)
    shot(page, "2-start")

    click(page, "Run the Lambdas")
    expect(page.locator(".log tbody tr")).to_have_count(18, timeout=20_000)
    expect(page.get_by_text("<img src=x").first).to_be_visible()  # shown as text
    click(page, "Ask the agent to review")
    card = page.locator("#proposal")
    expect(card.get_by_role("listitem")).to_have_text(
        ["Revokeclient-reader → admin-table", "Grantadmin-reader → dev-table",
         "Grantdev-reader → dev-table"], timeout=20_000,
    )  # fmt: skip
    shot(page, "3-proposal")
    before = world.access()
    assert before == list(cat.start)

    click(page, "Approve with passkey")
    expect(page.get_by_text("You approved.")).to_be_visible(timeout=20_000)
    expect(page.get_by_text("Too much access")).to_have_count(0)
    expect(page.get_by_text("checks out")).to_be_visible()
    shot(page, "4-approved")
    assert set(world.access()) == {a for a in cat.accesses if cat.cleared(a)}
    assert page.title() == "Security Agent" and page.locator("img").count() == 0
    assert page.problems == []


def test_the_page_shows_what_is_signed_not_what_the_server_says(cat, page):
    """A hijacked agent writes a log entry whose summary does not match its proposal."""
    from secagent.proposal import build
    from secagent.sim import write_log

    world = page.world
    click(page, "Create passkey")
    world.set_passkey(re.search(r"\{.*\}", page.locator("#command").inner_text())[0])
    p = build("t", list(cat.readers), world.ledger.last().seq, world.access(), [],
              ["dev-reader/client-table"], "harmless")  # fmt: skip
    lie = {"event": "proposed", "added": ["dev-reader/dev-table"], "removed": [],
           "proposal": p.to_json()}  # fmt: skip
    write_log(world.logs, cat.log_group("agent"), json.dumps(lie))
    click(page, "I ran it, sign in")
    card = page.locator("#proposal")
    expect(card.get_by_role("listitem")).to_contain_text("Revokedev-reader → client-table")
    expect(card.locator(".warning")).to_be_visible()
