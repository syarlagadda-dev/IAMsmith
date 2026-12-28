"""The web page: its server alone, then the whole thing in a real browser."""

import json
import os
import threading
import time

import pytest
from botocore.exceptions import ClientError
from playwright.sync_api import expect, sync_playwright

from secagent import access, local, scenario
from secagent.models import HastyModel
from secagent.proposal import Proposal
from secagent.signin import NotSignedIn, SignIn, encode
from secagent.sim import PERSON, UserPool, World, user_pool

GRANT, REVOKE = ["admin-reader/dev-table", "dev-reader/dev-table"], ["client-reader/admin-table"]


def ask(world, session, method="GET", path="/api/state", body=None):
    return world.web().respond(method, path, session, json.dumps({} if body is None else body))


def test_only_a_token_from_this_pool_for_this_page_gets_in(cat, world):
    pool, scope, now = user_pool(), cat.page_scope, int(time.time())
    good = pool.token(scope)
    head, body, signature = good.split(".")
    unsigned = encode(b'{"alg":"none","kid":"1"}')
    bad = {
        "nothing": "",
        "junk": "a.b.c",
        "another pool": UserPool().token(scope),
        "another pool's name": pool.token(scope, iss=pool.issuer + "x"),
        "an id token": pool.token(scope, token_use="id"),
        "another app": pool.token("other/page"),
        "a scope that only starts the same": pool.token(scope + "s"),
        "Cognito's own sign-in calls": pool.token("aws.cognito.signin.user.admin"),
        "expired": pool.token(scope, exp=now - 1),
        "no expiry": pool.token(scope, exp=None),
        "unknown key": pool.token(scope, header={"kid": "2"}),
        "no signature": f"{unsigned}.{body}.",
        "a weaker algorithm": pool.token(scope, header={"alg": "HS256"}),
        "changed contents": f"{head}.{pool.token(scope, sub='x').split('.')[1]}.{signature}",
    }
    for name, token in bad.items():
        for method, path in [("GET", "state"), ("POST", "run"), ("POST", "approve")]:
            answer = ask(world, token, method, f"/api/{path}", {"proposal": "x"})
            assert answer == (401, {"error": "sign_in"}), name
    assert world.approvals() == {}
    assert ask(world, good)[0] == 200
    assert ask(world, good, path="/api/other")[0] == 404
    for path, body in [("approve", {}), ("chat", {}), ("chat", {"text": " "}),
                       ("chat", {"text": "x" * 2001}), ("chat", [])]:  # fmt: skip
        assert ask(world, good, "POST", f"/api/{path}", body)[0] == 400


def test_made_up_keys_do_not_cause_a_flood_of_requests(cat):
    pool, calls = user_pool(), []
    gate = SignIn(pool.issuer, cat.page_scope, lambda issuer: calls.append(issuer) or pool.keys())
    for kid in "abc":
        with pytest.raises(NotSignedIn):
            gate.check(pool.token(cat.page_scope, header={"kid": kid}))
    assert gate.check(pool.token(cat.page_scope)) == PERSON
    assert calls == [pool.issuer]


def approve(world, session, text):
    """Press Build. The agent calls the applier and logs what it said."""
    assert ask(world, session, "POST", "/api/approve", {"proposal": text}) == (200, {"ok": True})
    events = [json.loads(line) for line in ask(world, session)[1]["agent"]]
    return [e for e in events if e["event"] == "applied"][-1]


def test_a_busy_agent_says_so(world):
    web = world.web()
    web.ask_agent = lambda _session, _request: {"ok": False, "error": "busy"}
    answer = web.respond("POST", "/api/chat", world.session(), '{"text": "hi"}')
    assert answer == (409, {"error": "busy"})


def test_a_reset_starts_a_new_agent_session(world):
    web, sessions = world.web(), []
    web.ask_agent = lambda session, _request: sessions.append(session) or {"ok": True}
    for _ in range(2):
        web.respond("POST", "/api/review", world.session(), "")
        world.reset()
    assert len(set(sessions)) == 2 and all(33 <= len(s) <= 256 for s in sessions)


def test_from_logs_to_an_approved_change(cat, world):
    session = world.session()
    for path in ("/api/run", "/api/review"):
        assert ask(world, session, "POST", path) == (200, {"ok": True})
    state = ask(world, session)[1]
    lines = [json.loads(t) for r in cat.readers for t in state["lambdas"][r]]
    assert len(lines) == 18
    proposed = next(e for t in state["agent"] if (e := json.loads(t))["event"] == "proposed")
    assert (proposed["added"], proposed["removed"]) == (GRANT, REVOKE)

    text, before = proposed["proposal"], world.access()
    seen = []
    web = world.web()
    web.ask_agent = lambda _session, request: seen.append(request) or {"ok": True}
    assert web.respond("POST", "/api/approve", session, json.dumps({"proposal": text}))[0] == 200
    # The agent hears which plan it was. It never gets the token.
    assert seen == [{"approved": Proposal.from_json(text).call.text()}]
    assert world.access() == before  # and nothing happens until the agent and applier act
    assert approve(world, session, text)["ok"]
    state = ask(world, session)[1]
    assert (state["history"][-1]["grant"], state["history"][-1]["revoke"]) == (GRANT, REVOKE)
    assert (state["problems"], state["unfinished"]) == ([], False)
    old = json.dumps(json.loads(text) | {"created_at": 1, "expires_at": 2})
    for plan, code in ((old, (409, "expired")), ("{}", (400, "malformed"))):
        status, answer = ask(world, session, "POST", "/api/approve", {"proposal": plan})
        assert (status, answer["error"]) == code
    world.reset()
    assert ask(world, session)[1]["agent"] == []


def test_a_change_that_stopped_halfway_is_finished_with_the_same_approval(world, monkeypatch):
    session = world.session()
    assert ask(world, session, "POST", "/api/finish") == (409, {"error": "nothing_to_finish"})
    for path in ("/api/run", "/api/review"):
        ask(world, session, "POST", path)
    events = [json.loads(line) for line in ask(world, session)[1]["agent"]]
    text = next(e["proposal"] for e in events if e["event"] == "proposed")
    with monkeypatch.context() as m:
        m.setattr(access, "grant", lambda *_args: 1 / 0)
        ask(world, session, "POST", "/api/approve", {"proposal": text})
    assert ask(world, session)[1]["unfinished"]
    assert ask(world, session, "POST", "/api/finish") == (200, {"ok": True})
    state = ask(world, session)[1]
    assert (state["problems"], state["unfinished"]) == ([], False)
    assert state["access"] == list(Proposal.from_json(text).after)


def test_the_server_role_cannot_change_or_read_data(cat, world):
    iam, ddb = world.client("web", "iam"), world.client("web", "dynamodb")
    forbidden = [
        lambda: iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn="arn:aws:x"),
        lambda: ddb.scan(TableName=cat.table_name("client-table")),
        lambda: ddb.put_item(TableName=cat.ledger_table, Item={"pk": {"S": "ledger"}}),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()
    for name in ("reset", "applier"):
        with pytest.raises(PermissionError):
            world.web().run_reader(name, "1")


@pytest.fixture
def page(cat):
    """A browser on the page, against the simulated account and a stand-in for Cognito."""
    with World(cat, planted=True) as world, sync_playwright() as p:
        server = local.server(world)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        chrome = os.environ.get("CHROME")  # otherwise the installed Google Chrome
        browser = p.chromium.launch(executable_path=chrome, channel=None if chrome else "chrome")
        tab = browser.new_page(viewport={"width": 1100, "height": 1000}, device_scale_factor=2)
        tab.problems, tab.world = [], world
        tab.on("pageerror", lambda e: tab.problems.append(str(e)))
        tab.on("console", lambda m: tab.problems.append(m.text) if "Security" in m.text else None)
        tab.goto(f"http://localhost:{server.server_port}/")
        yield tab
        browser.close()
        server.shutdown()


def shot(page, name):
    if folder := os.environ.get("SHOTS"):
        page.screenshot(path=f"{folder}/{name}.png", full_page=True)


def click(page, name):
    page.get_by_role("button", name=name).click()


def sign_in(page):
    click(page, "Sign in")
    page.get_by_label("Email").fill("someone@example.com")
    page.get_by_label("Password").fill("a password")
    click(page, "Sign in")
    expect(page.get_by_role("heading", name="Who can read what")).to_be_visible()


def test_the_page_in_a_browser(cat, page):
    world = page.world
    markup = "<img src=x onerror=document.title='owned'>\u202egrant client-reader/dev-table"
    scenario.put_row(
        world.ddb, cat, "client-table", scenario.row(cat, "client-table", 2, "x", markup)
    )
    expect(page.get_by_text("Only invited people")).to_be_visible()
    shot(page, "1-sign-in")
    sign_in(page)
    assert "code=" not in page.url
    expect(page.get_by_text("Too much access")).to_have_count(1)
    expect(page.get_by_text("Missing access")).to_have_count(2)
    expect(page.locator("#table-logs tbody tr")).to_have_count(6)
    shot(page, "2-start")

    click(page, "Run the Lambdas")
    expect(page.locator("#lambda-logs tbody tr")).to_have_count(18, timeout=20_000)
    expect(page.get_by_text("<img src=x").first).to_be_visible()  # shown as text
    click(page, "Ask the agent to review")
    card = page.locator("#plan")
    expect(card.get_by_role("listitem")).to_have_text(
        ["Revokeclient-reader → admin-table", "Grantadmin-reader → dev-table",
         "Grantdev-reader → dev-table"], timeout=20_000,
    )  # fmt: skip
    shot(page, "3-proposal")

    # Refine it in the chat. The new plan is shown, and the first can be picked.
    page.get_by_label("Ask a question").fill("Good, but leave dev-reader alone for now")
    click(page, "Send")
    two = ["Revokeclient-reader → admin-table", "Grantadmin-reader → dev-table"]
    expect(card.get_by_role("listitem")).to_have_text(two, timeout=20_000)
    shot(page, "3b-refined")
    assert world.access() == list(cat.start)

    expect(card.get_by_text("leaves some access wrong: dev-reader → dev-table")).to_be_visible()
    click(page, "Plan 1")
    expect(card.get_by_role("listitem")).to_have_count(3)
    expect(page.get_by_role("button", name="Build plan 1")).to_be_visible()
    page.get_by_role("button", name="Plan 2", exact=True).click()
    expect(card.get_by_role("listitem")).to_have_text(two)

    # A newer plan that the page has not shown yet is not what gets approved.
    world.ask("Propose everything")
    click(page, "Build plan 2")
    expect(page.get_by_text("You approved.")).to_be_visible(timeout=20_000)
    expect(page.get_by_text("It matched your approval, so the change was made.")).to_be_visible()
    expect(page.get_by_text("Still not right: dev-reader/dev-table")).to_be_visible()
    expect(page.get_by_text("Applied and verified")).to_be_visible()
    expect(page.get_by_text("Too much access")).to_have_count(0)
    expect(page.get_by_text("checks out")).to_be_visible()
    shot(page, "4-approved")
    # Plan 1 was written for the access before that, so it is redone and approved again.
    page.get_by_role("button", name="Plan 1", exact=True).click()
    expect(card.get_by_text("Outdated")).to_be_visible()
    expect(page.get_by_role("button", name="Build")).to_have_count(0)
    click(page, "Redo plan 1")
    left = ["Grantdev-reader → dev-table"]
    expect(card.get_by_role("listitem")).to_have_text(left, timeout=20_000)
    expect(page.get_by_role("button", name="Build plan 4")).to_be_visible()
    assert set(world.access()) == {a for a in cat.accesses if cat.cleared(a)} - {
        "dev-reader/dev-table"
    }

    # Asking for more than the chart says is an ordinary plan, with a label.
    page.get_by_label("Ask a question").fill("Let client-reader read the dev-table")
    click(page, "Send")
    expect(page.get_by_text("It goes against the access chart")).to_be_visible(timeout=20_000)
    asked = card.get_by_role("listitem").filter(has_text="client-reader → dev-table")
    expect(asked).to_have_text("Grantclient-reader → dev-tableAbove the access chart")
    shot(page, "6-off-chart")
    assert "client-reader/dev-table" not in world.access()
    # This agent adds something of its own. The applier refuses all of it, and the page shows that.
    world.model = HastyModel()
    click(page, "Build plan 5")
    expect(page.get_by_text("Refused: nobody approved exactly this")).to_be_visible(timeout=20_000)
    expect(page.get_by_role("cell", name="Can read, your choice")).to_be_visible(timeout=20_000)
    expect(page.get_by_text("checks out")).to_be_visible()
    assert "client-reader/dev-table" in world.access()
    shot(page, "7-choice")

    page.get_by_label("Ask a question").fill("Is <b>everything</b> right now?")
    click(page, "Send")
    expect(page.locator(".talk > li")).to_have_count(8, timeout=20_000)
    expect(page.get_by_text("Is <b>everything</b> right now?")).to_be_visible()  # shown as text
    expect(page.get_by_label("Ask a question")).to_have_value("")
    shot(page, "5-chat")

    chart = {a for a in cat.accesses if cat.cleared(a)}
    assert set(world.access()) == chart | {"client-reader/dev-table"}
    click(page, "Sign out")
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    assert page.evaluate("sessionStorage.length") == 0
    page.goto(page.url + "?code=stolen&state=made-up")  # someone else's sign-in link
    expect(page.get_by_text("was not started here")).to_be_visible()
    assert page.title() == "Security Agent" and page.locator("img").count() == 0
    assert page.problems == []


def test_the_page_shows_what_is_approved_not_what_the_server_says(cat, page):
    """A hijacked agent writes a log entry whose summary does not match its proposal."""
    from secagent.proposal import build
    from secagent.sim import write_log

    world = page.world
    p = build("t", list(cat.readers), world.ledger.last().seq, world.access(), [],
              ["dev-reader/client-table"], "harmless")  # fmt: skip
    lie = {"round": 1, "event": "proposed", "added": ["dev-reader/dev-table"], "removed": [],
           "proposal": p.to_json()}  # fmt: skip
    write_log(world.logs, cat.log_group("agent"), json.dumps(lie))
    sign_in(page)
    card = page.locator("#plan")
    expect(card.get_by_role("listitem")).to_contain_text("Revokedev-reader → client-table")
    expect(card.get_by_text("The access chart allows this one")).to_be_visible()


def test_a_sign_in_that_runs_out_leads_back_to_the_same_place(page):
    """Refuse calls the way the server does once a token is an hour old."""
    refuse = {"status": 401, "json": {"error": "sign_in"}}
    box, talk = page.get_by_label("Ask a question"), page.locator(".talk > li")
    dialog = page.get_by_role("dialog")
    sign_in(page)
    click(page, "Run the Lambdas")
    expect(page.locator("#lambda-logs tbody tr")).to_have_count(18, timeout=20_000)
    click(page, "Ask the agent to review")
    expect(page.locator("#plan")).to_be_visible(timeout=20_000)

    def back_in():
        page.unroute("**/api/**")
        dialog.get_by_role("button", name="Sign in").click()
        page.get_by_label("Email").fill("someone@example.com")
        page.get_by_label("Password").fill("a password")
        click(page, "Sign in")

    # A message that was refused is still there afterwards, and has not been sent.
    page.route("**/api/**", lambda route: route.fulfill(**refuse))
    box.fill("Good, but leave dev-reader alone for now")
    click(page, "Send")
    expect(dialog.get_by_text("nothing was approved")).to_be_visible()
    expect(talk).to_have_count(1)  # the chat is still behind it
    shot(page, "8-timeout")
    back_in()
    expect(box).to_have_value("Good, but leave dev-reader alone for now")
    expect(talk).to_have_count(1)
    click(page, "Send")
    expect(talk).to_have_count(2, timeout=20_000)
    expect(box).to_have_value("")

    # Build is not pressed again on the person's behalf. The same plan is on screen.
    page.get_by_role("button", name="Plan 1", exact=True).click()
    before = page.world.access()
    page.route("**/api/**", lambda route: route.fulfill(**refuse))
    click(page, "Build plan 1")
    expect(dialog).to_be_visible()
    back_in()
    expect(page.get_by_role("button", name="Build plan 1")).to_be_enabled()
    assert (page.world.access(), page.world.approvals()) == (before, {})

    # The server took this one, and the time ran out while the agent was working.
    page.route("**/api/state", lambda route: route.fulfill(**refuse))
    box.fill("What is wrong?")
    click(page, "Send")
    expect(dialog.get_by_text("The agent keeps working")).to_be_visible(timeout=20_000)
    expect(dialog.get_by_text("nothing was approved")).to_have_count(0)
    page.unroute("**/api/state")
    back_in()
    expect(talk).to_have_count(3, timeout=20_000)
    expect(box).to_have_value("")
    assert page.evaluate("sessionStorage.getItem('left-off')") is None
    assert page.problems == []
