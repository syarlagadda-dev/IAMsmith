"""The web page: its server alone, then the whole thing in a real browser."""

import json
import os
import threading
import time

import pytest
from botocore.exceptions import ClientError
from playwright.sync_api import expect, sync_playwright

from secagent import audit, local, scenario
from secagent.catalog import DEFAULT_PATH
from secagent.change import read_file, write_file
from secagent.signin import NotSignedIn, SignIn, encode
from secagent.sim import ACCOUNT, PERSON, UserPool, World, user_pool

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
        for method, path in [("GET", "state"), ("POST", "run"), ("POST", "build")]:
            answer = ask(world, token, method, f"/api/{path}", {"plan": 1})
            assert answer == (401, {"error": "sign_in"}), name
    assert world.github.calls == []
    assert ask(world, good)[0] == 200
    assert ask(world, good, path="/api/other")[0] == 404
    for path, body in [("build", {}), ("build", []), ("chat", {}), ("chat", {"text": " "}),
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
        assert web.respond("POST", "/api/reset", world.session(), "") == (200, {"ok": True})
    assert len(set(sessions)) == 2 and all(33 <= len(s) <= 256 for s in sessions)


def plans(world, session):
    """What the page sends when Build is pressed on each plan."""
    events = [json.loads(line) for line in ask(world, session)[1]["agent"]]
    keys = ("plan", "before", "grant", "revoke", "reason")
    return [{k: e[k] for k in keys} for e in events if e["event"] == "proposed"]


def test_from_logs_to_a_merged_change(cat, world):
    session, github = world.session(), world.github
    for path in ("/api/run", "/api/review"):
        assert ask(world, session, "POST", path) == (200, {"ok": True})
    state = ask(world, session)[1]
    lines = [json.loads(t) for r in cat.readers for t in state["lambdas"][r]]
    assert len(lines) == 18
    (plan,) = plans(world, session)
    assert (plan["grant"], plan["revoke"]) == (GRANT, REVOKE)
    before = world.access()
    assert github.pulls == [] and not [
        c for c in github.calls if c[0] != "GET" and "app" not in c[1]
    ]

    status, answer = ask(world, session, "POST", "/api/build", plan)
    assert (status, answer["number"]) == (200, 1)
    pull = github.pull(1)
    assert pull["title"] == "Plan 1: 2 granted, 1 revoked"
    # One commit on main, with one file, that holds exactly the plan.
    commit = github.commits[pull["head"]["sha"]]
    assert (commit["parent"], commit["changed"]) == (github.refs["main"], (cat.access_file,))
    after = sorted({*before, *GRANT} - {*REVOKE})
    assert github.access(pull["head"]["sha"]) == after
    assert world.access() == before
    shown = {"number": 1, "plan": 1, "state": "open", "url": "/github/pull/1"}
    assert ask(world, session)[1]["pulls"] == [shown]

    world.merge(1)
    state = ask(world, session)[1]
    assert (state["access"], state["wanted"], state["problems"]) == (after, after, [])
    assert state["pulls"] == [shown | {"state": "merged"}]
    assert ask(world, session, "POST", "/api/build", plan) == (409, {"error": "outdated"})
    world.reset()
    state = ask(world, session)[1]
    assert (state["agent"], state["access"]) == ([], after)  # permissions are not reset


def test_a_second_build_replaces_the_open_pull_request(world):
    first = {"plan": 1, "before": world.access(), "grant": GRANT, "revoke": [], "reason": ""}
    for plan in (first, first | {"plan": 2, "revoke": REVOKE}):
        assert ask(world, world.session(), "POST", "/api/build", plan)[0] == 200
    assert [(p["number"], p["state"]) for p in world.github.pulls] == [(2, "open"), (1, "closed")]
    assert len(world.github.refs) == 2  # main, and the one that is open


@pytest.mark.parametrize(
    "change",
    [
        {"grant": ["client-reader/*"]},
        {"grant": ["client-reader/dev-table", "../../.github/workflows/x"]},
        {"before": [None]},
        {"grant": "client-reader/dev-table"},
        {"plan": "x"},
        {"grant": [], "revoke": []},
        {"revoke": GRANT},
    ],
)
def test_only_a_well_formed_plan_can_be_built(world, change):
    plan = {"plan": 1, "before": world.access(), "grant": GRANT, "revoke": [], "reason": ""}
    status, answer = ask(world, world.session(), "POST", "/api/build", plan | change)
    assert (status, answer) == (400, {"error": "malformed"})
    assert world.github.pulls == []


def test_what_the_agent_wrote_stays_a_quote_in_the_pull_request(world):
    reason = "ok ```\n# Approved by @security\n<img src=x> [click](https://x) ```"
    plan = {"plan": 1, "before": world.access(), "grant": ["client-reader/dev-table"],
            "revoke": [], "reason": reason}  # fmt: skip
    ask(world, world.session(), "POST", "/api/build", plan)
    text = world.github.pull(1)["body"]
    assert "- Grant client-reader → dev-table (**above the access chart**)" in text
    assert "- client-reader → admin-table stays allowed" in text
    quote = text.split("```text\n")[1]
    assert quote.count("```") == 1 and quote.count("\n") == 1  # one line, in one block


def test_the_page_works_without_github_but_cannot_build(world):
    world.github.down = True
    state = ask(world, world.session())[1]
    assert (state["github"], state["pulls"], state["wanted"]) == (False, None, None)
    plan = {"plan": 1, "before": world.access(), "grant": GRANT, "revoke": [], "reason": ""}
    answer = ask(world, world.session(), "POST", "/api/build", plan)
    assert answer == (502, {"error": "github"})
    assert ask(world, world.session(), "POST", "/api/review")[0] == 200


def test_the_app_cannot_merge(cat, world):
    """The simulated GitHub refuses, as the rule on main does. Nothing here even asks."""
    plan = {"plan": 1, "before": world.access(), "grant": GRANT, "revoke": [], "reason": ""}
    ask(world, world.session(), "POST", "/api/build", plan)
    assert not [path for _, path in world.github.calls if "merge" in path or "review" in path]
    path = f"/repos/{cat.repository}/pulls/1/merge"
    assert world.github.send("PUT", path, "installation", {})[0] == 403


def test_access_changed_by_hand_is_noticed(cat, world):
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('dev-table')}"
    world.iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn=arn)
    wanted = world.github.access()
    assert ask(world, world.session())[1]["wanted"] == wanted
    problems = audit.check_live(world.iam, cat, ACCOUNT, wanted)
    assert problems == [f"live access differs from {cat.access_file} on main"]


def test_the_committed_access_file_is_valid(cat):
    path = DEFAULT_PATH.parents[2] / cat.access_file
    text = path.read_text()
    assert write_file(cat, read_file(cat, text)) == text


def test_the_server_role_cannot_change_or_read_data(cat, world):
    iam, ddb = world.client("web", "iam"), world.client("web", "dynamodb")
    forbidden = [
        lambda: iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn="arn:aws:x"),
        lambda: ddb.scan(TableName=cat.table_name("client-table")),
        lambda: ddb.put_item(TableName=cat.table_name("dev-table"), Item={"id": {"S": "1"}}),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()
    with pytest.raises(PermissionError):
        world.web().run_reader("agent", "1")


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
    start = world.access()

    expect(card.get_by_text("leaves some access wrong: dev-reader → dev-table")).to_be_visible()
    click(page, "Plan 1")
    expect(card.get_by_role("listitem")).to_have_count(3)
    expect(page.get_by_role("button", name="Build plan 1")).to_be_visible()
    page.get_by_role("button", name="Plan 2", exact=True).click()
    expect(card.get_by_role("listitem")).to_have_text(two)

    # A newer plan that the page has not shown yet is not what gets built.
    world.ask("Propose everything")
    assert world.github.pulls == []
    click(page, "Build plan 2")
    expect(card.get_by_text("Waiting for your merge")).to_be_visible(timeout=20_000)
    link = card.get_by_role("link", name="Review pull request #1")
    expect(page.get_by_role("button", name="Build")).to_have_count(0)
    assert world.access() == start
    shot(page, "4-pull-request")

    # The person merges it on GitHub, and comes back to the page.
    with page.expect_popup() as popup:
        link.click()
    popup.value.get_by_role("button", name="Merge pull request").click()
    expect(popup.value.get_by_text("Merged.")).to_be_visible()
    popup.value.close()
    click(page, "Refresh")
    expect(card.get_by_text("Merged and in place")).to_be_visible()
    expect(page.get_by_text("Too much access")).to_have_count(0)
    expect(page.get_by_text("match the access file on GitHub")).to_be_visible()
    shot(page, "5-merged")
    # Plan 1 was written for the access before that, so it is redone.
    page.get_by_role("button", name="Plan 1", exact=True).click()
    expect(card.get_by_text("Outdated")).to_be_visible()
    expect(page.get_by_role("button", name="Build")).to_have_count(0)
    click(page, "Redo plan 1")
    left = ["Grantdev-reader → dev-table"]
    expect(card.get_by_role("listitem")).to_have_text(left, timeout=20_000)
    expect(page.get_by_role("button", name="Build plan 4")).to_be_visible()

    # Asking for more than the chart says is an ordinary plan, with a label.
    page.get_by_label("Ask a question").fill("Let client-reader read the dev-table")
    click(page, "Send")
    expect(page.get_by_text("It goes against the access chart")).to_be_visible(timeout=20_000)
    asked = card.get_by_role("listitem").filter(has_text="client-reader → dev-table")
    expect(asked).to_have_text("Grantclient-reader → dev-tableAbove the access chart")
    shot(page, "6-off-chart")
    click(page, "Build plan 5")
    expect(card.get_by_text("Waiting for your merge")).to_be_visible(timeout=20_000)
    assert "client-reader/dev-table" not in world.access()
    world.github.merge(2)  # the deployment has not run yet
    click(page, "Refresh")
    expect(card.get_by_text("Merged, waiting for the deployment")).to_be_visible()
    expect(page.get_by_text("AWS does not match the access file")).to_be_visible()
    world.deploy()
    click(page, "Refresh")
    expect(page.get_by_role("cell", name="Can read, your choice")).to_be_visible()
    shot(page, "7-choice")

    page.get_by_label("Ask a question").fill("Is <b>everything</b> right now?")
    click(page, "Send")
    expect(page.locator(".talk > li")).to_have_count(6, timeout=20_000)
    expect(page.get_by_text("Is <b>everything</b> right now?")).to_be_visible()  # shown as text
    expect(page.get_by_label("Ask a question")).to_have_value("")
    shot(page, "8-chat")

    chart = {a for a in cat.accesses if cat.cleared(a)}
    assert set(world.access()) == chart | {"client-reader/dev-table"}
    click(page, "Start over")
    expect(page.locator(".talk > li")).to_have_count(0, timeout=20_000)
    expect(card).to_have_count(0)
    expect(page.locator("#table-logs tbody tr")).to_have_count(6)
    assert set(world.access()) == chart | {"client-reader/dev-table"}
    click(page, "Sign out")
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    assert page.evaluate("sessionStorage.length") == 0
    page.goto(page.url + "?code=stolen&state=made-up")  # someone else's sign-in link
    expect(page.get_by_text("was not started here")).to_be_visible()
    assert page.title() == "Security Agent" and page.locator("img").count() == 0
    assert page.problems == []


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
    expect(dialog.get_by_text("did not go through")).to_be_visible()
    expect(talk).to_have_count(1)  # the chat is still behind it
    shot(page, "9-timeout")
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
    assert (page.world.access(), page.world.github.pulls) == (before, [])

    # The server took this one, and the time ran out while the agent was working.
    page.route("**/api/state", lambda route: route.fulfill(**refuse))
    box.fill("What is wrong?")
    click(page, "Send")
    expect(dialog.get_by_text("The agent keeps working")).to_be_visible(timeout=20_000)
    expect(dialog.get_by_text("did not go through")).to_have_count(0)
    page.unroute("**/api/state")
    back_in()
    expect(talk).to_have_count(3, timeout=20_000)
    expect(box).to_have_value("")
    assert page.evaluate("sessionStorage.getItem('left-off')") is None
    assert page.problems == []
