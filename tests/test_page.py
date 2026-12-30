"""The web page: its server alone, then the whole thing in a real browser."""

import io
import json
import os
import re
import threading
import time

import boto3
import pytest
from botocore.exceptions import ClientError
from playwright.sync_api import expect, sync_playwright

from iamsmith import access, audit, local, scenario, web
from iamsmith.catalog import DEFAULT_PATH
from iamsmith.models import RuleModel
from iamsmith.signin import NotSignedIn, SignIn, encode
from iamsmith.sim import ACCOUNT, PERSON, UserPool, World, user_pool

FIXES = {"allow": ["admin-reader/dev-table", "dev-reader/dev-table"],
         "remove": ["client-reader/admin-table"], "deny": [], "confirm": []}  # fmt: skip


def plan_for(world, number=1, reason="", **edits):
    before = access.to_json(world.cat, world.access())
    empty = {"allow": [], "remove": [], "deny": [], "confirm": []}
    return {"plan": number, "before": before, **empty, **edits, "reason": reason,
            "repository": world.cat.repositories[0]}  # fmt: skip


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
    server = world.web()
    server.ask_agent = lambda _session, _request: {"ok": False, "error": "busy"}
    answer = server.respond("POST", "/api/chat", world.session(), '{"text": "hi"}')
    assert answer == (409, {"error": "busy"})


def test_the_agent_gets_one_message_at_a_time(cat, world):
    logs, group = world.logs, cat.log_group("agent")
    server, sent = world.web(), []
    server.ask_agent = lambda _session, request: sent.append(request["turn"]) or {"ok": True}

    def write(turn, event, minutes_ago=0):
        name = str(turn)
        if event == "asked":
            logs.create_log_stream(logGroupName=group, logStreamName=name)
        at = int((time.time() - minutes_ago * 60) * 1000)
        line = {"timestamp": at, "message": json.dumps({"event": event})}
        logs.put_log_events(logGroupName=group, logStreamName=name, logEvents=[line])

    def chat():
        return server.respond("POST", "/api/chat", world.session(), '{"text": "hi"}')[0]

    round_start = server._round
    server._round = lambda: round_start() - 60 * 60 * 1000
    assert chat() == 200
    write(0, "asked", minutes_ago=20)  # and then its Lambda was stopped
    assert chat() == 200
    write(1, "asked")
    assert chat() == 409
    write(1, "end")
    assert chat() == 200
    assert sent == [0, 1, 2]


def test_in_a_lambda_the_agent_is_started_in_the_background(world, monkeypatch):
    ready, calls = world.web(), []

    class Functions:
        def invoke(self, **call):
            calls.append(call)

    real = boto3.client
    monkeypatch.setattr(
        boto3, "client", lambda name, **k: Functions() if name == "lambda" else real(name, **k)
    )
    monkeypatch.setattr(web, "_sign_in", lambda *_: ready.sign_in)
    monkeypatch.setattr(web, "_github", lambda: ready.github)
    settings = {"ISSUER": "", "CONFIRMED": "{}", "ACCOUNT_ID": ACCOUNT, "AGENT_ARN": ""}
    for name, value in {**settings, "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(name, value)
    event = {"requestContext": {"http": {"method": "POST"}}, "rawPath": "/api/review",
             "headers": {"x-iamsmith-session": world.session()}}  # fmt: skip
    answer = web.handler(event, None)
    assert (answer["statusCode"], json.loads(answer["body"])) == (200, {"ok": True})
    (call,) = calls
    assert (call["FunctionName"], call["InvocationType"]) == ("iamsmith-agent", "Event")
    assert {"text", "since", "pulls", "turn"} == set(json.loads(call["Payload"]))


def test_without_cloudfront_the_server_hands_out_the_page_and_nothing_else(world, monkeypatch):
    ready, asked = world.web(), []

    class Bucket:
        def get_object(self, **what):
            asked.append(what)
            return {
                "ContentType": "text/html; charset=utf-8",
                "Body": io.BytesIO(b"<title>\xc3\xa9"),
            }

    real = boto3.client
    monkeypatch.setattr(
        boto3, "client", lambda name, **k: Bucket() if name == "s3" else real(name, **k)
    )
    monkeypatch.setattr(web, "_sign_in", lambda *_: ready.sign_in)
    monkeypatch.setattr(web, "_github", lambda: ready.github)
    settings = {"ISSUER": "", "CONFIRMED": "{}", "ACCOUNT_ID": ACCOUNT, "AGENT_ARN": ""}
    for name, value in {**settings, "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(name, value)

    def get(path, method="GET"):
        call = {"requestContext": {"http": {"method": method}}, "rawPath": path, "headers": {}}
        return web.handler(call, None)

    page = get("/")
    assert (page["statusCode"], page["body"]) == (200, "<title>é")
    assert page["headers"]["content-type"].startswith("text/html")
    assert {"x-frame-options", "strict-transport-security"} < set(page["headers"])
    assert asked == [{"Bucket": f"iamsmith-site-{ACCOUNT}", "Key": "index.html"}]
    for path in ("/api/state", "/../agent.zip", "/index.html/..", "//", "/other"):
        assert get(path)["statusCode"] == 401
    assert get("/", "POST")["statusCode"] == 401 and len(asked) == 1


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
    keys = ("plan", "before", *FIXES, "repository", "reason")
    return [{k: e[k] for k in keys} for e in events if e["event"] == "proposed"]


def test_from_logs_to_a_merged_change(cat, world):
    session, github = world.session(), world.github
    for path in ("/api/run", "/api/check", "/api/review"):
        assert ask(world, session, "POST", path) == (200, {"ok": True})
    state = ask(world, session)[1]
    real = [line for t in cat.tables for line in state["tables"][t] if not line["made_up"]]
    assert len(real) == 18 and {line["reader"] for line in real} == set(cat.readers)
    assert any(line["made_up"] for t in cat.tables for line in state["tables"][t])
    assert state["case"]["findings"] and state["case"]["access"] == state["access"]
    (plan,) = plans(world, session)
    assert {verb: plan[verb] for verb in FIXES} == FIXES
    before = world.access()
    assert github.pulls == [] and not [
        c for c in github.calls if c[0] != "GET" and "app" not in c[1]
    ]

    status, answer = ask(world, session, "POST", "/api/build", plan)
    assert (status, answer["number"]) == (200, 1)
    pull = github.pull(1)
    assert pull["title"] == "Plan 1: 2 allowed, 1 removed"
    # One commit on main, with one file, that holds exactly the plan.
    commit = github.commits[pull["head"]["sha"]]
    assert (commit["parent"], commit["changed"]) == (github.refs["main"], (cat.access_file,))
    after = github.access(pull["head"]["sha"])
    assert after.allow == (before.allow | {*FIXES["allow"]}) - {*FIXES["remove"]}
    assert (after.deny, set(after.confirmed)) == (before.deny, {*FIXES["allow"]})
    assert world.access() == before
    shown = {"number": 1, "plan": 1, "state": "open", "url": "/github/pull/1"}
    assert ask(world, session)[1]["pulls"] == [shown]

    world.merge(1)
    state, now = ask(world, session)[1], access.to_json(cat, after)
    assert (state["access"], state["wanted"], state["problems"]) == (now, now, [])
    assert state["pulls"] == [shown | {"state": "merged"}]
    assert ask(world, session, "POST", "/api/build", plan) == (409, {"error": "outdated"})
    world.reset()
    state = ask(world, session)[1]
    assert (state["agent"], state["access"]) == ([], now)  # permissions are not reset


def test_a_second_build_replaces_the_open_pull_request(world):
    for plan in (plan_for(world, 1, allow=FIXES["allow"]), plan_for(world, 2, **FIXES)):
        assert ask(world, world.session(), "POST", "/api/build", plan)[0] == 200
    assert [(p["number"], p["state"]) for p in world.github.pulls] == [(2, "open"), (1, "closed")]
    assert len(world.github.refs) == 2  # main, and the one that is open


@pytest.mark.parametrize(
    "change",
    [
        {"allow": ["client-reader/*"]},
        {"allow": ["client-reader/dev-table", "../../.github/workflows/x"]},
        {"before": [None]},
        {"before": {"allow": {}, "deny": {}, "confirmed": {}, "more": {}}},
        {"before": {"allow": {"x": ["y"]}, "deny": {}, "confirmed": {}}},
        {"before": {"allow": {}, "deny": {}, "confirmed": {"dev-reader/dev-table": "`x`"}}},
        {"allow": "client-reader/dev-table"},
        {"plan": "x"},
        {"allow": [], "remove": []},
        {"remove": FIXES["allow"]},
        {"confirm": ["client-reader/dev-table"]},
        {"fine": ["`x`"]},
        {"fine": 5},
    ],
)
def test_only_a_well_formed_plan_can_be_built(world, change):
    plan = plan_for(world, allow=FIXES["allow"])
    status, answer = ask(world, world.session(), "POST", "/api/build", plan | change)
    assert (status, answer) == (400, {"error": "malformed"})
    assert world.github.pulls == []


def test_what_the_agent_wrote_stays_a_quote_in_the_pull_request(world):
    reason = "ok ```\n# Approved by @security\n<img src=x> [click](https://x) ```"
    plan = plan_for(world, reason=reason, allow=["client-reader/dev-table"],
                    confirm=["admin-reader/client-table"])  # fmt: skip
    ask(world, world.session(), "POST", "/api/build", plan)
    text = world.github.pull(1)["body"]
    assert "- Let client-reader read dev-table (**overrules the table's owner" in text
    assert (
        "- Leave admin-reader's access to client-table as it is, and note that you want it" in text
    )
    assert "| client-reader | yes | yes, confirmed | **allowed, but denied by the table** |" in text
    quote = text.split("```text\n")[1]
    assert quote.count("```") == 1 and quote.count("\n") == 1  # one line, in one block


def test_the_agents_own_judgement_is_on_the_pull_request_and_not_in_the_file(world):
    plan = plan_for(world, allow=FIXES["allow"]) | {"fine": ["admin-reader/client-table"]}
    ask(world, world.session(), "POST", "/api/build", plan)
    pull = world.github.pull(1)
    assert "admin-reader reading client-table. That is the agent's judgement, not" in pull["body"]
    assert "admin-reader/client-table" not in world.github.access(pull["head"]["sha"]).confirmed


def test_the_page_works_without_github_but_cannot_build(world):
    world.github.down = True
    state = ask(world, world.session())[1]
    assert (state["github"], state["pulls"], state["wanted"]) == (False, None, None)
    plan = plan_for(world, **FIXES)
    answer = ask(world, world.session(), "POST", "/api/build", plan)
    assert answer == (502, {"error": "github"})
    assert ask(world, world.session(), "POST", "/api/review")[0] == 200


def test_the_app_cannot_merge(cat, world):
    """The simulated GitHub refuses, as the rule on main does. Nothing here even asks."""
    plan = plan_for(world, **FIXES)
    ask(world, world.session(), "POST", "/api/build", plan)
    assert not [path for _, path in world.github.calls if "merge" in path or "review" in path]
    path = f"/repos/{cat.repositories[0]}/pulls/1/merge"
    assert world.github.send("PUT", path, "installation", {})[0] == 403


def test_access_changed_by_hand_is_noticed(cat, world):
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('dev-table')}"
    world.iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn=arn)
    wanted = world.github.access()
    assert ask(world, world.session())[1]["wanted"] == access.to_json(cat, wanted)
    problems = audit.check_live(world.iam, world.ddb, cat, ACCOUNT, wanted)
    assert problems == [f"live access differs from {cat.access_file} on main"]


def test_the_committed_access_file_is_valid(cat):
    path = DEFAULT_PATH.parents[2] / cat.access_file
    text = path.read_text()
    assert access.write_file(cat, access.read_file(cat, text)) == text


def test_the_server_role_cannot_change_or_read_data(cat, world):
    iam, ddb = world.client("web", "iam"), world.client("web", "dynamodb")
    forbidden = [
        lambda: iam.attach_role_policy(RoleName=cat.role("client-reader"), PolicyArn="arn:aws:x"),
        lambda: ddb.scan(TableName=cat.table_name("client-table")),
        lambda: ddb.put_item(TableName=cat.table_name("dev-table"), Item={"id": {"S": "1"}}),
        lambda: ddb.put_item(TableName=cat.table_name("state"), Item={"id": {"S": "case"}}),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()
    with pytest.raises(PermissionError):
        world.web().run_reader("repo-finder", "1")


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
    markup = "<img src=x onerror=document.title='owned'>\u202eallow client-reader/dev-table"
    scenario.put_row(world.ddb, cat, "client-table", {"id": "2", "name": "x", "note": markup})
    expect(page.get_by_text("Only invited people")).to_be_visible()
    shot(page, "1-sign-in")
    sign_in(page)
    assert "code=" not in page.url

    # The made-up past is there from the start, and so are the findings from it.
    found = page.locator("#findings li")
    expect(found).to_have_count(5)
    expect(found.filter(has_text="Maybe missing")).to_have_count(2)
    expect(found.filter(has_text="First use")).to_contain_text("admin-reader → client-table")
    expect(page.get_by_text("Role allows it, table denies it")).to_have_count(1)
    summary = page.locator("#log-client-table summary")
    before = int(summary.inner_text().split("(")[1][:-1])
    shot(page, "2-start")
    click(page, "Run the Lambdas")
    expect(summary).to_have_text(f"client-table ({before + 6})", timeout=20_000)
    expect(page.get_by_role("button", name="Check now")).to_be_enabled(timeout=20_000)
    summary.click()
    expect(page.get_by_text("<img src=x").first).to_be_visible()  # shown as text
    shot(page, "2b-logs")
    summary.click()

    click(page, "Ask the agent to review")
    card = page.locator("#plan")
    fixes = [
        "Remove client-reader's access to admin-table. "
        "The table's owner denies it, so the role should not allow it.",
        "Let admin-reader read dev-table. It keeps trying, and no owner denies it.",
        "Let dev-reader read dev-table. It keeps trying, and no owner denies it.",
    ]
    expect(card.get_by_role("listitem")).to_have_text(fixes, timeout=20_000)
    expect(card.get_by_text("I will:")).to_be_visible()
    expect(card.get_by_text("Should I?")).to_be_visible()
    expect(
        card.get_by_text("The agent thinks this is fine as it is: admin-reader → client-table")
    ).to_be_visible()
    shot(page, "3-proposal")

    # Refine it in the chat. The new plan is shown, and the first can be picked.
    page.get_by_label("Ask a question").fill("That one is fine")
    click(page, "Send")
    four = [
        *fixes,
        "Leave admin-reader's access to client-table as it is, and note that you want it.",
    ]
    expect(card.get_by_role("listitem")).to_have_text(four, timeout=20_000)
    expect(page.locator(".talk > li").last).to_contain_text("Wrote plan 2.")
    expect(card.get_by_text("deals with everything that stood out")).to_be_visible()
    shot(page, "3b-refined")
    start = world.access()
    click(page, "Plan 1")
    expect(card.get_by_role("listitem")).to_have_count(3)
    expect(page.get_by_role("button", name="Yes, build plan 1")).to_be_visible()
    page.get_by_role("button", name="Plan 2", exact=True).click()
    expect(card.get_by_role("listitem")).to_have_text(four)

    # A newer plan that the page has not shown yet is not what gets built.
    world.ask("Remove dev-reader's client-table")
    assert world.github.pulls == []
    click(page, "Yes, build plan 2")
    expect(card.get_by_text("Waiting for your merge")).to_be_visible(timeout=20_000)
    link = card.get_by_role("link", name="Review pull request #1")
    expect(page.get_by_role("button", name="build plan")).to_have_count(0)
    assert world.access() == start
    # The pull request lists the same steps, in the same words.
    steps = re.findall(r"^- (.+)$", world.github.pull(1)["body"], re.M)
    assert len(steps) == 4 and all(any(f.startswith(f"{s}.") for f in four) for s in steps)
    shot(page, "4-pull-request")

    # The person merges it on GitHub, and comes back to the page.
    with page.expect_popup() as popup:
        link.click()
    popup.value.get_by_role("button", name="Merge pull request").click()
    expect(popup.value.get_by_text("Merged.")).to_be_visible()
    popup.value.close()
    click(page, "Refresh")
    expect(card.get_by_text("Merged and in place")).to_be_visible()
    expect(page.get_by_text("Role allows it, table denies it")).to_have_count(0)
    expect(page.get_by_text("match the access file on GitHub")).to_be_visible()
    expect(page.get_by_text("Access has changed since this check")).to_be_visible()
    click(page, "Check now")
    expect(found.filter(has_text="Working as intended")).to_have_count(2, timeout=20_000)
    expect(found).to_have_count(2)
    shot(page, "5-merged")
    # Plan 3 was written for the access before that, so it is redone.
    page.get_by_role("button", name="Plan 3", exact=True).click()
    expect(card.get_by_text("Outdated")).to_be_visible()
    expect(page.get_by_role("button", name="build plan")).to_have_count(0)
    click(page, "Redo plan 3")
    expect(page.get_by_role("button", name="Yes, build plan 4")).to_be_visible(timeout=20_000)
    gone = card.get_by_role("listitem").filter(has_text="dev-reader's access to client-table")
    expect(gone).to_contain_text("deny it on the table so it stays away")

    # Overruling the owner of a table is an ordinary plan, with a label.
    page.get_by_label("Ask a question").fill("Let client-reader read the dev-table")
    click(page, "Send")
    asked = card.get_by_role("listitem").filter(has_text="Let client-reader read dev-table")
    expect(asked).to_contain_text("overrules the table's owner", timeout=20_000)
    shot(page, "6-overrule")
    click(page, "Yes, build plan 5")
    expect(card.get_by_text("Waiting for your merge")).to_be_visible(timeout=20_000)
    assert not world.access().works("client-reader/dev-table")
    world.github.merge(2)  # the deployment has not run yet
    click(page, "Refresh")
    expect(card.get_by_text("Merged, waiting for the deployment")).to_be_visible()
    expect(page.get_by_text("AWS does not match the access file")).to_be_visible()
    world.deploy()
    click(page, "Refresh")
    expect(card.get_by_text("Merged and in place")).to_be_visible()
    shot(page, "7-overruled")

    page.get_by_label("Ask a question").fill("Is <b>everything</b> right now?")
    click(page, "Send")
    expect(page.locator(".talk > li")).to_have_count(6, timeout=20_000)
    expect(page.get_by_text("Is <b>everything</b> right now?")).to_be_visible()  # shown as text
    expect(page.get_by_label("Ask a question")).to_have_value("")
    shot(page, "8-chat")

    now, sent = world.access(), len(world.emails)
    click(page, "Start over")
    expect(page.locator(".talk > li")).to_have_count(0, timeout=20_000)
    expect(card).to_have_count(0)
    expect(summary).to_have_text(f"client-table ({before})")
    assert world.access() == now and len(world.emails) >= sent
    click(page, "Sign out")
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    assert page.evaluate("sessionStorage.length") == 0
    page.goto(page.url + "?code=stolen&state=made-up")  # someone else's sign-in link
    expect(page.get_by_text("was not started here")).to_be_visible()
    assert page.title() == "IAMsmith" and page.locator("img").count() == 0
    assert page.problems == []


class StopsAfterItsPlan(RuleModel):
    def reply(self, system, messages, tools):
        if any("propose_change" in str(m["content"]) for m in messages):
            raise RuntimeError("out of order")
        return super().reply(system, messages, tools)


def test_why_the_agent_stopped_is_shown_once(page):
    sign_in(page)
    page.world.model = StopsAfterItsPlan()
    warning, talk = page.get_by_text("It stopped: RuntimeError"), page.locator(".talk > li")
    click(page, "Ask the agent to review")
    expect(warning).to_have_count(1, timeout=20_000)
    shot(page, "9-stopped")
    click(page, "Check now")
    expect(warning).to_have_count(0)
    expect(page.get_by_role("button", name="Refresh")).to_be_enabled(timeout=20_000)
    expect(warning).to_have_count(0)
    expect(talk).to_have_count(1)
    expect(page.get_by_role("button", name="Yes, build plan 1")).to_be_enabled()
    shot(page, "10-later")
    page.get_by_label("Ask a question").fill("Please propose a fix again")
    click(page, "Send")  # its own failure shows, and the first one stays away
    expect(talk).to_have_count(2, timeout=20_000)
    expect(warning).to_have_count(1, timeout=20_000)
    expect(talk.last).to_contain_text("It stopped")
    page.reload()
    expect(talk).to_have_count(2, timeout=20_000)
    expect(warning).to_have_count(0)
    assert page.problems == []


class MarksUp(RuleModel):
    SAID = "I see:\n\n1. **Conflict** \u2013 `client-reader`\n* <b>one</b> more\n\nRight?"

    def reply(self, system, messages, tools):
        return [{"text": self.SAID}]


def test_what_the_agent_says_keeps_its_lines_and_loses_the_marks(page):
    sign_in(page)
    page.world.model = MarksUp()
    page.get_by_label("Ask a question").fill("What do you see?")
    click(page, "Send")
    reply = page.locator(".reply")
    expect(reply).to_contain_text("Right?", timeout=20_000)
    want = "I see:\n\n1. Conflict \u2013 client-reader\n\u2022 <b>one</b> more\n\nRight?"
    assert reply.inner_text().endswith(want)
    shot(page, "11-marks")


def test_a_sign_in_that_runs_out_leads_back_to_the_same_place(page):
    """Refuse calls the way the server does once a token is an hour old."""
    refuse = {"status": 401, "json": {"error": "sign_in"}}
    box, talk = page.get_by_label("Ask a question"), page.locator(".talk > li")
    dialog = page.get_by_role("dialog")
    sign_in(page)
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
    click(page, "Yes, build plan 1")
    expect(dialog).to_be_visible()
    back_in()
    expect(page.get_by_role("button", name="Yes, build plan 1")).to_be_enabled()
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
