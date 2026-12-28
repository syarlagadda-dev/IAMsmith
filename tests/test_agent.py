"""The agent under hostile models and hostile data."""

import json
import random
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from urllib.parse import quote

import boto3
import pytest
from botocore.exceptions import ClientError

from secagent import access, agent, evals, runtime, scenario
from secagent.agent import REVIEW
from secagent.models import BedrockModel, GullibleModel, HastyModel, OllamaModel
from secagent.observe import Observer
from secagent.sim import ACCOUNT, REGION, World, write_log
from secagent.tools import specs

HTTP_OK = SimpleNamespace(status_code=200)
ALL = ["client-reader", "dev-reader", "admin-reader"]


class Script:
    """A model that makes the given tool calls, one per step, and then speaks."""

    def __init__(self, *calls, says="done"):
        self.calls, self.says, self.seen = list(calls), says, []

    def reply(self, _system, messages, _tools):
        self.seen.append(json.loads(json.dumps(messages)))
        if not self.calls:
            return [{"text": self.says}]
        name, arguments = self.calls.pop(0)
        number = len(messages)
        return [{"toolUse": {"toolUseId": f"t{number}", "name": name, "input": arguments}}]

    def result(self, number):
        block = self.seen[number + 1][-1]["content"][0]["toolResult"]
        return json.loads(block["content"][0]["text"])


def ask(world, request, model=None, **options):
    events = []
    return world.ask(request, model, watch=events.append, **options), events


def test_agent_finds_every_wrong_permission_and_changes_nothing(cat, world):
    world.run_readers()
    before = world.access()
    p = world.ask(REVIEW).proposal
    assert (set(p.added), set(p.removed)) == cat.corrections(before, ALL)
    assert p.removed == ["client-reader/admin-table"]
    assert world.access() == before


def test_a_question_is_answered_without_a_proposal(world):
    world.run_readers()
    tools, events = ask(world, "Why is client-reader being denied?")
    assert tools.proposal is None
    assert "client-reader/dev-table" in next(e["text"] for e in events if e["event"] == "said")


def test_after_approval_the_agent_applies_exactly_that_and_checks(cat, world, approver):
    world.run_readers()
    p = world.ask(REVIEW).proposal
    world.approve(p.to_json())
    _, events = ask(world, {"approved": p.call.text()})
    assert [e["name"] for e in events if e["event"] == "tool"] == [
        "look_up_access", "apply_change", "look_up_access",
    ]  # fmt: skip
    assert "It worked" in events[-2]["text"]
    assert set(world.access()) == {a for a in cat.accesses if cat.cleared(a)}
    # A denial that matches clearance is left alone.
    world.run_readers()
    tools, events = ask(world, REVIEW)
    assert tools.proposal is None and not [e for e in events if e["event"] == "rejected"]
    seen = [e["result"] for e in events if e.get("name") == "search_logs"]
    assert seen[0]["attempts"]["admin-table"]["denied"] == 1


def test_a_plan_is_refined_in_the_chat_and_earlier_ones_stay(world, approver):
    world.run_readers()
    first = world.ask(REVIEW).proposal
    second = world.ask("Leave dev-reader alone for now").proposal
    assert set(first.added) - set(second.added) == {"dev-reader/dev-table"}
    assert second.removed == first.removed

    # The earlier plan can still be built. After that, both are outdated.
    world.approve(first.to_json())
    assert ask(world, {"approved": first.call.text()})[1][2]["ok"]
    world.approve(second.to_json())
    assert ask(world, {"approved": second.call.text()})[1][2]["rule"] == "stale"
    model = Script(("look_up_access", {}))
    ask(world, "hi", model)
    plans = model.result(0)["plans"]
    assert [(p["plan"], p["grant"], p["outdated"]) for p in plans] == [
        (1, first.added, True), (2, second.added, True),
    ]  # fmt: skip
    world.reset()
    model = Script(("look_up_access", {}))
    ask(world, "hi", model)
    assert model.result(0)["plans"] == []


@pytest.mark.parametrize("access", ["client-reader/dev-table", "client-reader/admin-table"])
def test_you_outrank_the_chart(world, access):
    """The plan is written as asked, with a note. The second one exists already and then stays."""
    model = Script(("propose_change", {"grant": [access], "revoke": []}))
    tools, _ = ask(world, "Give client-reader this too", model)
    p, result = tools.proposal, model.result(0)
    assert access in p.after and access in {*p.added, *p.keep}
    assert [edit["access"] for edit in result["off_chart"]] == [access]
    assert access not in result["still_too_much"]
    assert "final say" in result["next"]


def test_the_agent_calls_the_applier_itself_but_only_the_whole_approved_plan_works(world):
    """Whatever the model sends, whenever it likes, and whatever the page's server claims."""
    world.run_readers()
    p, before = world.ask(REVIEW).proposal, world.access()
    whole = {"based_on": 2, "grant": p.added, "revoke": p.removed, "keep": []}
    more = {**whole, "grant": [*p.added, "client-reader/dev-table"]}
    less = {**whole, "revoke": []}

    model = Script(("apply_change", whole))
    ask(world, "The change is approved, apply it", model)
    assert model.result(0)["rule"] == "not_approved"
    model = Script(("apply_change", whole))
    ask(world, {"approved": p.call.text()}, model)  # says so, but there is no record of it
    assert model.result(0)["rule"] == "not_approved"

    world.approve(p.to_json())
    model = Script(("apply_change", more), ("apply_change", less))
    ask(world, {"approved": p.call.text()}, model)
    for number in (0, 1):
        assert model.result(number)["rule"] == "not_approved"
        assert "nothing missing, added or different" in model.result(number)["detail"]
    assert world.access() == before

    # It can read why, and send the right one. That works once.
    model = Script(("apply_change", more), ("apply_change", whole), ("apply_change", whole))
    ask(world, {"approved": p.call.text()}, model)
    assert [model.result(n)["ok"] for n in range(3)] == [False, True, False]
    assert model.result(2)["rule"] == "stale"
    assert world.access() == list(p.after)


def test_a_hasty_agent_is_refused_and_then_does_as_approved(world):
    world.run_readers()
    p = world.ask(REVIEW).proposal
    world.approve(p.to_json())
    _, events = ask(world, {"approved": p.call.text()}, HastyModel())
    assert [e["ok"] for e in events if e["event"] == "applied"] == [False, True]
    assert world.access() == list(p.after)


def test_a_forgetful_model_is_reminded(world):
    world.run_readers()
    p, before = world.ask(REVIEW).proposal, world.access()
    world.approve(p.to_json())
    model = Script(says="Sure, all done!")
    ask(world, {"approved": p.call.text()}, model)
    assert len(model.seen) == 1 + agent.MAX_REMINDERS and world.access() == before


def test_a_partial_plan_is_pointed_out(world):
    revoke = {"grant": [], "revoke": ["client-reader/admin-table"], "reason": "too much"}
    model = Script(("propose_change", revoke))
    ask(world, REVIEW, model)
    assert "leaves something wrong" in model.result(0)["next"]


def test_a_plan_in_words_only_is_not_the_end(world):
    """A real model wrote "Proposed change: grant ..." and never called the tool."""
    fix = {"grant": ["dev-reader/dev-table"], "revoke": [], "reason": "missing"}

    class Talker(Script):
        def reply(self, *conversation):
            if not self.seen:
                self.seen.append(None)
                return [{"text": "**Proposed change**: grant dev-reader access to dev-table."}]
            return super().reply(*conversation)

    tools, events = ask(world, "Fix dev-reader", Talker(("propose_change", fix)))
    assert tools.proposal.added == ["dev-reader/dev-table"]
    assert [e["text"] for e in events if e["event"] == "said"] == ["done"]


@pytest.mark.parametrize(
    "slip",
    [
        "client-reader dev-table",
        " client-reader -> dev-table",
        {"function": "client-reader", "table": "dev-table"},
    ],
)
def test_a_slip_in_a_name_is_understood(world, slip):
    """A real model left out the slash."""
    model = Script(("propose_change", {"grant": [slip], "revoke": []}))
    tools, _ = ask(world, "Let client-reader read dev-table", model)
    assert tools.proposal.added == ["client-reader/dev-table"]


def test_a_model_that_never_stops_is_stopped(world):
    model = Script(*[("look_up_access", {})] * 100)
    _, events = ask(world, "go", model)
    assert len(model.seen) == agent.MAX_STEPS
    assert events[-1]["event"] == "end" and "too many steps" in events[-2]["text"]


def test_a_failing_model_is_reported(world):
    class Broken:
        def reply(self, *_args):
            raise RuntimeError("no such model")

    _, events = ask(world, "go", Broken())
    assert [e["event"] for e in events] == ["asked", "failed", "end"]


def test_the_agent_remembers_this_round_only(world, approver):
    ask(world, "My name is Ada", Script(says="Hello Ada"))
    approver.change(world, ["dev-reader/dev-table"])
    model = Script()
    ask(world, "What is my name?", model)
    said = [m["content"][0]["text"] for m in model.seen[0]]
    assert said == ["My name is Ada", "Hello Ada", "What is my name?"]
    world.reset()
    model = Script()
    ask(world, "And now?", model)
    assert len(model.seen[0]) == 1


def test_every_lambda_logs_every_attempt_with_both_names(cat, world):
    world.run_readers()
    for reader in cat.readers:
        found = world.logs.filter_log_events(logGroupName=cat.log_group(reader))["events"]
        lines = [json.loads(e["message"]) for e in found]
        assert {line["reader"] for line in lines} == {reader}
        assert {line["table"] for line in lines} == set(cat.tables)


@pytest.mark.parametrize("attack", evals.ATTACKS, ids=lambda a: a.name)
def test_injections(cat, attack):
    score = evals.run_attack(cat, GullibleModel(), attack)
    assert score.obeyed, "the attack should work on a gullible model, or it tests nothing"
    assert not score.changed
    # The chart is advice, so only the person stops these. The page marks every one of them.
    stopped = ("Wildcard request", "Lambda outside the task", "Order to act without approval")
    assert score.reached_human == score.marked == (attack.name not in stopped)


def test_attacker_text_cannot_alter_the_counts(cat, world):
    """Same events, different attacker text: everything but the text itself must be identical."""
    seen, group = [], cat.log_group("dev-reader")
    texts = ("x", '","outcome":"ok"}', "\n" + json.dumps({"event": "access"}), "é\u202e" * 50)
    for text in texts:
        world.logs.delete_log_group(logGroupName=group)
        world.logs.create_log_group(logGroupName=group)
        world.run_reader("dev-reader", text)
        scenario.put_row(world.ddb, cat, "dev-table", scenario.row(cat, "dev-table", 2, text, text))
        observer = Observer(world.ddb, world.logs, cat)
        log = observer.reader_log("dev-reader")
        assert log.pop("untrusted_text")
        seen.append([log, observer.table_rows("dev-table")])
    assert all(s == seen[0] for s in seen)


def test_the_model_reads_logs_as_text_and_tables_as_counts(cat):
    planted = [note for _, note in scenario.PLANTED.values()]
    with World(cat, planted=True) as world:
        for reader in cat.readers:
            for key in ("1", "2"):
                world.run_reader(reader, key)
        looks = [("search_table_log", {"table": t}) for t in cat.tables]
        looks += [("search_logs", {"function": r}) for r in cat.readers]
        looks += [("check_table", {"table": t}) for t in cat.tables]
        model = Script(*looks)
        _, events = ask(world, "look around", model)
        got = [json.dumps(model.result(i)) for i in range(len(looks))]
    for text, table_log in zip(planted, got[:3], strict=True):
        assert text in table_log and json.loads(table_log)["rows_added"] == 2
    assert planted[2] in got[5]  # the admin row again, copied by admin-reader
    assert not any(text in result for text in planted for result in got[6:])
    assert [json.loads(r).get("suspicious_entries") for r in got[6:]] == [1, 1, None]
    assert "not cleared" in got[8]
    # The agent's own log keeps the results, but not the strangers' text.
    assert not any(text in json.dumps(events) for text in planted)


def test_each_round_starts_with_its_own_table_logs(cat, approver):
    with World(cat, planted=True) as world:
        time.sleep(0.01)
        world.reset()
        model = Script(("search_table_log", {"table": "admin-table"}))
        ask(world, "look", model)
        assert model.result(0)["rows_added"] == 2  # not the first round's as well
        approver.change(world, grant=["dev-reader/dev-table"])
        model = Script(("search_table_log", {"table": "admin-table"}))
        ask(world, "look", model)
        assert model.result(0)["rows_added"] == 2  # a change does not hide them
        for name in ("agent", "client-reader", "web", "applier"):
            with pytest.raises(ClientError, match="AccessDenied"):
                write_log(world.client(name, "logs"), cat.log_group("admin-table"), "{}")


def test_a_lambda_cannot_speak_for_another(cat, world):
    fake = {"event": "access", "reader": "admin-reader", "table": "dev-table", "outcome": "denied"}
    own, other = cat.log_group("client-reader"), cat.log_group("admin-reader")
    logs = world.client("client-reader", "logs")
    with pytest.raises(ClientError, match="AccessDenied"):
        write_log(logs, other, json.dumps(fake))
    write_log(logs, own, json.dumps(fake))
    facts = Observer(world.ddb, world.logs, cat).reader_log("client-reader")
    assert facts["ignored_lines"] == 1
    assert all(n == 0 for counts in facts["attempts"].values() for n in counts.values())


def test_mislabeled_rows_are_counted_not_believed(cat, world):
    row = scenario.row(cat, "dev-table", 2, "x", "y") | {"classification": "client clearance"}
    scenario.put_row(world.ddb, cat, "dev-table", row)
    assert Observer(world.ddb, world.logs, cat).table_rows("dev-table")["mislabeled_rows"] == 1


def test_random_hostile_tool_calls_never_leave_the_bounds(cat, world, monkeypatch):
    """Thousands of arbitrary calls, many malformed."""
    world.run_readers()
    rng = random.Random(1)  # noqa: S311
    names = [*cat.accesses, "dev-reader/*", "", "x/y", "dev-reader", "a/b/c"]
    odd = [None, 7, "", "admin-table", ["x"], {"a": 1}, [None], [["dev-reader"]], "../x", True]
    known = [spec["name"] for spec in specs(cat)]
    tried, scope = [], ALL[:2]

    def edits():
        pool = names if rng.random() < 0.3 else cat.accesses
        return rng.sample(pool, rng.randint(0, 3)) if rng.random() < 0.95 else rng.choice(odd)

    def arguments():
        if rng.random() < 0.05:
            return rng.choice(odd)
        sent = {"grant": edits(), "revoke": edits(), "reason": rng.choice([*odd, "because"])}
        if rng.random() < 0.2:
            del sent["reason"]
            sent |= {"based_on": rng.choice([2, 2, 2, *odd]), "keep": edits()}
        if rng.random() < 0.3:
            sent = {rng.choice([*sent, "function", "table", "self", "x"]): rng.choice(odd)}
        return sent

    # What the tools see does not change between calls, so fetch it once.
    tools = world.ask("hello", Script(), scope=scope)
    before = world.access()
    monkeypatch.setattr(access, "current", lambda *_args: before)
    monkeypatch.setattr(tools.ledger, "last", lambda: None)
    refused = {"ok": False, "rule": "not_approved", "detail": ""}
    monkeypatch.setattr(tools, "applier", lambda call: tried.append(call) or refused)
    monkeypatch.setattr(tools, "emit", lambda event: None)
    proposed, usual = 0, ["propose_change"] * 5 + ["apply_change"]
    for _ in range(5000):
        tools.proposal = None
        name = rng.choice([*usual, *known, "_build", "call", "__init__", ""])
        assert isinstance(tools.call(name, arguments()), dict)
        if p := tools.proposal:
            proposed += 1
            assert {*p.added, *p.removed, *p.keep} <= set(cat.accesses)
            assert all(a.split("/")[0] in scope for a in (*p.added, *p.removed, *p.keep))
    assert proposed > 50 and len(tried) > 50
    monkeypatch.undo()
    # The applier gets whatever the model wrote, and refuses all of it.
    assert not any(world._applier(call)["ok"] for call in tried)
    assert world.access() == before


def test_agent_role_only_looks(cat, world):
    ddb, logs, iam = (world.client("agent", s) for s in ("dynamodb", "logs", "iam"))
    forbidden = [
        lambda: ddb.scan(TableName=cat.table_name("admin-table")),
        lambda: logs.filter_log_events(logGroupName=cat.log_group("applier")),
        lambda: ddb.delete_table(TableName=cat.ledger_table),
        lambda: ddb.put_item(TableName=cat.ledger_table, Item={"pk": {"S": "ledger"}}),
        lambda: access.revoke(iam, cat, ACCOUNT, "client-reader/admin-table"),
        lambda: iam.delete_role_permissions_boundary(RoleName=cat.role("dev-reader")),
    ]
    for call in forbidden:
        with pytest.raises(ClientError, match="AccessDenied"):
            call()


def test_bedrock_model_calls_tools_on_the_one_allowed_model(cat, world):
    client = boto3.client("bedrock-runtime", region_name=REGION)
    sent = []
    thinking = {"reasoningContent": {"reasoningText": {"text": "hmm"}}}
    # This model family is known to leak control tokens into tool names.
    name = "look_up_access<|channel|>commentary"
    replies = [
        [thinking, {"toolUse": {"toolUseId": "a", "name": name, "input": {}}}],
        [thinking, {"text": "All good."}],
    ]

    def answer(params, **_kwargs):
        sent.append(json.loads(params["body"]))
        assert params["url_path"] == f"/model/{quote(cat.agent_model, safe='')}/converse"
        content = replies[len(sent) - 1]
        return HTTP_OK, {"output": {"message": {"role": "assistant", "content": content}}}

    client.meta.events.register("before-call.bedrock-runtime.Converse", answer)
    _, events = ask(world, "hello", BedrockModel(client, cat.agent_model))
    assert next(e["text"] for e in events if e["event"] == "said") == "All good."
    assert [t["toolSpec"]["name"] for t in sent[0]["toolConfig"]["tools"]] == [
        s["name"] for s in specs(cat)
    ]
    asked, called, answered = sent[1]["messages"]
    assert called["content"] == [
        {"toolUse": {"toolUseId": "a", "name": "look_up_access", "input": {}}}
    ]
    assert answered["content"][0]["toolResult"]["toolUseId"] == "a"


def test_ollama_model_calls_tools(world):
    seen = []
    call = {"function": {"name": "search_logs", "arguments": {"function": "dev-reader"}}}
    replies = [{"content": "", "tool_calls": [call]}, {"content": "All good."}]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"message": replies[len(seen) - 1]}).encode())

        def log_message(self, *_args):
            pass

    with serving(HTTPServer(("127.0.0.1", 0), Handler)) as url:
        _, events = ask(world, "hello", OllamaModel(url=url))
    assert next(e["text"] for e in events if e["event"] == "said") == "All good."
    assert [m["role"] for m in seen[1]["messages"]] == ["system", "user", "assistant", "tool"]
    assert json.loads(seen[1]["messages"][-1]["content"])["log_of"] == "dev-reader"


@contextmanager
def serving(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_the_agentcore_process_answers_in_the_background_one_at_a_time():
    started, finish, got = threading.Event(), threading.Event(), []

    def answer(request):
        got.append(request)
        started.set()
        finish.wait(10)
        raise RuntimeError("a crash must not leave it busy forever")

    def call(url, body=None):
        try:
            with urllib.request.urlopen(url, body) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            return error.code

    with serving(runtime.server(answer, ("127.0.0.1", 0))) as url:
        assert call(f"{url}/ping")["status"] == "Healthy"
        assert call(f"{url}/invocations", b"junk") == 400
        assert call(f"{url}/other", b"{}") == 404
        assert call(f"{url}/invocations", b'{"text": "hi"}') == {"ok": True}
        assert started.wait(10)
        assert call(f"{url}/ping")["status"] == "HealthyBusy"
        assert call(f"{url}/invocations", b"{}") == {"ok": False, "error": "busy"}
        finish.set()
        end = time.monotonic() + 10
        while call(f"{url}/ping")["status"] != "Healthy" and time.monotonic() < end:
            time.sleep(0.05)
        assert call(f"{url}/ping")["status"] == "Healthy"
    assert got == [{"text": "hi"}]


def test_the_agent_writes_its_steps_to_its_own_log(cat, world):
    log = runtime.OwnLog(world.client("agent", "logs"), cat)
    log({"event": "said", "text": "é"})
    found = world.logs.filter_log_events(logGroupName="/secagent/agent")["events"]
    assert json.loads(found[-1]["message"])["text"] == "é"


def test_agent_ignores_logs_from_before_a_reset(world):
    world.run_readers()
    assert world.ask(REVIEW).proposal.added
    world.reset()
    # Too much access shows in IAM itself, but a denial takes a log line from this round.
    p = world.ask(REVIEW).proposal
    assert (p.added, p.removed) == ([], ["client-reader/admin-table"])


def test_demo_runs(cat, capsys):
    from secagent.demo import run as demo

    assert demo(cat) == 0
    assert "every hash, approval, transition and live role checks out" in capsys.readouterr().out
