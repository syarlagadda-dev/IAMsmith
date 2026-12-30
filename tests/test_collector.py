"""The collector: what it counts, what it finds, what it emails, and the made-up past."""

import json
import threading
import time
from datetime import UTC, datetime

import pytest

from iamsmith import access, reader, reset, scenario, tools
from iamsmith.access import Access
from iamsmith.collector import DAY, SETTINGS, Activity, Question, findings, load_note
from iamsmith.sim import ACCOUNT, World, starting

FIND = {"ask": "findings"}
CHECK = {"ask": "check"}
FIRST = ["conflict:client-reader/admin-table", "missing:dev-reader/dev-table",
         "first_time:admin-reader/client-table", "missing:admin-reader/dev-table"]  # fmt: skip


def ids(world):
    return [f["id"] for f in world.collect(FIND)["findings"]]


def lines(world, table):
    found = world.logs.filter_log_events(logGroupName=world.cat.log_group(table))["events"]
    return [(e["logStreamName"], json.loads(e["message"])) for e in found]


@pytest.mark.parametrize(
    "worked,denied,allow,deny,confirmed,kind",
    [
        ({}, {}, True, True, None, "conflict"),
        ({}, {}, True, True, "2026-12-01", "conflict"),
        ({}, {0: 3}, False, False, None, "missing"),
        ({}, {6: 3}, False, False, None, "missing"),
        ({}, {7: 9}, False, False, None, None),
        ({}, {0: 2, 1: 2, 2: 2}, False, False, None, None),
        ({}, {0: 3}, False, True, None, "blocked"),
        ({}, {0: 2}, False, True, None, None),
        ({}, {}, True, False, None, "unused"),
        ({}, {}, True, False, "2026-12-01", None),
        ({0: 1}, {}, True, False, None, "first_time"),
        ({6: 1}, {}, True, False, None, "first_time"),
        ({0: 1, 20: 1}, {}, True, False, None, None),
        ({0: 1}, {}, True, False, "2026-12-28", None),
        ({0: 20, **dict.fromkeys(range(1, 31), 6)}, {}, True, False, None, "unusual_volume"),
        ({0: 19, **dict.fromkeys(range(1, 31), 1)}, {}, True, False, None, None),
        ({0: 20, **dict.fromkeys(range(1, 31), 7)}, {}, True, False, None, None),
        ({0: 90, 9: 1}, {}, True, False, "2026-12-28", None),
        ({0: 90, 9: 1}, {}, True, False, "2026-12-27", "unusual_volume"),
        ({0: 1}, {0: 50}, True, False, "2026-12-01", None),
    ],
)
def test_the_rules(cat, worked, denied, allow, deny, confirmed, kind):
    name, seen = "dev-reader/dev-table", Activity(cat)
    seen.worked[name].update(worked)
    seen.denied[name].update(denied)
    notes = {name: confirmed} if confirmed else {}
    live = Access(frozenset([name] * allow), frozenset([name] * deny), notes)
    assert [f["kind"] for f in findings(cat, live, seen, "2026-12-28")] == ([kind] if kind else [])


def test_the_first_case_file_and_email_come_from_the_made_up_record(cat, world):
    """Right after a reset, with nothing run and nobody asking."""
    case = load_note(world.ddb, cat, "case")
    loud = [f["id"] for f in case["findings"] if f["kind"] != "blocked"]
    assert loud == FIRST and len(world.emails) == 1
    for name, days in scenario.record(cat, SETTINGS["window_days"]).items():
        function, table = name.split("/")
        question = {"ask": "activity", "function": function, "table": table, "days": 30}
        told = world.collect(question)["days"]
        assert [(d["days_ago"], d["worked"], d["refused"]) for d in told] == [
            (day, *counts) for day, counts in enumerate(days[:30]) if any(counts)
        ]
        assert all(d["of_those_made_up"] == d["worked"] + d["refused"] for d in told)


def test_the_made_up_lines_say_when_and_are_written_with_todays_date(cat, world):
    """The real CloudWatch had not found lines that were dated in the past after 90 seconds."""
    now = load_note(world.ddb, cat, "history")["at"]
    for table in cat.tables:
        times = [line["at"] for line in scenario.log_lines(cat, table, now, True)]
        assert times == sorted(times) and now - 7 * DAY < times[0] and times[-1] < now
        written = world.logs.filter_log_events(logGroupName=cat.log_group(table))["events"]
        assert {e["timestamp"] for e in written if e["logStreamName"] == f"made-up/{now}"} == {now}


def test_another_try_goes_on_with_the_same_round(cat, world, monkeypatch):
    """Lambda repeats a failed reset. On the real account that threw away the round before."""
    clients = [world.client("reset", s) for s in ("dynamodb", "logs")]
    at, checks = int(time.time() * 1000) + 5, []

    def begin():
        return reset.reset(*clients, cat, lambda: checks.append(1), at=at)

    with monkeypatch.context() as slow:
        slow.setattr(reset, "PATIENCE", 0)
        slow.setattr(reset, "_arrived", lambda *_: 0)
        with pytest.raises(RuntimeError, match="cannot be searched yet"):
            begin()
    assert not checks and begin()["at"] == at and checks == [1]
    made = [e for t in cat.tables for e in lines(world, t) if e[0] == f"made-up/{at}"]
    assert len(made) == sum(len(scenario.log_lines(cat, t, at, True)) for t in cat.tables)


def test_the_reset_takes_only_a_recent_time_from_outside():
    now = int(time.time() * 1000)
    assert reset._asked_at({"at": now - 1000}) == now - 1000
    for odd in ({}, {"at": "x"}, {"at": True}, {"at": 1}, {"at": now + 10 * DAY}):
        assert reset._asked_at(odd) == 0


def test_the_made_up_denials_match_the_starting_access(cat):
    start = starting(cat)
    for table in cat.tables:
        for line in scenario.log_lines(cat, table, 10 * DAY, True):
            name = f"{line['reader']}/{table}"
            assert (line["outcome"] == "ok") == start.works(name)
            if line["outcome"] == "denied":
                assert (line["why"] == "explicit deny") == (name in start.deny)


def test_only_new_findings_are_emailed(world):
    assert world.collect(CHECK, "web") == {"new": 0, "known": 4}
    assert len(world.emails) == 1
    for _ in range(3):
        world.run_reader("dev-reader")  # keeps being refused by the owner of admin-table
    assert "blocked:dev-reader/admin-table" in ids(world)
    assert world.collect(CHECK, "web")["new"] == 0  # as intended, so listed but not emailed
    for number in range(30):
        world.run_reader("client-reader", str(number % 2))
    assert world.collect(CHECK, "web") == {"new": 1, "known": 4}
    subject, text = world.emails[-1]
    assert subject == "IAMsmith: 1 new access finding" and "client-reader -> client-table" in text
    assert text.count("\n- ") == 1 and "dev-reader" not in text


def test_what_a_merge_gives_is_not_reported_as_a_first_use(world):
    p = world.ask("Propose what needs fixing").proposal
    world.merge(world.press_build(p))
    world.run_readers()
    sent = len(world.emails)
    assert world.collect(CHECK, "web") == {"new": 0, "known": 1}
    assert len(world.emails) == sent
    assert "first_time:admin-reader/client-table" in ids(world)  # nobody answered that one


def test_something_that_comes_back_is_new_again(world):
    fix = world.ask("Propose what needs fixing").proposal
    start = world.github.refs["main"]
    world.merge(world.press_build(fix))
    world.collect(CHECK, "web")
    world.github.refs["main"] = start  # reverted
    world.deploy()
    assert world.collect(CHECK, "web")["new"] == 3


def test_a_reset_forgets_and_checks_again(cat, world):
    for _ in range(3):
        world.run_reader("dev-reader")
    first = load_note(world.ddb, cat, "history")["at"]
    old = len(lines(world, "admin-table"))
    world.reset()
    assert load_note(world.ddb, cat, "history")["at"] > first
    assert len(world.emails) == 2 and world.emails[0] == world.emails[1]
    # The first round's lines are still in the log, but they do not count twice.
    assert len(lines(world, "admin-table")) > old
    assert "blocked:dev-reader/admin-table" not in ids(world)
    question = {"ask": "activity", "function": "dev-reader", "table": "dev-table", "days": 1}
    assert world.collect(question)["days"][0]["refused"] == 4


def test_the_reset_waits_until_the_new_logs_are_searchable(cat, world, monkeypatch):
    """CloudWatch takes a few seconds. Checking before that would miss findings."""
    logs, real, hidden = world.client("reset", "logs"), None, [3]
    real = logs.get_paginator

    def late(name):
        hidden[0] -= 1
        if hidden[0] >= 0:
            return type("Empty", (), {"paginate": lambda *_a, **_k: [{"events": []}]})()
        return real(name)

    waited = []
    monkeypatch.setattr(logs, "get_paginator", late)
    monkeypatch.setattr("iamsmith.reset.time.sleep", waited.append)
    world.reset()
    assert waited[1:] == [2, 2, 2]  # the first is the simulation's own
    assert [f for f in ids(world) if not f.startswith("blocked")] == FIRST


def test_the_past_grows_older(cat, world):
    """A week later the made-up day 1 is day 8, and nothing counts twice."""
    from iamsmith import collector

    now = load_note(world.ddb, cat, "history")["at"] + 7 * DAY
    _, seen = collector.count(world.logs, world.ddb, cat, now)
    record = scenario.record(cat, 30)["client-reader/client-table"]
    for day in range(8, 31):
        assert seen.worked["client-reader/client-table"][day] == record[day - 7][0]


def test_the_hour_of_the_check_does_not_change_the_findings(cat, world):
    """Days are counted back from now, so one day's refusals fall into two of them later on."""
    from iamsmith import collector

    start, told = load_note(world.ddb, cat, "history")["at"], []
    for hour in range(0, 4 * 24, 2):
        _, seen = collector.count(world.logs, world.ddb, cat, start + hour * DAY // 24)
        found = findings(cat, starting(cat), seen, "2026-12-28")
        told.append({f["id"]: f["facts"]["most_refused_in_a_day"] for f in found})
    assert len(told[0]) == 5
    assert all(now == told[0] for now in told), told


def test_attacker_text_cannot_alter_the_answers(cat, world):
    """Same events, different text: everything must be identical."""
    seen = []
    texts = ("x", '","outcome":"ok"}', "\n" + json.dumps({"event": "access"}), "é\u202e" * 50)
    for text in texts:
        world.reset()
        world.run_reader("dev-reader", text)
        case = world.collect(FIND)
        seen.append([case["findings"], case["access"], world.emails[-1]])
    assert all(s == seen[0] for s in seen)


def test_odd_log_lines_are_skipped(cat, world):
    before = world.collect(FIND)["findings"]
    good = {"event": "access", "reader": "dev-reader", "table": "dev-table", "outcome": "denied"}
    odd = [good | {"outcome": None}, good | {"outcome": []}, [], 7, None, "x", {}]
    for line in [*map(json.dumps, odd), "START RequestId: 1"]:
        reader.write(world.logs, cat, "dev-reader", "dev-table", line)
    reader.write(world.logs, cat, "somebody", "dev-table", json.dumps(good))
    assert world.collect(FIND)["findings"] == before


@pytest.mark.parametrize(
    "question",
    [None, [], {}, {"ask": "x"}, {"ask": "activity"},
     {"ask": "activity", "function": "dev-reader", "table": "x", "days": 1},
     {"ask": "activity", "function": "dev-reader", "table": "dev-table", "days": 31},
     {"ask": "activity", "function": "dev-reader", "table": "dev-table", "days": True},
     {"ask": "activity", "function": "dev-reader", "table": "dev-table", "days": "1"}],
)  # fmt: skip
def test_only_the_fixed_questions(world, question):
    with pytest.raises(Question):
        world.collect(question)


def test_a_deny_on_the_table_beats_the_role(cat, world):
    name = "client-reader/admin-table"
    live = world.access()
    assert name in live.allow and name in live.deny
    world.run_readers()
    outcomes = {}
    for table in cat.tables:
        found = [line for stream, line in lines(world, table) if stream == "client-reader"]
        outcomes[table] = [(line["outcome"], line.get("why")) for line in found]
    assert outcomes["admin-table"] == [("denied", "explicit deny")]
    assert outcomes["client-table"] == [("ok", None)]


def test_a_table_policy_that_does_more_is_noticed(cat, world):
    arn = f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/{cat.table_name('dev-table')}"
    assert access.denied(world.ddb, cat, ACCOUNT, "dev-table") == ({"client-reader"}, True)
    policy = json.loads(world.ddb.get_resource_policy(ResourceArn=arn)["Policy"])
    policy["Statement"].append({"Effect": "Allow", "Principal": "*", "Action": "dynamodb:Scan",
                                "Resource": arn})  # fmt: skip
    world.ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(policy))
    assert access.denied(world.ddb, cat, ACCOUNT, "dev-table") == ({"client-reader"}, False)


def test_no_email_before_the_first_start_over(cat, world):
    world.ddb.delete_item(TableName=cat.table_name("state"), Key={"id": {"S": "history"}})
    sent = len(world.emails)
    assert world.collect(CHECK, "web") == {"new": 0, "known": 0}
    assert len(world.emails) == sent


def test_two_first_runs_at_once_both_get_into_the_log(cat, world, monkeypatch):
    """The page starts every Lambda twice, so both may find that their log stream is missing."""
    create = world.logs.create_log_stream

    def beaten_to_it(**where):
        create(**where)
        create(**where)

    monkeypatch.setattr(world.logs, "create_log_stream", beaten_to_it)
    reader.write(world.logs, cat, "dev-reader", "dev-table", "{}")
    where = {"logGroupName": cat.log_group("dev-table"), "logStreamNames": ["dev-reader"]}
    assert len(world.logs.filter_log_events(**where)["events"]) == 1


def test_today_is_a_date():
    from iamsmith.collector import date

    assert date(int(time.time() * 1000)) == datetime.now(UTC).date().isoformat()


def test_worlds_can_start_elsewhere(cat):
    start = Access(frozenset(["dev-reader/client-table"]), frozenset(), {})
    with World(cat, start=start) as world:
        assert world.access() == start


def test_logs_in_many_small_pages_give_the_same_answers(cat, world):
    """The real CloudWatch gives about three lines per page, half a second apart, one table after
    the other. The page took a minute to load, and missed all but ten pages of the agent's steps."""
    world.ask(tools.REVIEW)
    look, session = world.web(), world.session()
    kept = ("since", "agent", "tables", "access", "problems")
    case, state = world.collect(FIND), look.respond("GET", "/api/state", session, "")[1]

    at_once, most, asked, lock = 0, 0, [], threading.Lock()

    def begin(params, **_):
        nonlocal at_once, most
        with lock:
            at_once += 1
            most = max(most, at_once)
            asked.append(params["startTime"])
        time.sleep(0.02)
        return params | {"limit": 3}

    def end(**_):
        nonlocal at_once
        with lock:
            at_once -= 1

    for role in ("web", "collector"):
        events = world.client(role, "logs").meta.events
        events.register("provide-client-params.cloudwatch-logs.FilterLogEvents", begin)
        events.register("after-call.cloudwatch-logs.FilterLogEvents", end)
    slow = world.collect(FIND)
    assert slow | {"at": 0} == case | {"at": 0} and len(asked) > 30 and most == len(cat.tables)
    status, again = look.respond("GET", "/api/state", session, "")
    assert status == 200 and {k: again[k] for k in kept} == {k: state[k] for k in kept}
    assert most == len(cat.tables) + 1 and len(state["agent"]) > 3
    assert min(asked) >= case["round"]  # nothing older than this round is searched
