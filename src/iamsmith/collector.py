"""Goes through the three tables' logs and the permissions, and says what stands out. No AI.

It runs once a day, after every reset, when somebody presses "Check now", and whenever the agent has
a question. The
agent cannot read logs, tables or permissions. All it gets is what this function answers: names from
the catalog, counts, dates and fixed words. Text that strangers can write into a log or a row is
never copied into an answer or an email.

Every attempt to read a table is in that table's log. AWS lets each Lambda write there only in the
log stream with its own name, so the stream says who it was, whatever the line claims.
"""

from __future__ import annotations

import json
import os
import time
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from . import access, scenario
from .access import Access
from .catalog import Catalog, load
from .finder import repository_of

DAY = scenario.DAY
SETTINGS = json.loads(Path(__file__).with_name("settings.json").read_text())
MADE_UP = "made-up/"  # the start of the log streams that the reset writes
WHY = ("explicit deny", "nothing allows it", "unclear")
MEANING = {
    "conflict": "the role allows it, but the table's owner denies it",
    "missing": "it keeps being refused because nothing allows it, and no owner denies it",
    "first_time": "first use in the whole period",
    "unusual_volume": "far more reads today than usual, and nobody has confirmed it",
    "unused": "allowed, but not used in the whole period",
    "blocked": "it keeps trying although the table's owner denies it. Working as intended",
}
QUIET = {"blocked"}  # shown, but no reason for an email


# --- The table for notes ----------------------------------------------------------------------


def load_note(ddb, cat: Catalog, name: str) -> dict:
    found = ddb.get_item(TableName=cat.state_table, Key={"id": {"S": name}}, ConsistentRead=True)
    return json.loads(found["Item"]["value"]["S"]) if "Item" in found else {}


def save_note(ddb, cat: Catalog, name: str, value: dict) -> None:
    item = {"id": {"S": name}, "value": {"S": json.dumps(value)}}
    ddb.put_item(TableName=cat.state_table, Item=item)


# --- Reading ----------------------------------------------------------------------------------


def together(*jobs: Callable[[], object]) -> list:
    """Do slow things at the same time. Nearly all of the time is waiting for AWS."""
    with ThreadPoolExecutor(len(jobs)) as pool:
        return [job.result() for job in [pool.submit(job) for job in jobs]]


# --- Counting ---------------------------------------------------------------------------------


class Activity:
    """How often each Lambda tried to read each table, by how many days ago."""

    def __init__(self, cat: Catalog):
        self.worked = {a: Counter() for a in cat.accesses}
        self.denied = {a: Counter() for a in cat.accesses}
        self.made_up = {a: Counter() for a in cat.accesses}  # how many of those a reset invented
        self.why = {a: Counter() for a in cat.accesses}
        self.most_denied = Counter()  # in any 24 hours, so it does not depend on the time of day


def most_in_a_day(times: list[int]) -> int:
    """How many of these happened within 24 hours of each other, at most."""
    times, first, most = sorted(times), 0, 0
    for last, at in enumerate(times):
        while at - times[first] >= DAY:
            first += 1
        most = max(most, last - first + 1)
    return most


def round_lines(logs, cat: Catalog, start: int, now: int, table: str) -> Iterator[dict]:
    """This round's attempts to read one table: the made-up days before the reset, and everything
    since. The stream tells who wrote a line. Only the reset can write to a made-up one.

    CloudWatch hands out what it finds in many small pages, one after another and half
    a second each, so never search further back than this round."""
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=cat.log_group(table),
        startTime=max(start, now - SETTINGS["window_days"] * DAY),
    )
    for event in (e for page in pages for e in page["events"]):
        try:
            line = json.loads(event["message"])
            made_up = event["logStreamName"] == f"{MADE_UP}{start}"
            reader = line["reader"] if made_up else event["logStreamName"]
            if made_up or (reader in cat.readers and event["timestamp"] >= start):
                why = line.get("why")
                yield {
                    "at": int(line["at"]) if made_up else event["timestamp"],
                    "reader": reader,
                    "outcome": {"ok": "ok", "denied": "denied"}[line["outcome"]],
                    "why": why if why in WHY else "unclear",
                    "made_up": made_up,
                    "text": f"{line.get('note') or ''}",
                }
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # something odd


def count(logs, ddb, cat: Catalog, now: int) -> tuple[int, Activity]:
    found, history = Activity(cat), load_note(ddb, cat, "history")
    start = history.get("at", 0)
    for name, days in history.get("days", {}).items():
        for back, times in days.items():
            age = (now - start) // DAY + int(back)
            if age <= SETTINGS["window_days"]:
                found.worked[name][age] += times
                found.made_up[name][age] += times

    def lines_of(table: str) -> list[dict]:
        return list(round_lines(logs, cat, start, now, table))

    recent = now - SETTINGS["recent_days"] * DAY
    read = together(*(partial(lines_of, table) for table in cat.tables))
    for table, lines in zip(cat.tables, read, strict=True):
        for line in lines:
            name, day = f"{line['reader']}/{table}", (now - line["at"]) // DAY
            (found.worked if line["outcome"] == "ok" else found.denied)[name][day] += 1
            found.made_up[name][day] += line["made_up"]
            if line["outcome"] == "denied":
                found.why[name][line["why"]] += 1
        for reader in cat.readers:
            refused = [n["at"] for n in lines if n["reader"] == reader and n["outcome"] == "denied"]
            most = most_in_a_day([at for at in refused if at > recent])
            found.most_denied[f"{reader}/{table}"] = most
    return start, found


# --- Judging ----------------------------------------------------------------------------------


def findings(cat: Catalog, live: Access, seen: Activity, today: str) -> list[dict]:
    """What stands out, by fixed rules. The thresholds are in settings.json."""
    found = []
    for name in cat.accesses:
        reader, table = name.split("/")
        worked, denied, confirmed = seen.worked[name], seen.denied[name], live.confirmed.get(name)
        recent = range(SETTINGS["recent_days"])
        most_denied = max(seen.most_denied[name], *(denied[day] for day in recent))
        before = [worked[day] for day in range(1, SETTINGS["window_days"] + 1)]
        average = sum(before) / len(before)
        used = [day for day, times in worked.items() if times]
        busy = worked[0] >= SETTINGS["volume_at_least"]
        kind = None
        if name in live.allow and name in live.deny:
            kind = "conflict"
        elif name not in live.allow:
            if most_denied >= SETTINGS["denials_in_a_day"]:
                kind = "blocked" if name in live.deny else "missing"
        elif not used:
            kind = None if confirmed else "unused"
        elif max(used) in recent and not confirmed:
            kind = "first_time"
        elif busy and worked[0] > SETTINGS["volume_times_average"] * average:
            # Saying that an access is fine covers a busy day, but not every one after it.
            kind = None if confirmed == today else "unusual_volume"
        if kind:
            facts = {
                "worked_today": worked[0],
                "worked_a_day_on_average_before": round(average, 1),
                "refused_today": denied[0],
                "most_refused_in_a_day": most_denied,
            }
            found.append({"id": f"{kind}:{name}", "kind": kind, "function": reader, "table": table,
                          "meaning": MEANING[kind], "facts": facts})  # fmt: skip
    return sorted(found, key=lambda f: f["kind"] in QUIET)


def date(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).date().isoformat()


class Question(Exception):
    """A question that this function does not answer."""


class Collector:
    def __init__(
        self, cat: Catalog, account: str, confirmed: dict[str, str], page: str, iam, ddb, logs,
        send: Callable[[str, str], None], find_repositories: Callable[[], dict],
        now: Callable[[], float] = time.time,
    ):  # fmt: skip
        self.cat, self.account, self.confirmed, self.page = cat, account, confirmed, page
        self.iam, self.ddb, self.logs, self.send, self.now = iam, ddb, logs, send, now
        self.find_repositories = find_repositories

    def answer(self, question: dict) -> dict:
        kinds = {"findings": self.findings, "activity": self.activity, "check": self.check}
        if not isinstance(question, dict) or question.get("ask") not in kinds:
            raise Question(f"ask must be one of {sorted(kinds)}")
        return kinds[question["ask"]](question)

    def _look(self, *more: Callable[[], object]) -> tuple:
        """The time, the round, the live access and what happened, and the answers to `more`."""
        now = int(self.now() * 1000)
        live, (start, seen), *rest = together(
            lambda: access.current(self.iam, self.ddb, self.cat, self.account, self.confirmed),
            lambda: count(self.logs, self.ddb, self.cat, now),
            *more,
        )
        return now, start, live, seen, *rest

    def _sources(self, look_again: bool) -> dict:
        """Which repository creates each role and table, from the repo finder. Every check looks
        again. In between, questions from the agent get the last answer if it was complete."""
        known = load_note(self.ddb, self.cat, "case").get("sources", {})
        if known and not look_again and all("repository" in found for found in known.values()):
            return known
        try:
            return self.find_repositories()
        except Exception as error:  # the findings matter more, so carry on without
            print(json.dumps({"event": "repo-finder", "error": f"{type(error).__name__}"}))
            missing = {"problem": "the repositories could not be read"}
            return known or dict.fromkeys((*self.cat.readers, *self.cat.tables), missing)

    def findings(self, _question: dict, look_again: bool = False) -> dict:
        """The case file. Kept for the page as well."""
        now, start, live, seen, sources = self._look(lambda: self._sources(look_again))
        found = findings(self.cat, live, seen, date(now))
        case = {
            "at": now,
            "round": start,
            "window_days": SETTINGS["window_days"],
            "access": access.to_json(self.cat, live),
            "sources": sources,
            "findings": [
                {**f, "repository": repository_of(sources, f["function"], f["table"])}
                for f in found
            ],
        }
        save_note(self.ddb, self.cat, "case", case)
        return case

    def activity(self, question: dict) -> dict:
        """One Lambda and one table, day by day."""
        name, days = f"{question.get('function')}/{question.get('table')}", question.get("days")
        if name not in self.cat.accesses:
            raise Question("name one Lambda and one table")
        if type(days) is not int or not 1 <= days <= SETTINGS["window_days"]:
            raise Question(f"days must be a number from 1 to {SETTINGS['window_days']}")
        _, _, live, seen = self._look()
        worked, denied = seen.worked[name], seen.denied[name]
        return {
            "function": question["function"],
            "table": question["table"],
            "role_allows_it": name in live.allow,
            "table_denies_it": name in live.deny,
            "confirmed_on": live.confirmed.get(name),
            "days": [
                {"days_ago": day, "worked": worked[day], "refused": denied[day],
                 "of_those_made_up": seen.made_up[name][day]}
                for day in range(days)
                if worked[day] or denied[day]
            ],
            "reasons_aws_gave_for_refusing": dict(seen.why[name]),
        }  # fmt: skip

    def check(self, question: dict) -> dict:
        """The daily check: email what is new. Something that went away and came back is new."""
        case = self.findings(question, look_again=True)
        if not case["round"]:  # without a past, everything would look new or unused
            return {"new": 0, "known": 0}
        loud = [f for f in case["findings"] if f["kind"] not in QUIET]
        known = load_note(self.ddb, self.cat, "emailed").get("ids", [])
        new = [f for f in loud if f["id"] not in known]
        if new:
            self.send(*email(new, self.page))
        save_note(self.ddb, self.cat, "emailed", {"ids": [f["id"] for f in loud]})
        return {"new": len(new), "known": len(loud) - len(new)}


def email(new: list[dict], page: str) -> tuple[str, str]:
    """Names and fixed words only, so nobody can write to your inbox through a log."""
    lines = [f"- {f['function']} -> {f['table']}: {f['meaning']}" for f in new]
    many = "1 new access finding" if len(new) == 1 else f"{len(new)} new access findings"
    text = "\n".join([f"{many}:", "", *lines, "", f"Look into it with the agent: {page}"])
    return f"IAMsmith: {many}", text


def handler(event: dict, _context) -> dict:
    import boto3

    cat = load()
    iam, ddb, logs, sns = (boto3.client(n) for n in ("iam", "dynamodb", "logs", "sns"))

    def send(subject: str, text: str) -> None:
        sns.publish(TopicArn=os.environ["TOPIC"], Subject=subject, Message=text)

    def find_repositories() -> dict:
        reply = boto3.client("lambda").invoke(FunctionName=cat.role("repo-finder"))
        if "FunctionError" in reply:
            raise RuntimeError("the repo finder failed. Its log says why")
        return json.loads(reply["Payload"].read())

    confirmed = json.loads(os.environ["CONFIRMED"])
    account, page = os.environ["ACCOUNT_ID"], os.environ["PAGE"]
    collector = Collector(cat, account, confirmed, page, iam, ddb, logs, send, find_repositories)
    try:
        return collector.answer(event)
    except Question as error:
        return {"error": str(error)}
