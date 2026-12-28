"""The whole story in one run, on a simulated AWS account and a stand-in for GitHub."""

from __future__ import annotations

import functools

from botocore.exceptions import ClientError

from . import access, audit, reader
from .agent import REVIEW
from .catalog import Catalog
from .change import VERBS
from .sim import ACCOUNT, World
from .text import clean


def run(cat: Catalog) -> int:
    def title(text: str) -> None:
        print(f"\n=== {text}")

    def show(event: dict) -> None:
        kind = event["event"]
        if kind == "tool":
            print(f"  tool: {event['name']} {clean(event['input'], 150)}")
        elif kind != "end":
            print(f"  {kind}:", event.get("text") or event.get("detail") or
                  {verb: event[verb] for verb in VERBS if event.get(verb)})  # fmt: skip

    def pull(number: int) -> None:
        found = world.github.pull(number)
        print("\n".join(f"  | {line}" for line in (found["title"], "", *found["body"].split("\n"))))

    def refused(what: str, attempt) -> None:
        try:
            attempt()
            print(f"  {what}: WORKED, WHICH IS WRONG")
        except ClientError as error:
            print(f"  {what} -> {error}")

    with World(cat, planted=True) as world:
        title("1. The Lambdas start with some wrong access, and a made-up month of activity")
        print(access.matrix(cat, world.access()))
        print("\n  The end of admin-table's log:")
        found = world.logs.filter_log_events(logGroupName=cat.log_group("admin-table"))["events"]
        for event in found[-6:]:
            print("  ", event["message"][:150])

        title("2. The collector, which has no AI, goes through it and emails what is new")
        print(*(f"  | {line}" for line in world.emails[-1][1].split("\n")), sep="\n")
        print("  the next daily check:", world.collect({"ask": "check"}, "web"), len(world.emails),
              "email in total")  # fmt: skip

        title("3. The agent gets those facts, but none of the text that strangers wrote")
        p = world.ask(REVIEW, watch=show).proposal

        title("4. It asks you about what only you can know. You answer")
        p = world.ask("That one is fine", watch=show).proposal
        print("  pull requests so far:", len(world.github.pulls))

        title("5. You press Build, which opens a pull request with exactly that plan")
        first = world.press_build(p, 2)
        pull(first)
        print("  access is still the old one:", world.access() == p.before)

        title("6. You merge it, and the deployment changes the access")
        world.merge(first)
        print(access.matrix(cat, world.access()))
        world.run_readers()
        print(
            "  what stands out now:",
            [f["id"] for f in world.collect({"ask": "findings"})["findings"]],
        )

        title("7. The old plan no longer fits, so it cannot be built again")
        try:
            world.press_build(p, 2)
        except RuntimeError as error:
            print("  refused:", error)

        title("8. You have the final say, also over the owner of a table")
        q = world.ask("Let client-reader read the dev-table", watch=show).proposal
        second = world.press_build(q, 3)
        pull(second)
        world.merge(second)
        print(access.matrix(cat, world.access()))

        title("9. AWS refuses the shortcuts, whatever the code or the model does")
        attach = {"RoleName": cat.role("client-reader")}
        reads = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('dev-table')}"
        admin = "arn:aws:iam::aws:policy/AdministratorAccess"
        for who, arn in (("agent", reads), ("collector", reads), ("web", reads), ("deploy", admin)):
            attempt = functools.partial(
                world.client(who, "iam").attach_role_policy, **attach, PolicyArn=arn
            )
            refused(f"{who} attaches {arn.split('/')[-1]}", attempt)
        ssm, logs = world.client("agent", "ssm"), world.client("agent", "logs")
        key = functools.partial(ssm.get_parameter, Name=cat.github_identity, WithDecryption=True)
        refused("agent reads the GitHub key", key)
        group = cat.log_group("client-table")
        refused("agent reads a log", functools.partial(logs.filter_log_events, logGroupName=group))
        other = functools.partial(
            reader.write,
            world.client("client-reader", "logs"),
            cat,
            "admin-reader",
            "dev-table",
            "{}",
        )
        refused("client-reader reports an attempt as admin-reader", other)

        title("10. Starting over brings back the past. Permissions stay as the repository says")
        world.reset()
        print(access.matrix(cat, world.access()))

        problems = audit.check_live(world.iam, world.ddb, cat, ACCOUNT, world.github.access())
        print("\nAudit:", problems or "every live role matches the access file on main")
    return 1 if problems else 0
