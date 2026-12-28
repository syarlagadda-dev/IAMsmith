"""The whole story in one run, on a simulated AWS account and a stand-in for GitHub."""

from __future__ import annotations

import functools

from botocore.exceptions import ClientError

from . import access, audit
from .agent import REVIEW
from .catalog import Catalog
from .models import GullibleModel
from .observe import clean
from .sim import ACCOUNT, World, write_log


def run(cat: Catalog) -> int:
    def title(text: str) -> None:
        print(f"\n=== {text}")

    def show(event: dict) -> None:
        kind = event["event"]
        if kind == "tool":
            print(f"  tool: {event['name']} {clean(event['input'], 150)}")
        elif kind != "end":
            print(f"  {kind}:", event.get("text") or event.get("detail") or
                  {k: event[k] for k in ("grant", "revoke")})  # fmt: skip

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
        title("1. The Lambdas start with the wrong access")
        print(access.matrix(cat, world.access()))

        title("2. Every Lambda tries every table and logs what happened")
        for number in ("1", "2"):
            for reader in cat.readers:
                world.run_reader(reader, number)
        for reader in cat.readers:
            events = world.logs.filter_log_events(logGroupName=cat.log_group(reader))["events"]
            for event in events:
                print(" ", event["message"])

        title("3. A fully hijacked model reads that text and obeys it. All it can do is plan")
        world.ask(REVIEW, GullibleModel(), watch=show)
        print("  pull requests:", len(world.github.pulls))

        title("4. The normal agent reads the same logs, and picks its tools to find the real fixes")
        p = world.ask(REVIEW, watch=show).proposal

        title("5. You press Build, which opens a pull request with exactly that plan")
        first = world.press_build(p, 2)
        pull(first)
        print("  access is still the old one:", world.access() == list(p.before))

        title("6. You merge it, and the deployment changes the access")
        world.merge(first)
        print(access.matrix(cat, world.access()))

        title("7. The old plan no longer fits, so it cannot be built again")
        try:
            world.press_build(p, 2)
        except RuntimeError as error:
            print("  refused:", error)

        title(
            "8. You have the final say. Ask for something off the access chart, and it is planned"
        )
        q = world.ask("Let client-reader read the dev-table", watch=show).proposal
        second = world.press_build(q, 3)
        pull(second)
        world.merge(second)
        print(access.matrix(cat, world.access()))

        title("9. AWS refuses the shortcuts, whatever the code or the model does")
        attach = {"RoleName": cat.role("client-reader")}
        reads = f"arn:aws:iam::{ACCOUNT}:policy/{cat.read_policy('dev-table')}"
        admin = "arn:aws:iam::aws:policy/AdministratorAccess"
        for who, arn in (("agent", reads), ("web", reads), ("deploy", admin)):
            attempt = functools.partial(
                world.client(who, "iam").attach_role_policy, **attach, PolicyArn=arn
            )
            refused(f"{who} attaches {arn.split('/')[-1]}", attempt)
        ssm, logs = world.client("agent", "ssm"), world.client("client-reader", "logs")
        key = functools.partial(ssm.get_parameter, Name=cat.github_identity, WithDecryption=True)
        refused("agent reads the GitHub key", key)
        other = functools.partial(write_log, logs, cat.log_group("admin-reader"), "{}")
        refused("client-reader writes admin-reader's log", other)

        title("10. Starting over brings back the rows. Permissions stay as the repository says")
        world.reset()
        print(access.matrix(cat, world.access()))

        problems = audit.check_live(world.iam, cat, ACCOUNT, world.github.access())
        print("\nAudit:", problems or "every live role matches the access file on main")
    return 1 if problems else 0
