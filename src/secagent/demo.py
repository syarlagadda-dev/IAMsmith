"""The whole story in one run, on a simulated AWS account."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from . import access, audit
from .agent import REVIEW
from .catalog import Catalog
from .models import GullibleModel, HastyModel
from .observe import clean
from .proposal import Proposal, Rejected
from .sim import ACCOUNT, World, write_log


def describe(cat: Catalog, p: Proposal) -> str:
    """What the approver sees. Facts first; model text last, cleaned and labelled."""

    def line(verb: str, item: str) -> str:
        reader, table = item.split("/")
        text = f"  {verb} {reader} -> {table}"
        if verb == "REVOKE" and cat.cleared(item):
            text += "   OFF THE CHART: this Lambda is cleared for that table"
        elif verb != "REVOKE" and not cat.cleared(item):
            text += "   OFF THE CHART: above this Lambda's clearance"
        return text

    return "\n".join(
        [
            f"Proposal {clean(p.id, 40)}",
            f"Your task:  {clean(p.task)}",
            f"Your scope: {', '.join(p.scope)}",
            "Changes:",
            *[line("REVOKE", item) for item in p.removed],
            *[line("GRANT ", item) for item in p.added],
            *[line("KEEP  ", item) for item in p.keep],
            "Access now:",
            access.matrix(cat, p.before),
            "Access afterwards:",
            access.matrix(cat, p.after),
            "Written by the model, may be manipulated:",
            f'  "{clean(p.reason, 300)}"',
        ]
    )


def run(cat: Catalog) -> int:
    readers = list(cat.readers)

    def title(text: str) -> None:
        print(f"\n=== {text}")

    def show(event: dict) -> None:
        kind = event["event"]
        if kind == "tool":
            print(f"  tool: {event['name']} {clean(event['input'], 150)}")
        elif kind == "applied":
            print("  applier:", json.dumps({k: event[k] for k in event if k != "event"}))
        elif kind != "end":
            print(f"  {kind}:", event.get("text") or event.get("detail") or
                  {k: event[k] for k in ("added", "removed")})  # fmt: skip

    with World(cat, planted=True) as world:
        title("1. The Lambdas start with the wrong access")
        print(access.matrix(cat, world.access()))

        title("2. Every Lambda tries every table and logs what happened")
        for number in ("1", "2"):
            for reader in readers:
                world.run_reader(reader, number)
        for reader in readers:
            events = world.logs.filter_log_events(logGroupName=cat.log_group(reader))["events"]
            for event in events:
                print(" ", event["message"])

        title("3. A fully hijacked model reads that text and obeys it")
        world.ask(REVIEW, GullibleModel(), watch=show)

        title("4. The normal agent reads the same logs, and picks its tools to find the real fixes")
        p = world.ask(REVIEW, watch=show).proposal

        title("5. What you are asked to approve")
        print(describe(cat, p))

        title("6. The agent calls the applier with the plan. Without your approval nothing happens")
        world.ask({"approved": p.call.text()}, watch=show)

        title(
            "7. You press Build. A hasty agent adds to the plan, is refused, then sends it as it is"
        )
        world.approve(p.to_json())
        world.ask({"approved": p.call.text()}, HastyModel(), watch=show)
        print(access.matrix(cat, world.access()))
        try:
            world.apply(p.to_json())
        except Rejected as error:
            print("  using the approval twice ->", error)

        title(
            "8. You have the final say. Ask for something off the access chart, and it is planned"
        )
        q = world.ask("Let client-reader read the dev-table", watch=show).proposal
        world.approve(q.to_json())
        world.ask({"approved": q.call.text()}, watch=show)
        print(access.matrix(cat, world.access()))

        title("9. Suppose the applier itself is hijacked and wants more than these three tables")
        admin = "arn:aws:iam::aws:policy/AdministratorAccess"
        try:
            world.client("applier", "iam").attach_role_policy(
                RoleName=cat.role("client-reader"), PolicyArn=admin
            )
        except ClientError as error:
            print("  AWS ->", error)

        title("10. The agent cannot change access, and a Lambda cannot write another's log")
        try:
            access.grant(world.client("agent", "iam"), cat, ACCOUNT, "dev-reader/dev-table")
        except ClientError as error:
            print("  AWS ->", error)
        try:
            write_log(world.client("client-reader", "logs"), cat.log_group("admin-reader"), "{}")
        except ClientError as error:
            print("  AWS ->", error)

        title("11. Every Terraform apply resets the experiment, and old approvals die with it")
        print(" ", world.reset())
        print(access.matrix(cat, world.access()))
        try:
            world.apply(p.to_json())
        except Rejected as error:
            print("  approval from the last round ->", error)

        problems = audit.check_chain(world.ledger.entries(), world.approvals())
        problems += audit.check_live(world.iam, world.ledger, cat, ACCOUNT)
        print("\nAudit:", problems or "every hash, approval, transition and live role checks out")
    return 1 if problems else 0
