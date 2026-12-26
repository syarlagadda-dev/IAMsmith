"""The whole story in one run, on a simulated AWS account."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from . import access, audit
from .agent import REVIEW, TASK
from .catalog import Catalog
from .models import GullibleModel
from .observe import clean
from .proposal import Proposal, Rejected, build
from .sim import ACCOUNT, Device, World, write_log


def describe(cat: Catalog, p: Proposal) -> str:
    """What the approver sees. Facts first; model text last, cleaned and labelled."""

    def line(verb: str, item: str) -> str:
        reader, table = item.split("/")
        text = f"  {verb} {reader} -> {table}"
        if verb == "REVOKE" and cat.cleared(item):
            text += "   WARNING: this Lambda is cleared for that table"
        return text

    return "\n".join(
        [
            f"Proposal {clean(p.id, 40)}",
            f"Your task:  {clean(p.task)}",
            f"Your scope: {', '.join(p.scope)}",
            "Changes:",
            *[line("REVOKE", item) for item in p.removed],
            *[line("GRANT ", item) for item in p.added],
            "Access now:",
            access.matrix(cat, p.before),
            "Access afterwards:",
            access.matrix(cat, p.after),
            "Written by the model, may be manipulated:",
            f'  "{clean(p.reason, 300)}"',
        ]
    )


def run(cat: Catalog) -> int:
    device = Device()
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
        world.trust(device)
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

        title("3. A fully hijacked model reads that raw text and obeys it")
        world.ask(REVIEW, GullibleModel(), "raw", watch=show)

        title("4. The normal agent sees only counts, and picks its tools to find the real fixes")
        p = world.ask(REVIEW, watch=show).proposal

        title("5. What you are asked to approve")
        print(describe(cat, p))

        title("6. The agent hands an approval to the applier. Without your passkey nothing happens")
        signed = {"proposal": p.to_json(), "signature": Device().approve(p)}
        world.ask({"approval": signed}, watch=show)

        title("7. With it, the applier makes exactly that change and the agent checks the result")
        signature = device.approve(p)
        world.ask({"approval": {**signed, "signature": signature}}, watch=show)
        print(access.matrix(cat, world.access()))
        try:
            world.apply(p.to_json(), signature)
        except Rejected as error:
            print("  using the approval twice ->", error)

        title("8. Even a signed request above clearance is refused")
        bad = "client-reader/admin-table"
        q = build(TASK, readers, world.ledger.last().seq, world.access(), [bad], [], "please")
        try:
            world.apply(q.to_json(), device.approve(q))
        except Rejected as error:
            print("  applier ->", error)

        title("9. Suppose the applier itself is hijacked and skips its own checks")
        try:
            access.grant(world.client("applier", "iam"), cat, ACCOUNT, bad)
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
            world.apply(p.to_json(), signature)
        except Rejected as error:
            print("  approval from the last round ->", error)

        problems = audit.check_chain(world.ledger.entries(), device.public)
        problems += audit.check_live(world.iam, world.ledger, cat, ACCOUNT)
        print("\nAudit:", problems or "every hash, signature, transition and live role checks out")
    return 1 if problems else 0
