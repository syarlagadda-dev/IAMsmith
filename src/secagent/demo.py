"""The whole story in one run, on a simulated AWS account."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import access, agent, audit
from .catalog import Catalog
from .cli import describe, public_hex
from .planner import GulliblePlanner, RulePlanner
from .proposal import Rejected, build, sign
from .sim import ACCOUNT, World, write_log

TASK = "Check that every Lambda has exactly the access its clearance calls for."


def run(cat: Catalog) -> int:
    key = Ed25519PrivateKey.generate()
    public = public_hex(key)
    readers = list(cat.readers)

    def title(text: str) -> None:
        print(f"\n=== {text}")

    def show(event: dict) -> None:
        print("  agent:", json.dumps(event))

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

        title("3. A fully hijacked model reads that raw text and obeys it")
        agent.run(GulliblePlanner(), *world.agent_parts("raw"), TASK, readers, show)

        title("4. The normal agent sees only counts and proposes the real fixes")
        p = agent.run(RulePlanner(), *world.agent_parts(), TASK, readers, show).proposal

        title("5. What you are asked to approve")
        print(describe(cat, p))

        title("6. Without your signature nothing happens")
        try:
            world.apply(public, p.to_json(), sign(p, Ed25519PrivateKey.generate()))
        except Rejected as error:
            print("  forged signature ->", error)

        title("7. With it, exactly that change is made")
        signature = sign(p, key)
        print(" ", world.apply(public, p.to_json(), signature))
        print(access.matrix(cat, world.access()))
        try:
            world.apply(public, p.to_json(), signature)
        except Rejected as error:
            print("  using the approval twice ->", error)

        title("8. Even a signed request above clearance is refused")
        bad = "client-reader/admin-table"
        q = build(TASK, readers, world.ledger.last().seq, world.access(), [bad], [], "please")
        try:
            world.apply(public, q.to_json(), sign(q, key))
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
            world.apply(public, p.to_json(), signature)
        except Rejected as error:
            print("  approval from the last round ->", error)

        problems = audit.check_chain(world.ledger.entries(), public)
        problems += audit.check_live(world.iam, world.ledger, cat, ACCOUNT)
        print("\nAudit:", problems or "every hash, signature, transition and live role checks out")
    return 1 if problems else 0
