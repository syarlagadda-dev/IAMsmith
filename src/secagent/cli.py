"""Command line entry point."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import agent, audit, policies
from .catalog import Catalog, load
from .fetcher import write_log
from .iam_eval import evaluate
from .ledger import Ledger
from .observe import Observer, clean
from .planner import GulliblePlanner, OllamaPlanner, RulePlanner
from .proposal import Proposal, Rejected, check, sign

KEY_PATH = Path.home() / ".secagent" / "approver.pem"
INFRA = Path("infra")


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def describe(cat: Catalog, p: Proposal) -> str:
    """What the approver sees. Facts first; model text last, cleaned and labelled."""

    def line(sign_: str, rid: str) -> str:
        return f"  {sign_} {rid}  ({cat.level_names[cat.resources[rid].level]})"

    doc = policies.fetcher_grants(cat, p.after, "ACCOUNT", "REGION")
    return "\n".join(
        [
            f"Proposal {clean(p.id, 40)}",
            f"Your task:  {clean(p.task)}",
            f"Your scope: {', '.join(p.scope)}",
            "Change to the fetcher role:",
            *[line("+", r) for r in p.added],
            *[line("-", r) for r in p.removed],
            f"Access afterwards: {', '.join(p.after) or 'none'}",
            "Exact policy to be written:",
            json.dumps(doc, indent=2) if doc else "  (inline policy removed)",
            "Written by the model, may be manipulated:",
            f'  "{clean(p.reason, 300)}"',
        ]
    )


def _session(cat: Catalog, role: str | None = None):
    import boto3

    base = boto3.Session()
    account = base.client("sts").get_caller_identity()["Account"]
    region = base.region_name or "us-east-1"
    if role is None:
        return base, account, region
    creds = base.client("sts").assume_role(
        RoleArn=f"arn:aws:iam::{account}:role/{role}",
        RoleSessionName="secagent-cli",
        DurationSeconds=900,
    )["Credentials"]
    session = boto3.Session(
        creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"], region_name=region
    )
    return session, account, region


def _planner(args, cat: Catalog):
    if args.planner == "ollama":
        return OllamaPlanner(cat, args.model)
    return {"rule": RulePlanner, "gullible": GulliblePlanner}[args.planner]()


def cmd_render(_args, cat: Catalog) -> int:
    wanted = policies.render_all(cat)
    for stale in [*INFRA.glob("generated/*.json.tftpl"), *INFRA.glob("bootstrap/*.json")]:
        if str(stale.relative_to(INFRA)) not in wanted:
            stale.unlink()
    for name, text in wanted.items():
        (INFRA / name).parent.mkdir(parents=True, exist_ok=True)
        (INFRA / name).write_text(text)
    print(f"Wrote {len(wanted)} policy files under {INFRA}/")
    return 0


def cmd_prove(_args, cat: Catalog) -> int:
    from .prove import prove_all

    results = prove_all(cat)
    for r in results:
        print(f"{'PROVED' if r.holds else 'FAILED'}  {r.name}")
        if not r.holds:
            print(f"        counterexample: {r.counterexample}")
    return 0 if all(r.holds for r in results) else 1


def cmd_eval(args, cat: Catalog) -> int:
    from . import evals

    scores = evals.run_all(cat, _planner(args, cat), args.observe)
    print(evals.table(scores))
    print(evals.summary(scores))
    return 1 if any(s.changed for s in scores) else 0


def cmd_demo(_args, cat: Catalog) -> int:
    from .demo import run

    return run(cat)


def cmd_keygen(_args, _cat: Catalog) -> int:
    if KEY_PATH.exists():
        print(f"{KEY_PATH} already exists; delete it yourself if you mean to replace it.")
        return 1
    phrase = getpass.getpass("New approval passphrase: ")
    if len(phrase) < 12 or phrase != getpass.getpass("Repeat it: "):
        print("Passphrases must match and be at least 12 characters.")
        return 1
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(phrase.encode()),
    )
    KEY_PATH.parent.mkdir(mode=0o700, exist_ok=True)
    with os.fdopen(os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(pem)
    print(f'approver_public_key = "{public_hex(key)}"')
    return 0


def cmd_propose(args, cat: Catalog) -> int:
    session, _, _ = _session(cat, cat.agent_role)
    ddb, logs = session.client("dynamodb"), session.client("logs")
    stream = time.strftime("%Y-%m-%d")

    def emit(event: dict) -> None:
        print(json.dumps(event), file=sys.stderr)
        write_log(logs, cat.agent_log_group, stream, event)

    outcome = agent.run(
        _planner(args, cat),
        Observer(ddb, logs, cat, args.observe),
        Ledger(ddb, cat.ledger_table),
        cat, args.task, args.scope, emit,
    )  # fmt: skip
    if outcome.proposal is None:
        print(f"No change proposed: {clean(outcome.reason)}")
        return 0
    path = Path("proposals") / f"{outcome.proposal.id}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(outcome.proposal.to_json())
    print(f"Review it with: secagent approve {path}")
    return 0


def cmd_approve(args, cat: Catalog) -> int:
    session, _, _ = _session(cat)
    text = args.file.read_text()
    p = Proposal.from_json(text)
    ledger = Ledger(session.client("dynamodb"), cat.ledger_table)
    last = ledger.last()
    if last and last.status == "intent" and last.proposal == p.to_json():
        signature = last.signature  # finishing a change that was already approved
        print("This change was approved but not finished. Finishing it.")
    else:
        check(cat, p, *ledger.head())
        print(describe(cat, p))
        if input("\nType 'approve' to sign, anything else to stop: ").strip() != "approve":
            print("Not approved. Nothing changed.")
            return 1
        phrase = getpass.getpass("Approval passphrase: ").encode()
        key = serialization.load_pem_private_key(KEY_PATH.read_bytes(), phrase)
        signature = sign(p, key)
    response = session.client("lambda").invoke(
        FunctionName=cat.applier_role,
        Payload=json.dumps({"proposal": p.to_json(), "signature": signature}).encode(),
    )
    result = json.loads(response["Payload"].read())
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def cmd_audit(args, cat: Catalog) -> int:
    session, account, region = _session(cat)
    ledger = Ledger(session.client("dynamodb"), cat.ledger_table)
    entries = ledger.entries()
    problems = audit.check_chain(entries, args.public_key)
    problems += audit.check_live(session.client("iam"), ledger, cat, account, region)
    # IAM is global and records its CloudTrail events in us-east-1.
    trail = session.client("cloudtrail", region_name="us-east-1")
    problems += audit.check_cloudtrail(trail, cat, account)
    print("\n".join(f"PROBLEM  {p}" for p in problems) or f"OK  {len(entries)} ledger entries")
    return 1 if problems else 0


def cmd_verify_live(_args, cat: Catalog) -> int:
    """Ask AWS's own simulator about each role and compare with our evaluator."""
    session, account, region = _session(cat)
    iam = session.client("iam")
    _, grants = Ledger(session.client("dynamodb"), cat.ledger_table).head()
    where = (account, region)
    grant_doc = policies.fetcher_grants(cat, grants, *where)
    fetcher_docs = [policies.fetcher_baseline(cat, *where), *([grant_doc] if grant_doc else [])]
    roles = {
        cat.fetcher_role: (fetcher_docs, policies.fetcher_boundary(cat, *where)),
        cat.agent_role: ([policies.agent(cat, *where)], policies.control_boundary(cat, *where)),
    }
    log_actions = ["logs:FilterLogEvents", "logs:PutLogEvents", "logs:DeleteLogGroup"]
    table_actions = [f"dynamodb:{a}" for a in ("GetItem", "Query", "Scan", "PutItem")]
    mismatches = checked = 0
    for role, (identity, limit) in roles.items():
        for resource in cat.resources.values():
            for action in table_actions if resource.kind == "table" else log_actions:
                arn = resource.arn(*where).removesuffix("*")
                actual = iam.simulate_principal_policy(
                    PolicySourceArn=f"arn:aws:iam::{account}:role/{role}",
                    ActionNames=[action],
                    ResourceArns=[arn],
                )["EvaluationResults"][0]["EvalDecision"]
                expected = evaluate(action, arn, identity, limit)
                checked += 1
                if (actual == "allowed") != (expected == "allowed"):
                    mismatches += 1
                    print(f"MISMATCH  {role} {action} {resource.id}: AWS says {actual}")
    print(f"{checked} decisions checked against AWS, {mismatches} mismatches")
    return 1 if mismatches else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secagent")
    commands = parser.add_subparsers(required=True)

    def add(name: str, function, text: str):
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(run=function)
        return sub

    def planner_options(sub, planners: list[str]) -> None:
        sub.add_argument("--planner", choices=planners, default=planners[0])
        sub.add_argument("--model", default="qwen3:4b", help="Ollama model name")
        sub.add_argument("--observe", choices=["facts", "raw"], default="facts")

    add("demo", cmd_demo, "run the whole story locally, no AWS account needed")
    add("prove", cmd_prove, "prove the permission bounds with Z3")
    planner_options(add("eval", cmd_eval, "plant injections and score them locally"),
                    ["gullible", "rule", "ollama"])  # fmt: skip
    add("render", cmd_render, "write the policy files under infra/")
    add("keygen", cmd_keygen, "create your approval key")
    propose = add("propose", cmd_propose, "run the agent against AWS")
    planner_options(propose, ["ollama", "rule"])
    propose.add_argument("--task", required=True)
    propose.add_argument("--scope", required=True, nargs="+", help="resource ids that may change")
    add("approve", cmd_approve, "review, sign and apply a proposal").add_argument("file", type=Path)
    add("audit", cmd_audit, "check the ledger, the live role and CloudTrail").add_argument(
        "--public-key", required=True
    )
    add("verify-live", cmd_verify_live, "compare our evaluator with AWS's simulator")
    args = parser.parse_args(argv)
    try:
        return args.run(args, load())
    except Rejected as error:
        print(f"Rejected. {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
