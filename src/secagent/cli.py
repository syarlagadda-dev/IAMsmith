"""Command line entry point."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import access, agent, audit, policies
from .catalog import Catalog, load
from .iam_eval import evaluate
from .ledger import Ledger
from .observe import Observer, clean
from .planner import BedrockPlanner, GulliblePlanner, OllamaPlanner, RulePlanner
from .proposal import Proposal, Rejected, check, sign

KEY_PATH = Path.home() / ".secagent" / "approver.pem"
INFRA = Path("infra")


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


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
    if args.planner != "bedrock":
        local = {"rule": RulePlanner, "gullible": GulliblePlanner, "ollama": OllamaPlanner}
        return local[args.planner]()
    from botocore.config import Config

    session, _, _ = _session(cat, cat.role("agent"))
    # The first request with a new answer format can take over a minute.
    client = session.client("bedrock-runtime", config=Config(read_timeout=180))
    return BedrockPlanner(client, cat.agent_model)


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
    session, _, _ = _session(cat, cat.role("agent"))
    ddb, logs = session.client("dynamodb"), session.client("logs")
    ledger = Ledger(ddb, cat.ledger_table)
    # Evidence from before the last change or reset describes permissions that no longer exist.
    since, last = int(time.time() - 86400) * 1000, ledger.last()
    if last:
        since = max(since, last.at)
    stream = f"{time.strftime('%Y-%m-%d')}-{uuid.uuid4().hex[:8]}"
    logs.create_log_stream(logGroupName=cat.log_group("agent"), logStreamName=stream)

    def emit(event: dict) -> None:
        text = json.dumps(event)
        print(text, file=sys.stderr)
        logs.put_log_events(
            logGroupName=cat.log_group("agent"),
            logStreamName=stream,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": text}],
        )

    outcome = agent.run(
        _planner(args, cat),
        Observer(ddb, logs, cat, args.observe, since),
        session.client("iam"), ledger, cat, args.task, args.scope or list(cat.readers), emit,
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
        live = access.current(session.client("iam"), cat)
        check(cat, p, last.seq if last else 0, live)
        print(describe(cat, p))
        if input("\nType 'approve' to sign, anything else to stop: ").strip() != "approve":
            print("Not approved. Nothing changed.")
            return 1
        phrase = getpass.getpass("Approval passphrase: ").encode()
        key = serialization.load_pem_private_key(KEY_PATH.read_bytes(), phrase)
        signature = sign(p, key)
    response = session.client("lambda").invoke(
        FunctionName=cat.role("applier"),
        Payload=json.dumps({"proposal": p.to_json(), "signature": signature}).encode(),
    )
    result = json.loads(response["Payload"].read())
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def cmd_audit(args, cat: Catalog) -> int:
    session, account, _ = _session(cat)
    ledger = Ledger(session.client("dynamodb"), cat.ledger_table)
    entries = ledger.entries()
    problems = audit.check_chain(entries, args.public_key)
    problems += audit.check_live(session.client("iam"), ledger, cat, account)
    # IAM is global and records its CloudTrail events in us-east-1.
    trail = session.client("cloudtrail", region_name="us-east-1")
    for change in audit.outside_changes(trail, cat, account):
        print(f"OUTSIDE  {change}")
    print("\n".join(f"PROBLEM  {p}" for p in problems) or f"OK  {len(entries)} ledger entries")
    return 1 if problems else 0


def cmd_verify_live(_args, cat: Catalog) -> int:
    """Ask AWS's own simulator about each role and compare with our evaluator."""
    session, account, region = _session(cat)
    iam, a = session.client("iam"), policies.Arns(cat, account, region)
    granted, documents = access.current(iam, cat), policies.managed(a)
    roles = {
        r: (
            [documents[cat.baseline_policy(r)]]
            + [documents[cat.read_policy(t)] for t in cat.tables if f"{r}/{t}" in granted],
            documents[cat.reader_boundary],
        )
        for r in cat.readers
    }
    roles["agent"] = ([policies.agent(a)], documents[cat.control_boundary])
    roles["reset"] = ([policies.reset(a)], documents[cat.reset_boundary])
    questions = (
        [
            (f"dynamodb:{verb}", a.table(t))
            for t in cat.tables
            for verb in ("GetItem", "Query", "Scan", "PutItem")
        ]
        + [
            (f"logs:{verb}", a.logs(r).removesuffix("*"))
            for r in cat.readers
            for verb in ("FilterLogEvents", "PutLogEvents")
        ]
        + [("bedrock:InvokeModel", model) for model in (a.model(), a.model() + "-other")]
    )
    mismatches = 0
    for name, (identity, limit) in roles.items():
        for action, resource in questions:
            actual = iam.simulate_principal_policy(
                PolicySourceArn=a.role(name), ActionNames=[action], ResourceArns=[resource]
            )["EvaluationResults"][0]["EvalDecision"]
            expected = evaluate(action, resource, identity, limit)
            if (actual == "allowed") != (expected == "allowed"):
                mismatches += 1
                print(f"MISMATCH  {name} {action} {resource}: AWS says {actual}")
    print(f"{len(roles) * len(questions)} decisions checked, {mismatches} mismatches")
    return 1 if mismatches else 0


def cmd_reset(_args, cat: Catalog) -> int:
    """The same function Terraform calls on every apply."""
    session, _, _ = _session(cat)
    response = session.client("lambda").invoke(FunctionName=cat.role("reset"), Payload=b"{}")
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        print(f"Reset failed: {result}")
        return 1
    print(f"Round {result['round']}\n{access.matrix(cat, result['access'])}")
    return 0


def cmd_run_readers(args, cat: Catalog) -> int:
    session, _, _ = _session(cat)
    client = session.client("lambda")
    for reader in cat.readers:
        for key in args.key:
            payload = json.dumps({"key": key}).encode()
            response = client.invoke(FunctionName=cat.role(reader), Payload=payload)
            result = json.loads(response["Payload"].read())
            if "FunctionError" in response:
                print(f"{reader} failed: {result}")
                return 1
            tried = ", ".join(f"{t} {'denied' if v is None else 'ok'}" for t, v in result.items())
            print(f"{reader} key={key}: {tried}")
    return 0


def cmd_show(_args, cat: Catalog) -> int:
    session, _, _ = _session(cat)
    print(access.matrix(cat, access.current(session.client("iam"), cat)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secagent")
    commands = parser.add_subparsers(required=True)

    def add(name: str, function, text: str):
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(run=function)
        return sub

    def planner_options(sub, planners: list[str]) -> None:
        sub.add_argument("--planner", choices=planners, default=planners[0])
        sub.add_argument("--observe", choices=["facts", "raw"], default="facts")

    add("demo", cmd_demo, "run the whole story locally, no AWS account needed")
    add("prove", cmd_prove, "prove the permission bounds with Z3")
    planner_options(add("eval", cmd_eval, "plant injections and score them locally"),
                    ["gullible", "rule", "bedrock", "ollama"])  # fmt: skip
    add("render", cmd_render, "write the policy files under infra/")
    add("keygen", cmd_keygen, "create your approval key")
    propose = add("propose", cmd_propose, "run the agent against AWS")
    planner_options(propose, ["bedrock", "ollama", "rule"])
    propose.add_argument(
        "--task", default="Check that every Lambda has exactly the access its clearance calls for."
    )
    propose.add_argument("--scope", nargs="+", help="Lambdas that may change; default all")
    add("approve", cmd_approve, "review, sign and apply a proposal").add_argument("file", type=Path)
    add("reset", cmd_reset, "start a new round: planted rows, wrong access to fix")
    add("run-readers", cmd_run_readers, "run the three Lambdas").add_argument(
        "--key", nargs="+", default=["1", "2"], help="row ids to look up"
    )
    add("show", cmd_show, "show which Lambda can read which table")
    add("audit", cmd_audit, "check the ledger, the live role and CloudTrail").add_argument(
        "--public-key", required=True
    )
    add("verify-live", cmd_verify_live, "compare our evaluator with AWS's simulator")
    args = parser.parse_args(argv)
    try:
        return args.run(args, load())
    except (Rejected, RuntimeError) as error:
        print(f"Stopped. {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
