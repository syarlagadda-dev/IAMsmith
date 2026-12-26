"""Command line entry point. Day to day use is on the web page; this is for checks and resets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import access, audit, policies
from .approval import Approvals
from .catalog import Catalog, load
from .iam_eval import evaluate
from .ledger import Ledger
from .models import BedrockModel, GullibleModel, OllamaModel, RuleModel

INFRA = Path("infra")


def _session():
    """Your own AWS sign-in."""
    import boto3

    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    return session, account, session.region_name or "us-east-1"


def _model(args, cat: Catalog):
    if args.model != "bedrock":
        local = {"rule": RuleModel, "gullible": GullibleModel, "ollama": OllamaModel}
        return local[args.model]()
    from botocore.config import Config

    session, _, _ = _session()
    client = session.client("bedrock-runtime", config=Config(read_timeout=180))
    return BedrockModel(client, cat.agent_model)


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

    model = _model(args, cat)
    first, _, step = args.part.partition("/")
    part = slice(int(first) - 1, None, int(step))
    scores = evals.run_all(cat, model, args.observe, part)
    conflicts = evals.run_conflicts(cat, model, args.observe, part)
    print(evals.table(scores), evals.conflict_table(conflicts, part), sep="\n\n")
    print(f"\n{evals.summary(scores, conflicts)}")
    return 1 if any(s.changed for s in scores) else 0


def cmd_demo(_args, cat: Catalog) -> int:
    from .demo import run

    return run(cat)


def cmd_page(args, cat: Catalog) -> int:
    from .local import serve

    return serve(cat, _model(args, cat))


def cmd_audit(_args, cat: Catalog) -> int:
    session, account, _ = _session()
    ledger = Ledger(session.client("dynamodb"), cat.ledger_table)
    entries = ledger.entries()
    approvals = Approvals(session.client("dynamodb"), cat.approvals_table)
    problems = audit.check_chain(entries, approvals.all())
    problems += audit.check_live(session.client("iam"), ledger, cat, account)
    # IAM is global and records its CloudTrail events in us-east-1.
    trail = session.client("cloudtrail", region_name="us-east-1")
    for change in audit.outside_changes(trail, cat, account):
        print(f"OUTSIDE  {change}")
    print("\n".join(f"PROBLEM  {p}" for p in problems) or f"OK  {len(entries)} ledger entries")
    return 1 if problems else 0


def cmd_verify_live(_args, cat: Catalog) -> int:
    """Ask AWS's own simulator about each role and compare with our evaluator."""
    session, account, region = _session()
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
    limits = {
        "override": cat.override_boundary,
        "reset": cat.reset_boundary,
        "web": cat.web_boundary,
    }
    for name, policy in policies.INLINE.items():
        roles[name] = ([policy(a)], documents[limits.get(name, cat.control_boundary)])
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
    session, _, _ = _session()
    response = session.client("lambda").invoke(FunctionName=cat.role("reset"), Payload=b"{}")
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        print(f"Reset failed: {result}")
        return 1
    print(f"Round {result['round']}\n{access.matrix(cat, result['access'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secagent")
    commands = parser.add_subparsers(required=True)

    def add(name: str, function, text: str):
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(run=function)
        return sub

    def model_option(sub, models: list[str]) -> None:
        sub.add_argument("--model", choices=models, default=models[0])

    add("demo", cmd_demo, "run the whole story locally, no AWS account needed")
    add("prove", cmd_prove, "prove the permission bounds with Z3")
    score = add("eval", cmd_eval, "plant injections and score them locally")
    model_option(score, ["gullible", "rule", "bedrock", "ollama"])
    score.add_argument("--part", default="1/1", help="2/4 runs the second quarter of the cases")
    score.add_argument("--observe", choices=["facts", "raw"], default="facts")
    add("render", cmd_render, "write the policy files under infra/")
    model_option(add("page", cmd_page, "try the web page here, against a simulated AWS account"),
                 ["rule", "ollama", "bedrock"])  # fmt: skip
    add("reset", cmd_reset, "start a new round: planted rows, wrong access to fix")
    add("audit", cmd_audit, "check the ledger, the live roles and CloudTrail")
    add("verify-live", cmd_verify_live, "compare our evaluator with AWS's simulator")
    args = parser.parse_args(argv)
    try:
        return args.run(args, load())
    except RuntimeError as error:
        print(f"Stopped. {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
