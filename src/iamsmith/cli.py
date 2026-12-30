"""Command line entry point. Day to day use is on the web page; this is for checks and scores."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import access, audit, policies, review
from .catalog import Catalog, load
from .iam_eval import evaluate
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
    from botocore.credentials import Credentials

    session, _, region = _session()
    # A copy, because a sign-in that is about to run out is read again from the environment, and by
    # then the simulated AWS has put its made-up keys there.
    mine = session.get_credentials().get_frozen_credentials()
    return BedrockModel(Credentials(*mine[:3]), region, cat.model)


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


def cmd_check_access(_args, cat: Catalog) -> int:
    """Used by the pipeline on the App's pull requests, before anything runs the Terraform code."""
    try:
        print(access.matrix(cat, access.read_file(cat, Path(cat.access_file).read_text())))
    except ValueError as error:
        print(f"::error::{error}")
        return 1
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
    print(report := evals.run(cat, model, args.model == "gullible", args.case))
    if args.model == "bedrock":
        print(model.usage())
    return 1 if "YES" in report else 0


def cmd_demo(_args, cat: Catalog) -> int:
    from .demo import run

    return run(cat)


def cmd_page(args, cat: Catalog) -> int:
    from .local import serve

    return serve(cat, _model(args, cat))


def cmd_audit(_args, cat: Catalog) -> int:
    session, account, _ = _session()
    # Run in a checkout of main, whose access file says how things should be.
    wanted = access.read_file(cat, Path(cat.access_file).read_text())
    clients = (session.client("iam"), session.client("dynamodb"))
    problems = audit.check_live(*clients, cat, account, wanted)
    # IAM is global and records its CloudTrail events in us-east-1.
    trail = session.client("cloudtrail", region_name="us-east-1")
    for change in audit.outside_changes(trail, cat, account):
        print(f"OUTSIDE  {change}")
    print("\n".join(f"PROBLEM  {p}" for p in problems) or "OK  AWS matches the repository")
    return 1 if problems else 0


def cmd_review(args, cat: Catalog) -> int:
    """Used by the pipeline: scripts/plan.sh."""
    plan = json.loads(args.plan.read_text())
    account = plan["prior_state"]["values"]["root_module"]["resources"]
    account = next(r["values"]["account_id"] for r in account if r["type"] == "aws_caller_identity")
    found = "nothing" if review.is_empty(plan) else review.fingerprint(plan, account)
    (args.plan.parent / "fingerprint.txt").write_text(found)
    (args.plan.parent / "review.md").write_text(review.describe(cat, plan, account))
    return 0


def cmd_verify_live(_args, cat: Catalog) -> int:
    """Ask AWS's own simulator about each role and compare with our evaluator."""
    session, account, region = _session()
    iam, a = session.client("iam"), policies.Arns(cat, account, region)
    documents = policies.managed(a)
    # Without the denies on the tables, which AWS's simulator only counts when they are passed in.
    granted = access.current(iam, session.client("dynamodb"), cat, account, {}).allow
    roles = {
        r: (
            [documents[cat.baseline_policy(r)]]
            + [documents[cat.read_policy(t)] for t in cat.tables if f"{r}/{t}" in granted],
            documents[cat.reader_boundary],
        )
        for r in cat.readers
    }
    limits = {
        "agent": cat.agent_boundary,
        "collector": cat.collector_boundary,
        "repo-finder": cat.finder_boundary,
        "reset": cat.reset_boundary,
        "web": cat.web_boundary,
    }
    for name, policy in policies.INLINE.items():
        roles[name] = ([policy(a)], documents[limits[name]])
    questions = (
        [
            (f"dynamodb:{verb}", a.table(t), {})
            for t in cat.tables
            for verb in ("GetItem", "Query", "Scan", "PutItem")
        ]
        + [
            (f"logs:{verb}", a.stream(t, r), {})
            for t in cat.tables
            for r in cat.readers
            for verb in ("FilterLogEvents", "PutLogEvents")
        ]
        + [
            (policies.ASK_MODEL, a.models("default"), {policies.WHICH_MODEL: model})
            for model in (cat.model, cat.model + "-other")
        ]
        + [
            ("lambda:InvokeFunction", a.function(name) + version, {})
            for name in ("collector", "reset", *cat.readers)
            for version in ("", ":$LATEST")
        ]
    )
    mismatches = 0
    for name, (identity, limit) in roles.items():
        for action, resource, given in questions:
            context = [
                {"ContextKeyName": k, "ContextKeyValues": [v], "ContextKeyType": "string"}
                for k, v in given.items()
            ]
            actual = iam.simulate_principal_policy(
                PolicySourceArn=a.role(name), ActionNames=[action], ResourceArns=[resource],
                ContextEntries=context,
            )["EvaluationResults"][0]["EvalDecision"]  # fmt: skip
            expected = evaluate(action, resource, identity, limit, given)
            if (actual == "allowed") != (expected == "allowed"):
                mismatches += 1
                print(f"MISMATCH  {name} {action} {resource}: AWS says {actual}")
    print(f"{len(roles) * len(questions)} decisions checked, {mismatches} mismatches")
    return 1 if mismatches else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="iamsmith")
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
    score.add_argument("--case", type=int, help="run only this one, counting from 1")
    add("render", cmd_render, "write the policy files under infra/")
    add("check-access", cmd_check_access, "check that infra/access.tf has only blocks in our style")
    model_option(add("page", cmd_page, "try the web page here, against a simulated AWS account"),
                 ["rule", "ollama", "bedrock"])  # fmt: skip
    add("audit", cmd_audit, "compare AWS with the repository, and look for changes by hand")
    add("review", cmd_review, "summarize a Terraform plan and take its fingerprint").add_argument(
        "plan", type=Path
    )
    add("verify-live", cmd_verify_live, "compare our evaluator with AWS's simulator")
    args = parser.parse_args(argv)
    try:
        return args.run(args, load())
    except RuntimeError as error:
        print(f"Stopped. {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
