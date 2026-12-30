"""The proofs, and proof that the proofs can fail."""

import copy
import json
from itertools import product
from pathlib import Path

import pytest
import z3

from iamsmith import access, catalog, policies, prove
from iamsmith.iam_eval import evaluate

RAW = json.loads(catalog.DEFAULT_PATH.read_text())


def arns(cat):
    return policies.Arns(cat, prove.ACCOUNT, prove.REGION)


def test_bounds_hold_for_other_tables_and_lambdas():
    other = {
        "tables": [*RAW["tables"], "audit-table"],
        "readers": [*RAW["readers"][:2], "night-job"],
    }
    results = prove.prove_all(catalog.parse({**RAW, **other}))
    assert [r for r in results if not r.holds] == []


def test_a_deny_that_misses_shows(cat):
    a = arns(cat)
    deny = access.deny_policy(cat, a.account, a.region, "dev-table", ["dev-reader"])["Statement"]
    deny = [{k: v for k, v in s.items() if k != "Principal"} | {"Action": "dynamodb:GetItem"}
            for s in deny]  # fmt: skip
    failed = [r for r in prove.prove_all(cat, {"deny": deny}) if not r.holds]
    assert [r.name[:7] for r in failed] == ["Tables:"]


def allow(action, resource="*"):
    return lambda s: s.append({"Effect": "Allow", "Action": action, "Resource": resource})


def on(sid, **changes):
    """Edit the statement called `sid`; a None value removes that part."""

    def edit(statements):
        found = next(s for s in statements if s["Sid"] == sid)
        for key, value in changes.items():
            found.pop(key, None) if value is None else found.update({key: value})

    return edit


@pytest.mark.parametrize(
    "name,edit",
    [
        ("agent", lambda s: (s.pop(), allow("iam:AttachRolePolicy")(s))),
        ("agent", allow("ssm:GetParameter")),
        ("iamsmith-agent-boundary", allow("lambda:InvokeFunction")),
        ("agent", on("Remember", Resource="*")),
        ("agent", allow("dynamodb:GetResourcePolicy")),
        ("iamsmith-collector-boundary", allow("iam:AttachRolePolicy")),
        ("collector", on("KeepNotes", Resource="*")),
        ("collector", on("SeeDenies", Action="dynamodb:*")),
        ("collector", on("SendAlerts", Resource="*")),
        ("collector", on("AskRepoFinder", Resource="*")),
        ("repo-finder", lambda s: (s.pop(), allow("s3:GetObject")(s))),
        ("iamsmith-repo-finder-boundary", on("DenyElsewhere", Effect="Allow")),
        ("iamsmith-deploy-page", on("CreateRepoFinder", Condition=None)),
        ("iamsmith-deploy-page", on("CreateCollector", Condition=None)),
        ("iamsmith-deploy-page", on("LetCloudFrontAndTheScheduleIn", Resource="*")),
        ("agent", lambda s: (s.pop(), allow("bedrock-mantle:CreateInference")(s))),
        ("agent", on("AskModel", Condition=None)),
        ("iamsmith-agent-boundary", allow("dynamodb:Scan")),
        ("iamsmith-agent-boundary", allow("bedrock:*")),
        ("iamsmith-agent-boundary", on("AskModel", Condition=None)),
        ("iamsmith-reset-boundary", allow("iam:AttachRolePolicy")),
        ("reset", on("RestoreRows", Action="dynamodb:*")),
        ("iamsmith-reader-boundary", on("DenyElsewhere", Effect="Allow")),
        ("iamsmith-reader-boundary", on("ReadTables", Action="dynamodb:*")),
        ("iamsmith-read-client-table", allow("dynamodb:GetItem")),
        ("iamsmith-client-reader-baseline", allow("logs:PutLogEvents")),
        ("iamsmith-plan", allow("s3:PutObject")),
        ("iamsmith-deploy", allow("dynamodb:Scan")),
        ("iamsmith-deploy", allow("iam:CreatePolicyVersion")),
        ("iamsmith-deploy", allow("iam:DeleteRolePermissionsBoundary")),
        ("iamsmith-deploy", on("GrantAccess", Condition=None)),
        ("iamsmith-deploy", on("CreateAgentRole", Condition=None)),
        ("iamsmith-deploy-page", on("CreateReset", Condition=None)),
        ("iamsmith-deploy", allow("lambda:InvokeFunction")),
        ("iamsmith-deploy-page", on("OpenWeb", Resource="*")),
        ("iamsmith-deploy-page", allow("ssm:*")),
        ("iamsmith-web-boundary", allow("dynamodb:GetItem")),
        ("web", on("RunFunctions", Resource="*")),
        ("web", on("ReadPage", Resource="*")),
        ("web", on("ReadGitHubKey", Resource="*")),
        ("web", on("DecryptGitHubKey", Condition=None)),
        ("iamsmith-plan", on("ReadSetup", Resource="*")),
        ("web", on("TalkToAgent", Action="bedrock-agentcore:*")),
        ("iamsmith-deploy-page", on("KeepAgent", Action="bedrock-agentcore:*")),
        ("iamsmith-deploy", on("CreateReaders", Condition=None)),
    ],
)
def test_a_weakened_policy_fails_with_a_counterexample(cat, name, edit):
    a = arns(cat)
    originals = {**policies.managed(a), **{n: f(a) for n, f in policies.INLINE.items()}}
    doc = copy.deepcopy(originals[name])
    edit(doc["Statement"])
    failed = [r for r in prove.prove_all(cat, {name: doc}) if not r.holds]
    assert failed and all(r.counterexample for r in failed)


def test_solver_and_evaluator_agree(cat):
    """Two independent readings of IAM semantics must give the same answers."""
    a = arns(cat)
    key = "iam:PolicyARN"
    roles = [([policies.deploy(a)], None), ([policies.read_table(a, "dev-table")],
             policies.reader_boundary(a))]  # fmt: skip
    actions = ["dynamodb:GetItem", "DYNAMODB:query", "dynamodb:Scan", "iam:AttachRolePolicy",
               "iam:DetachRolePolicy"]  # fmt: skip
    resources = [a.table(t) for t in cat.tables] + [a.role(r) for r in cat.readers] + ["*"]
    attached = [a.read_policy(t) for t in cat.tables]
    limit = {"iam:PermissionsBoundary": a.policy(cat.reader_boundary)}
    for (identity, boundary), action, arn, policy in product(roles, actions, resources, attached):
        solver = z3.Solver()
        solver.add(
            prove.effective(identity, boundary),
            prove.ACTION == action.lower(),
            prove.RESOURCE == arn,
            prove.context(key) == policy,
            prove.context("iam:PermissionsBoundary") == limit["iam:PermissionsBoundary"],
        )
        decision = evaluate(action, arn, identity, boundary, {key: policy, **limit})
        assert (solver.check() == z3.sat) == (decision == "allowed"), (action, arn, policy)


def test_evaluator_refuses_what_it_does_not_understand():
    odd = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                          "Condition": {"StringLike": {"a": "b"}}}]}  # fmt: skip
    with pytest.raises(ValueError):
        evaluate("a:b", "*", [odd])


def test_committed_policies_match_the_code(cat):
    infra = Path(__file__).parent.parent / "infra"
    found = [*infra.glob("generated/*"), *infra.glob("bootstrap/*.json")]
    assert {str(f.relative_to(infra)): f.read_text() for f in found} == policies.render_all(cat)


def test_tags_never_decide_access(cat):
    """Everything is tagged so it can be listed. If a policy trusted tags, tagging would grant."""
    for path, text in policies.render_all(cat).items():
        conditions = [s.get("Condition", {}) for s in json.loads(text)["Statement"]]
        assert not any("tag" in key.lower() for c in conditions for t in c.values() for key in t), (
            path
        )


def test_policies_fit_in_iam(cat):
    """AWS counts characters without whitespace: 6,144 for managed policies."""
    for path, text in policies.render_all(cat).items():
        text = text.replace("${account_id}", "1" * 12).replace("${region}", "ap-southeast-2")
        assert len(json.dumps(json.loads(text), separators=(",", ":"))) <= 6144, path
