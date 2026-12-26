"""The proofs, and proof that the proofs can fail."""

import copy
import json
from itertools import product
from pathlib import Path

import pytest
import z3

from secagent import catalog, policies, prove
from secagent.iam_eval import evaluate

RAW = json.loads(catalog.DEFAULT_PATH.read_text())
OVERRIDE = f"arn:aws:lambda:{prove.REGION}:{prove.ACCOUNT}:function:secagent-override"
LEVELS = list(RAW["levels"])


def arns(cat):
    return policies.Arns(cat, prove.ACCOUNT, prove.REGION)


@pytest.mark.parametrize("first,agent", list(product(LEVELS, repeat=2)))
def test_bounds_hold_for_other_clearances(first, agent):
    readers = {**RAW["readers"], "client-reader": first}
    limits = {**RAW["agent"], "manages_up_to": agent, "samples_rows_up_to": agent}
    results = prove.prove_all(catalog.parse({**RAW, "readers": readers, "agent": limits}))
    assert [r for r in results if not r.holds] == []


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
        ("agent", on("CallApplier", Resource="*")),
        ("agent", lambda s: (s.pop(), allow("bedrock:InvokeModel")(s))),
        ("applier", on("GrantClientReader", Condition=None)),
        ("applier", on("Revoke", Action=["iam:*RolePolicy"])),
        ("applier", allow("iam:DeleteRolePermissionsBoundary")),
        ("secagent-control-boundary", allow("dynamodb:Scan")),
        ("secagent-control-boundary", allow("bedrock:*")),
        ("secagent-reset-boundary", on("PlantDevReader", Condition=None)),
        ("reset", on("RestoreRows", Action="dynamodb:*")),
        ("secagent-reader-boundary", on("DenyElsewhere", Effect="Allow")),
        ("secagent-reader-boundary", on("ReadTables", Action="dynamodb:*")),
        ("secagent-read-client-table", allow("dynamodb:GetItem")),
        ("secagent-client-reader-baseline", allow("logs:PutLogEvents")),
        ("secagent-plan", allow("s3:PutObject")),
        ("secagent-deploy", allow("dynamodb:Scan")),
        ("secagent-deploy", allow("iam:CreatePolicyVersion")),
        ("secagent-deploy", allow("iam:DeleteRolePermissionsBoundary")),
        ("secagent-deploy", on("AttachBaselines", Condition=None)),
        ("secagent-deploy", on("CreateControl", Condition=None)),
        ("secagent-deploy-page", on("CreateReset", Condition=None)),
        ("secagent-deploy", allow("lambda:InvokeFunction")),
        ("secagent-deploy-page", on("OpenWeb", Resource="*")),
        ("secagent-deploy-page", allow("ssm:*")),
        ("secagent-web-boundary", allow("dynamodb:GetItem")),
        ("web", on("RunReaders", Resource="*")),
        ("override", on("GrantAnyTable", Condition=None)),
        ("secagent-override-boundary", allow("iam:DetachRolePolicy")),
        ("secagent-control-boundary", on("CallApplier5", Resource=OVERRIDE)),
        ("secagent-deploy-page", on("CreateOverride", Condition=None)),
        ("web", on("TalkToAgent", Action="bedrock-agentcore:*")),
        ("secagent-deploy-page", on("MaintainAgent", Action="bedrock-agentcore:*")),
        ("secagent-deploy", on("CreateReaders", Condition=None)),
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
    roles = [([policies.applier(a)], None), ([policies.read_table(a, "dev-table")],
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
