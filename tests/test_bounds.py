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
WHERE = (prove.ACCOUNT, prove.REGION)


def with_clearance(fetcher, agent):
    return catalog.parse({**RAW, "clearance": {"fetcher": fetcher, "agent": agent}})


@pytest.mark.parametrize("fetcher,agent", list(product(RAW["levels"], repeat=2)))
def test_bounds_hold_for_every_clearance_setting(fetcher, agent):
    results = prove.prove_all(with_clearance(fetcher, agent))
    assert [r for r in results if not r.holds] == []


def broken(cat, name, edit):
    doc = copy.deepcopy(getattr(policies, name)(cat, *WHERE))
    edit(doc["Statement"])
    key = {"fetcher_boundary": "boundary", "control_boundary": "control"}.get(name, name)
    return [r for r in prove.prove_all(cat, {key: doc}) if not r.holds]


def drop_denies(statements):
    statements[:] = [s for s in statements if s["Effect"] == "Allow"]


def allow(action, resource):
    return lambda s: s.append({"Effect": "Allow", "Action": action, "Resource": resource})


@pytest.mark.parametrize(
    "name,edit",
    [
        ("agent", lambda s: (s.pop(), allow("iam:PutRolePolicy", "*")(s))),
        ("agent", lambda s: s[-1].update(NotResource=["*"]) or allow("lambda:Invoke*", "*")(s)),
        ("applier", lambda s: s[0].pop("Condition")),
        ("applier", lambda s: s[0].update(Resource="arn:aws:iam::111122223333:role/secagent-*")),
        ("applier", allow("iam:DeleteRolePermissionsBoundary", "*")),
        ("fetcher_boundary", drop_denies),
        ("fetcher_boundary", lambda s: s[0].update(Action="dynamodb:*")),
        ("control_boundary", allow("dynamodb:Scan", "*")),
        ("plan", allow("s3:PutObject", "*")),
        ("deploy", allow("dynamodb:Scan", "*")),
        ("deploy", allow("iam:CreatePolicyVersion", "*")),
        ("deploy", allow("iam:DeleteRolePermissionsBoundary", "*")),
        ("deploy", lambda s: [x.pop("Condition") for x in s if x["Sid"] == "BuildControlRoles"]),
    ],
)  # fmt: skip
def test_a_weakened_policy_fails_with_a_counterexample(cat, name, edit):
    failed = broken(cat, name, edit)
    assert failed and all(r.counterexample for r in failed)


def test_solver_and_evaluator_agree(cat):
    """Two independent readings of IAM semantics must give the same answers."""
    boundary = policies.fetcher_boundary(cat, *WHERE)
    baseline = policies.fetcher_baseline(cat, *WHERE)
    grants = policies.fetcher_grants(cat, ["table:orders", "logs:products"], *WHERE)
    actions = ["dynamodb:GetItem", "DYNAMODB:query", "dynamodb:Scan", "logs:FilterLogEvents",
               "logs:PutLogEvents", "iam:PutRolePolicy"]  # fmt: skip
    arns = [r.arn(*WHERE).replace(":*", ":log-stream:x") for r in cat.resources.values()] + ["*"]
    formula = prove.effective([baseline, grants], boundary)
    for action, arn in product(actions, arns):
        solver = z3.Solver()
        solver.add(formula, prove.ACTION == action.lower(), prove.RESOURCE == arn)
        expected = evaluate(action, arn, [baseline, grants], boundary) == "allowed"
        assert (solver.check() == z3.sat) == expected, (action, arn)


def test_evaluator_refuses_what_it_does_not_understand():
    odd = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                          "Condition": {"StringLike": {"a": "b"}}}]}  # fmt: skip
    with pytest.raises(ValueError):
        evaluate("a:b", "*", [odd])


def test_committed_templates_match_the_compiler(cat):
    infra = Path(__file__).parent.parent / "infra"
    found = [*infra.glob("generated/*"), *infra.glob("bootstrap/*.json")]
    assert {str(f.relative_to(infra)): f.read_text() for f in found} == policies.render_all(cat)


def test_policies_fit_in_iam(cat):
    """AWS counts characters without whitespace: 6,144 for managed policies."""
    for path, text in policies.render_all(cat).items():
        text = text.replace("${account_id}", "1" * 12).replace("${region}", "ap-southeast-2")
        assert len(json.dumps(json.loads(text), separators=(",", ":"))) <= 6144, path
