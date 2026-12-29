"""The plan that gets applied has to be the one that was reviewed."""

import copy
import json
import re
from pathlib import Path

import pytest

from iamsmith import access, review
from iamsmith.sim import ACCOUNT

ROOT = Path(__file__).parent.parent


def resource(address, kind, actions, before, after, **more):
    change = {"actions": actions, "before": before, "after": after, **more}
    index = re.search(r'"(.+)"', address)
    return {"address": address, "type": kind, "mode": "managed", "change": change,
            "index": index and index[1], "name": re.split(r"[.\[]", address)[1]}  # fmt: skip


def attached(cat, reader, before, after):
    def arns(tables):
        names = [cat.baseline_policy(reader), *(cat.read_policy(t) for t in tables)]
        return {"policy_arns": [f"arn:aws:iam::{ACCOUNT}:policy/{n}" for n in names]}

    address = f"{review.ATTACHMENTS}.{access.label(reader)}"
    return resource(address, review.ATTACHMENTS, ["update"], arns(before), arns(after))


def denied(cat, table, before, after):
    def policy(readers):
        found = access.deny_policy(cat, ACCOUNT, "us-east-1", table, readers)
        return {"policy": json.dumps(found)} if readers else None

    action = "update" if before and after else "create" if after else "delete"
    address = f"{review.TABLE_POLICY}.{access.label(table)}"
    return resource(address, review.TABLE_POLICY, [action], policy(before), policy(after))


@pytest.fixture
def plan(cat):
    budget = resource("aws_budgets_budget.tripwire", "aws_budgets_budget", ["create"], None,
                      {"email": "a@example.com", "limit": "1"},
                      after_sensitive={"email": True}, after_unknown={"id": True})  # fmt: skip
    same = resource("aws_lambda_function.x", "aws_lambda_function", ["no-op"], {"a": 1}, {"a": 1})
    client = attached(cat, "client-reader", ["client-table", "admin-table"], ["client-table"])
    dev = attached(cat, "dev-reader", ["client-table"], ["client-table", "dev-table"])
    return {"resource_changes": [client, budget, same, dev]}


def mark(plan):
    return review.fingerprint(plan, ACCOUNT)


def test_the_same_changes_have_the_same_fingerprint_in_any_order(plan):
    other = copy.deepcopy(plan)
    other["resource_changes"].reverse()
    other["timestamp"] = "later"
    assert mark(other) == mark(plan)
    moved = json.loads(json.dumps(plan).replace(ACCOUNT, "999999999999"))
    assert review.fingerprint(moved, "999999999999") == mark(plan)


def test_any_other_change_shows(cat, plan):
    """Also on a Lambda that the pull request has nothing to do with."""
    by_hand = copy.deepcopy(plan)
    by_hand["resource_changes"].append(attached(cat, "admin-reader", ["dev-table"], []))
    wider = copy.deepcopy(plan)
    wider["resource_changes"][3] = attached(
        cat, "dev-reader", ["client-table"], ["client-table", "dev-table", "admin-table"]
    )
    started = copy.deepcopy(plan)
    started["resource_changes"][0] = attached(
        cat, "client-reader", ["client-table", "admin-table", "dev-table"], ["client-table"]
    )
    dropped = {"resource_changes": plan["resource_changes"][1:]}
    marks = [mark(p) for p in (plan, by_hand, wider, started, dropped)]
    assert len(set(marks)) == len(marks)


def test_values_that_vary_by_themselves_do_not_stop_a_deployment(plan):
    later = copy.deepcopy(plan)
    for side in ("before", "after"):
        later["resource_changes"][0]["change"][side]["etag"] = "new"
    assert mark(later) == mark(plan)


def test_the_summary_says_who_can_read_what_and_nothing_private(cat, plan):
    more = [
        attached(cat, "admin-reader", ["other"], ["dev-table"]),
        denied(cat, "client-table", [], ["admin-reader"]),
        denied(cat, "admin-table", ["client-reader", "dev-reader"], ["client-reader"]),
        denied(cat, "dev-table", ["client-reader"], []),
    ]
    open_ = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*"}]})
    more.append(denied(cat, "dev-table", ["client-reader"], ["dev-reader"]))
    more[-1]["change"]["after"]["policy"] = open_
    plan["resource_changes"] += more
    text = review.describe(cat, plan, ACCOUNT)
    for line in (
        "- client-reader is no longer allowed to read admin-table\n",
        "- dev-reader is allowed to read dev-table\n",
        "- admin-reader is no longer allowed to read iamsmith-read-other (attached by hand)\n",
        "- client-table now denies admin-reader\n",
        "- admin-table **no longer denies** dev-reader\n",
        "- dev-table **no longer denies** client-reader\n",
        "- dev-table now denies (something else, read the code)\n",
        f"Fingerprint of this plan: `{mark(plan)}`",
    ):
        assert line in text
    assert ACCOUNT not in text and "example.com" not in text


def test_an_empty_plan(cat, plan):
    empty = {"resource_changes": [plan["resource_changes"][2]]}
    assert review.is_empty(empty) and not review.is_empty(plan)
    assert "changes nothing" in review.describe(cat, empty, ACCOUNT)


def test_the_rule_on_main_asks_for_an_approval_and_the_checks():
    rule = json.loads((ROOT / "infra/main-rule.json").read_text())
    rules = {r["type"]: r.get("parameters") for r in rule["rules"]}
    merge = rules["pull_request"]
    assert merge["required_approving_review_count"] == 1
    assert merge["dismiss_stale_reviews_on_push"] and merge["require_last_push_approval"]
    checks = {c["context"] for c in rules["required_status_checks"]["required_status_checks"]}
    jobs = "".join(p.read_text() for p in (ROOT / ".github/workflows").glob("*.yml"))
    assert checks == {"scope", "check", "plan"} and all(f"\n  {c}:\n" in jobs for c in checks)
    # Only the repository's admin gets around it, and only by merging a pull request.
    assert rule["bypass_actors"] == [
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}
    ]
