"""Machine-checked bounds on every role, using the Z3 solver.

Testing samples requests. This asks Z3 whether *any* action string and *any* resource string
exist that a policy allows but the specification forbids. "unsat" means no such request exists
in the model. The specification below is written separately from the policy compiler on purpose.

The model covers IAM's Action/Resource matching with Allow, Deny, boundaries and conditions.
It does not cover trust policies, SCPs, or bugs in AWS itself.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import combinations

import z3

from . import policies
from .catalog import Catalog
from .iam_eval import as_list

ACCOUNT, REGION = "111122223333", "us-east-1"
ACTION, RESOURCE = z3.String("action"), z3.String("resource")
ANY_POLICY = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@dataclass(frozen=True)
class Result:
    name: str
    holds: bool
    counterexample: str = ""


def _glob(pattern: str) -> z3.ReRef:
    any_char = z3.AllChar(z3.ReSort(z3.StringSort()))
    parts, literal = [], ""
    for char in pattern + "\0":
        if char in "*?\0":
            if literal:
                parts.append(z3.Re(literal))
                literal = ""
            if char != "\0":
                parts.append(z3.Star(any_char) if char == "*" else any_char)
        else:
            literal += char
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def _matches(var: z3.SeqRef, patterns, fold: bool = False) -> z3.BoolRef:
    return z3.Or([z3.InRe(var, _glob(p.lower() if fold else p)) for p in as_list(patterns)])


def condition_var(operator: str, key: str, values) -> z3.BoolRef:
    """A condition is an unknown truth value; proofs must hold whichever way it goes."""
    return z3.Bool(f"{operator}|{key}|{','.join(as_list(values))}")


def _applies(statement: dict) -> z3.BoolRef:
    parts = []
    if "Action" in statement:
        parts.append(_matches(ACTION, statement["Action"], fold=True))
    else:
        parts.append(z3.Not(_matches(ACTION, statement["NotAction"], fold=True)))
    if "Resource" in statement:
        parts.append(_matches(RESOURCE, statement["Resource"]))
    else:
        parts.append(z3.Not(_matches(RESOURCE, statement["NotResource"])))
    for operator, tests in statement.get("Condition", {}).items():
        parts += [condition_var(operator, key, values) for key, values in tests.items()]
    return z3.And(parts)


def _effect(docs: list[dict], effect: str) -> z3.BoolRef:
    found = [_applies(s) for d in docs for s in d["Statement"] if s["Effect"] == effect]
    return z3.Or(found) if found else z3.BoolVal(False)


def effective(identity: list[dict], boundary: dict | None = None) -> z3.BoolRef:
    """Is (ACTION, RESOURCE) allowed?"""
    limits = [boundary] if boundary else []
    allowed = _effect(identity, "Allow")
    if boundary:
        allowed = z3.And(allowed, _effect(limits, "Allow"))
    return z3.And(allowed, z3.Not(_effect(identity + limits, "Deny")))


def never_any(name: str, docs: list[dict], claim: z3.BoolRef) -> Result:
    """`never` for everything `docs` allow, one Allow statement at a time.

    An allowed request matches at least one Allow, so checking each is equivalent and faster.
    """
    denied = _effect(docs, "Deny")
    for statement in (s for d in docs for s in d["Statement"] if s["Effect"] == "Allow"):
        result = never(name, z3.And(_applies(statement), z3.Not(denied), claim))
        if not result.holds:
            return result
    return Result(name, True)


def never(name: str, claim: z3.BoolRef) -> Result:
    """Holds if no request satisfies `claim`. An undecided solver counts as failure."""
    solver = z3.Solver()
    solver.set("timeout", 30_000)
    solver.add(claim)
    outcome = solver.check()
    if outcome == z3.unsat:
        return Result(name, True)
    if outcome == z3.sat:
        model = solver.model()
        return Result(
            name,
            False,
            f"{model.eval(ACTION, model_completion=True)} on "
            f"{model.eval(RESOURCE, model_completion=True)}",
        )
    return Result(name, False, f"solver returned {outcome}")


# --- Specification -------------------------------------------------------------------------


def _is(var: z3.SeqRef, *values: str) -> z3.BoolRef:
    return z3.Or([var == z3.StringVal(v) for v in values])


def _in_group(group: str) -> z3.BoolRef:
    prefix = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{group}:"
    return z3.PrefixOf(z3.StringVal(prefix), RESOURCE)


def _table(name: str) -> z3.BoolRef:
    return RESOURCE == z3.StringVal(f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{name}")


def _on(cat: Catalog, resource_id: str) -> z3.BoolRef:
    resource = cat.resources[resource_id]
    return _table(resource.name) if resource.kind == "table" else _in_group(resource.name)


def _reads(cat: Catalog, resource_id: str) -> z3.BoolRef:
    if resource_id.startswith("table:"):
        actions = _is(ACTION, "dynamodb:getitem", "dynamodb:query")
    else:
        actions = _is(ACTION, "logs:filterlogevents")
    return z3.And(actions, _on(cat, resource_id))


def _log_writes(groups: list[str]) -> z3.BoolRef:
    return z3.And(
        _is(ACTION, "logs:createlogstream", "logs:putlogevents"),
        z3.Or([_in_group(g) for g in groups]),
    )


def reachable_states(cat: Catalog) -> Iterator[tuple[str, ...]]:
    ids = cat.grantable
    for size in range(len(ids) + 1):
        yield from combinations(ids, size)


def prove_all(cat: Catalog, docs: dict[str, dict] | None = None) -> list[Result]:
    """Check every invariant. Tests pass broken `docs` to show a proof can fail."""
    where = (ACCOUNT, REGION)
    docs = {
        "boundary": policies.fetcher_boundary(cat, *where),
        "baseline": policies.fetcher_baseline(cat, *where),
        "agent": policies.agent(cat, *where),
        "applier": policies.applier(cat, *where),
        "control": policies.control_boundary(cat, *where),
        "plan": policies.plan(cat, *where),
        "deploy": policies.deploy(cat, *where),
        **(docs or {}),
    }
    levels = {rid: r.level for rid, r in cat.resources.items()}
    limit = min(cat.fetcher_clearance, cat.agent_clearance)
    below = [rid for rid, level in levels.items() if level <= limit]
    above = [rid for rid, level in levels.items() if level > limit]
    log_groups = [r.name for r in cat.resources.values() if r.kind == "logs"]
    fetcher_spec = z3.Or([_reads(cat, rid) for rid in below] + [_log_writes(log_groups)])

    results = [
        never(
            "Fetcher: no inline policy, however hostile, can exceed the clearance ceiling",
            z3.And(effective([ANY_POLICY], docs["boundary"]), z3.Not(fetcher_spec)),
        )
    ]
    if above:
        results.append(
            never(
                "Fetcher: resources above clearance are explicitly denied, "
                "so a resource policy cannot open them",
                z3.And(
                    z3.Or([_reads(cat, rid) for rid in above]),
                    z3.Not(_effect([docs["boundary"]], "Deny")),
                ),
            )
        )

    failures, count = [], 0
    for state in reachable_states(cat):
        count += 1
        grant_doc = policies.fetcher_grants(cat, state, *where)
        identity = [docs["baseline"], *([grant_doc] if grant_doc else [])]
        allowed = effective(identity, docs["boundary"])
        exact = z3.Or([_reads(cat, rid) for rid in state] + [_log_writes(log_groups)])
        check = never(f"state {state}", allowed != exact)
        if not check.holds:
            failures.append(f"{state or 'no grants'}: {check.counterexample}")
    results.append(
        Result(
            f"Fetcher: in all {count} approvable grant sets, access is exactly what was approved",
            not failures,
            "; ".join(failures[:3]),
        )
    )

    agent_allows = effective([docs["agent"]])
    readable = [r for r in cat.resources.values() if r.level <= cat.agent_clearance]
    agent_spec = z3.Or(
        z3.And(
            _is(ACTION, "dynamodb:scan"),
            z3.Or([_table(r.name) for r in readable if r.kind == "table"]),
        ),
        z3.And(
            _is(ACTION, "logs:filterlogevents"),
            z3.Or([_in_group(r.name) for r in readable if r.kind == "logs"]),
        ),
        z3.And(_is(ACTION, "dynamodb:query"), _table(f"{cat.prefix}-ledger")),
        _log_writes([f"/{cat.prefix}/agent"]),
    )
    results += [
        never(
            "Agent: can only read within its clearance, read the ledger and write its own log",
            z3.And(agent_allows, z3.Not(agent_spec)),
        ),
        never(
            "Agent: has no IAM, STS or Lambda permission of any kind",
            z3.And(
                agent_allows,
                z3.Or([z3.PrefixOf(z3.StringVal(s), ACTION) for s in ("iam:", "sts:", "lambda:")]),
            ),
        ),
    ]

    applier_allows = effective([docs["applier"]])
    fetcher_arn = f"arn:aws:iam::{ACCOUNT}:role/{cat.prefix}-fetcher"
    boundary_arn = f"arn:aws:iam::{ACCOUNT}:policy/{cat.prefix}-fetcher-boundary"
    writes_policy = _is(ACTION, "iam:putrolepolicy", "iam:deleterolepolicy")
    applier_spec = z3.Or(
        z3.And(
            z3.Or(writes_policy, _is(ACTION, "iam:getrolepolicy")),
            RESOURCE == z3.StringVal(fetcher_arn),
        ),
        z3.And(_is(ACTION, "dynamodb:putitem", "dynamodb:query"), _table(f"{cat.prefix}-ledger")),
        _log_writes([f"/aws/lambda/{cat.prefix}-applier"]),
    )
    results += [
        never(
            "Applier: can only edit the fetcher role, append to the ledger and write its own log",
            z3.And(applier_allows, z3.Not(applier_spec)),
        ),
        never(
            "Applier: cannot edit the fetcher if its permissions boundary is missing",
            z3.And(
                applier_allows,
                writes_policy,
                z3.Not(condition_var("StringEquals", "iam:PermissionsBoundary", boundary_arn)),
            ),
        ),
    ]

    # The deployment roles. Their limits must hold even if a hostile change is merged.
    deployer = [docs["plan"], docs["deploy"]]  # the deploy role has both policies
    iam_arn = f"arn:aws:iam::{ACCOUNT}"
    roles = [f"{iam_arn}:role/{cat.prefix}-{r}" for r in ("fetcher", "agent", "applier")]
    baseline = f"{iam_arn}:policy/{cat.prefix}-fetcher-baseline"
    control_arn = f"{iam_arn}:policy/{cat.prefix}-control-boundary"
    read_only = z3.InRe(
        ACTION,
        z3.Concat(
            z3.Union(*[z3.Re(f"{s}:") for s in
                       ("iam", "dynamodb", "logs", "lambda", "budgets", "ssm", "s3")]),
            z3.Union(*[z3.Re(verb) for verb in ("get", "list", "describe", "view")]),
            z3.Star(z3.AllChar(z3.ReSort(z3.StringSort()))),
        ),
    )  # fmt: skip
    contents = _is(
        ACTION, "dynamodb:getitem", "dynamodb:batchgetitem", "dynamodb:query", "dynamodb:scan",
        "dynamodb:putitem", "dynamodb:updateitem", "dynamodb:deleteitem", "logs:filterlogevents",
        "logs:getlogevents", "logs:startquery", "lambda:invokefunction",
    )  # fmt: skip
    grants_access = _is(
        ACTION, "iam:createrole", "iam:putrolepolicy", "iam:attachrolepolicy",
        "iam:putrolepermissionsboundary",
    )  # fmt: skip

    def under(arn: str) -> z3.BoolRef:
        return condition_var("StringEquals", "iam:PermissionsBoundary", arn)

    results += [
        never(
            "Agent and applier: no policy, however hostile, can exceed what the two need",
            z3.And(
                effective([ANY_POLICY], docs["control"]), z3.Not(z3.Or(agent_spec, applier_spec))
            ),
        ),
        never_any(
            "Deploy: can change IAM only on this project's three roles and one policy, "
            "never the boundaries or itself",
            deployer,
            z3.And(
                z3.PrefixOf(z3.StringVal("iam:"), ACTION),
                z3.Not(read_only),
                z3.Not(_is(RESOURCE, *roles, baseline)),
            ),
        ),
        never_any(
            "Deploy: cannot give a role access unless that role is under its own boundary",
            deployer,
            z3.And(
                grants_access,
                z3.Not(z3.And(_is(RESOURCE, roles[0]), under(boundary_arn))),
                z3.Not(z3.And(_is(RESOURCE, *roles[1:]), under(control_arn))),
            ),
        ),
        never_any(
            "Deploy: cannot remove a permissions boundary",
            deployer,
            _is(ACTION, "iam:deleterolepermissionsboundary"),
        ),
        never_any(
            "Deploy and plan: cannot read or write table rows, read logs or call functions",
            deployer,
            contents,
        ),
        never_any("Plan: cannot change anything", [docs["plan"]], z3.Not(read_only)),
    ]
    return results
