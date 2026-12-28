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


def context(key: str) -> z3.SeqRef:
    """A request's value for a condition key. Unknown, so proofs hold whatever it is."""
    return z3.String(key)


def _condition(operator: str, key: str, values) -> z3.BoolRef:
    if operator not in ("StringEquals", "ArnEquals"):
        raise ValueError(f"unsupported condition operator {operator}")
    return _is(context(key), *as_list(values))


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
        parts += [_condition(operator, key, values) for key, values in tests.items()]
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


def _roles(cat: Catalog, *names: str) -> z3.BoolRef:
    return _is(RESOURCE, *(f"arn:aws:iam::{ACCOUNT}:role/{cat.prefix}-{n}" for n in names))


def _policy(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:policy/{name}"


def _tables(cat: Catalog, *names: str) -> z3.BoolRef:
    base = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{cat.prefix}-"
    return _is(RESOURCE, *(base + n for n in names))


def _logs(*groups: str) -> z3.BoolRef:
    base = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:"
    return z3.Or([z3.PrefixOf(z3.StringVal(f"{base}{g}:"), RESOURCE) for g in groups])


def _reads(cat: Catalog, *tables: str) -> z3.BoolRef:
    return z3.And(_is(ACTION, "dynamodb:getitem", "dynamodb:query"), _tables(cat, *tables))


def _writes_log(*groups: str) -> z3.BoolRef:
    return z3.And(_is(ACTION, "logs:createlogstream", "logs:putlogevents"), _logs(*groups))


def _subsets(items: list[str]) -> Iterator[tuple[str, ...]]:
    for size in range(len(items) + 1):
        yield from combinations(items, size)


def prove_all(cat: Catalog, replace: dict[str, dict] | None = None) -> list[Result]:
    """Check every invariant. Tests pass a weakened policy in `replace` to show a proof can fail."""
    a = policies.Arns(cat, ACCOUNT, REGION)
    docs = {
        **policies.managed(a),
        **{name: policy(a) for name, policy in policies.INLINE.items()},
        **(replace or {}),
    }
    tables, readers = list(cat.tables), list(cat.readers)
    reader_logs = {r: f"/aws/lambda/{cat.prefix}-{r}" for r in readers}
    boundary = docs[f"{cat.prefix}-reader-boundary"]
    policy_arn, role_boundary = context("iam:PolicyARN"), context("iam:PermissionsBoundary")
    web_boundary = _policy(f"{cat.prefix}-web-boundary")
    override_boundary = _policy(f"{cat.prefix}-override-boundary")
    reset_boundary = _policy(f"{cat.prefix}-reset-boundary")
    reader_boundary = _policy(f"{cat.prefix}-reader-boundary")
    control_boundary = _policy(f"{cat.prefix}-control-boundary")

    results = [
        never(
            "Lambdas: no policy, however hostile, reaches past reading the three tables "
            "and writing Lambda logs",
            z3.And(
                effective([ANY_POLICY], boundary),
                z3.Not(z3.Or(_reads(cat, *tables), _writes_log(*reader_logs.values()))),
            ),
        )
    ]
    failures, count = [], 0
    for reader in readers:
        for attached in _subsets(tables):
            count += 1
            identity = [docs[f"{cat.prefix}-{reader}-baseline"]]
            identity += [docs[f"{cat.prefix}-read-{t}"] for t in attached]
            exact = z3.Or(_reads(cat, *attached), _writes_log(reader_logs[reader]))
            check = never(reader, effective(identity, boundary) != exact)
            if not check.holds:
                failures.append(f"{reader} with {attached}: {check.counterexample}")
    results.append(
        Result(
            f"Lambdas: in all {count} combinations, each reads exactly the tables attached to it "
            "and writes only its own log",
            not failures,
            "; ".join(failures[:3]),
        )
    )

    sees_access = z3.And(_is(ACTION, "iam:listattachedrolepolicies"), _roles(cat, *readers))
    sampled = [t for t, level in cat.tables.items() if level <= cat.agent_rows]
    managed = [reader_logs[r] for r, level in cat.readers.items() if level <= cat.agent_clearance]
    model = f"arn:aws:bedrock:{REGION}::foundation-model/{cat.agent_model}"
    own_log = f"/{cat.prefix}/agent"
    table_logs = {t: f"/{cat.prefix}/{t}" for t in cat.tables}
    logged = [table_logs[t] for t, level in cat.tables.items() if level <= cat.agent_clearance]

    def functions(*names: str) -> z3.BoolRef:
        base = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{cat.prefix}-"
        return _is(RESOURCE, *(base + n for n in names))

    agent_spec = z3.Or(
        z3.And(_is(ACTION, "bedrock:invokemodel"), _is(RESOURCE, model)),
        z3.And(_is(ACTION, "dynamodb:scan"), _tables(cat, *sampled)),
        z3.And(_is(ACTION, "logs:filterlogevents"), _logs(*managed, *logged, own_log)),
        z3.And(_is(ACTION, "dynamodb:query"), _tables(cat, "ledger")),
        sees_access,
        z3.And(_is(ACTION, "lambda:invokefunction"), functions("applier")),
        _writes_log(own_log),
        z3.And(
            _is(ACTION, "logs:createlogstream", "logs:putlogevents", "logs:describelogstreams"),
            z3.PrefixOf(
                z3.StringVal(
                    f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:"
                    f"/aws/bedrock-agentcore/runtimes/{cat.prefix}_agent-"
                ),
                RESOURCE,
            ),
        ),
    )
    results.append(
        never(
            "Agent: can only look, within its clearance, ask its one model, call the applier and "
            "write its own logs",
            z3.And(effective([docs["agent"]]), z3.Not(agent_spec)),
        )
    )

    def cleared_policies(reader: str) -> list[str]:
        limit = min(cat.readers[reader], cat.agent_clearance)
        return [_policy(f"{cat.prefix}-read-{t}") for t, lv in cat.tables.items() if lv <= limit]

    read_policies = [_policy(f"{cat.prefix}-read-{t}") for t in tables]
    attach, detach = "iam:attachrolepolicy", "iam:detachrolepolicy"
    within_clearance = z3.Or(
        [
            z3.And(_roles(cat, r), _is(policy_arn, *cleared_policies(r)))
            for r in readers
            if cleared_policies(r)
        ]
    )
    checks_approval = z3.And(_is(ACTION, "dynamodb:getitem"), _tables(cat, "approvals"))
    applier_spec = z3.Or(
        z3.And(_is(ACTION, attach), within_clearance, role_boundary == reader_boundary),
        z3.And(
            _is(ACTION, detach),
            _roles(cat, *readers),
            _is(policy_arn, *read_policies),
            role_boundary == reader_boundary,
        ),
        sees_access,
        checks_approval,
        z3.And(_is(ACTION, "dynamodb:putitem", "dynamodb:query"), _tables(cat, "ledger")),
        _writes_log(f"/aws/lambda/{cat.prefix}-applier"),
    )

    web_spec = z3.Or(
        z3.And(
            _is(ACTION, "iam:listattachedrolepolicies", "iam:listrolepolicies", "iam:getrole"),
            _roles(cat, *readers),
        ),
        z3.And(
            _is(ACTION, "logs:filterlogevents"),
            _logs(*reader_logs.values(), *table_logs.values(), own_log),
        ),
        z3.And(_is(ACTION, "dynamodb:query"), _tables(cat, "ledger")),
        z3.And(_is(ACTION, "dynamodb:putitem", "dynamodb:query"), _tables(cat, "approvals")),
        z3.And(_is(ACTION, "lambda:invokefunction"), functions(*readers, "override")),
        z3.And(
            _is(ACTION, "bedrock-agentcore:invokeagentruntime"),
            z3.PrefixOf(
                z3.StringVal(
                    f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{cat.prefix}_agent-"
                ),
                RESOURCE,
            ),
        ),
        _writes_log(f"/aws/lambda/{cat.prefix}-web"),
    )
    hostile_web = effective([ANY_POLICY], docs[f"{cat.prefix}-web-boundary"])
    starts = [
        z3.And(_roles(cat, r), _is(policy_arn, *(_policy(f"{cat.prefix}-read-{t}") for t in first)))
        for r in readers
        if (first := [t for t in tables if f"{r}/{t}" in cat.start])
    ]
    reset_spec = z3.Or(
        z3.And(_is(ACTION, attach), z3.Or(starts), role_boundary == reader_boundary),
        z3.And(
            _is(ACTION, detach),
            _roles(cat, *readers),
            _is(policy_arn, *read_policies),
            role_boundary == reader_boundary,
        ),
        sees_access,
        z3.And(
            _is(ACTION, "dynamodb:scan", "dynamodb:putitem", "dynamodb:deleteitem"),
            _tables(cat, *tables),
        ),
        z3.And(_is(ACTION, "dynamodb:putitem", "dynamodb:query"), _tables(cat, "ledger")),
        _writes_log(f"/aws/lambda/{cat.prefix}-reset", *table_logs.values()),
    )
    override_spec = z3.Or(
        z3.And(
            _is(ACTION, attach),
            _roles(cat, *readers),
            _is(policy_arn, *read_policies),
            role_boundary == reader_boundary,
        ),
        sees_access,
        checks_approval,
        z3.And(_is(ACTION, "dynamodb:putitem", "dynamodb:query"), _tables(cat, "ledger")),
        _writes_log(f"/aws/lambda/{cat.prefix}-override"),
    )
    hostile_override = effective([ANY_POLICY], docs[f"{cat.prefix}-override-boundary"])
    hostile_reset = effective([ANY_POLICY], docs[f"{cat.prefix}-reset-boundary"])
    control = effective([ANY_POLICY], docs[f"{cat.prefix}-control-boundary"])
    results += [
        never(
            "Applier: AWS refuses to let it attach a table's policy to a Lambda below that "
            "table's level",
            z3.And(effective([docs["applier"]]), _is(ACTION, attach), z3.Not(within_clearance)),
        ),
        never(
            "Applier: beyond that it can only revoke, append to the ledger and write its own log",
            z3.And(effective([docs["applier"]]), z3.Not(applier_spec)),
        ),
        never(
            "Agent and applier: no policy, however hostile, can exceed what the two need",
            z3.And(control, z3.Not(z3.Or(agent_spec, applier_spec))),
        ),
        never(
            "Reset: no policy, however hostile, lets it grant anything but the starting access",
            z3.And(z3.Or(hostile_reset, effective([docs["reset"]])), z3.Not(reset_spec)),
        ),
        never(
            "Override: no policy, however hostile, lets it do more than give the three Lambdas "
            "read access to the three tables",
            z3.And(z3.Or(hostile_override, effective([docs["override"]])), z3.Not(override_spec)),
        ),
        never(
            "Web page server: no policy, however hostile, lets it change access itself, call the "
            "applier or read a table",
            z3.And(z3.Or(hostile_web, effective([docs["web"]])), z3.Not(web_spec)),
        ),
        never(
            "Approvals: no Lambda, nor the agent, applier, override or reset, can write one under "
            "any policy, however hostile",
            z3.And(
                z3.Or(effective([ANY_POLICY], boundary), control, hostile_override, hostile_reset),
                _tables(cat, "approvals"),
                z3.Not(_is(ACTION, "dynamodb:getitem")),
            ),
        ),
    ]

    # The deployment roles. Their limits must hold even if a hostile change is merged.
    plan = docs[f"{cat.prefix}-plan"]
    deployer = [plan, docs[f"{cat.prefix}-deploy"], docs[f"{cat.prefix}-deploy-page"]]
    read_only = z3.InRe(
        ACTION,
        z3.Concat(
            z3.Union(*[z3.Re(f"{s}:") for s in
                       ("iam", "dynamodb", "logs", "lambda", "budgets", "ssm", "s3",
                        "cloudfront", "resource-groups", "bedrock-agentcore",
                        "cognito-idp")]),
            z3.Union(*[z3.Re(verb) for verb in ("get", "list", "describe", "view")]),
            z3.Star(z3.AllChar(z3.ReSort(z3.StringSort()))),
        ),
    )  # fmt: skip
    contents = _is(
        ACTION, "dynamodb:getitem", "dynamodb:batchgetitem", "dynamodb:query", "dynamodb:scan",
        "dynamodb:putitem", "dynamodb:updateitem", "dynamodb:deleteitem", "logs:filterlogevents",
        "logs:getlogevents", "logs:startquery",
        "ssm:putparameter", "ssm:deleteparameter", "bedrock-agentcore:invokeagentruntime",
        "bedrock-agentcore:invokeagentruntimecommand",
    )  # fmt: skip
    own_boundary = z3.Or(
        z3.And(_roles(cat, *readers), role_boundary == reader_boundary),
        z3.And(_roles(cat, "agent", "applier"), role_boundary == control_boundary),
        z3.And(_roles(cat, "override"), role_boundary == override_boundary),
        z3.And(_roles(cat, "reset"), role_boundary == reset_boundary),
        z3.And(_roles(cat, "web"), role_boundary == web_boundary),
    )
    baselines = [_policy(f"{cat.prefix}-{r}-baseline") for r in readers]
    results += [
        never_any(
            "Deploy: can change IAM only on this project's roles, never a policy, a boundary "
            "or itself",
            deployer,
            z3.And(
                z3.PrefixOf(z3.StringVal("iam:"), ACTION),
                z3.Not(read_only),
                z3.Not(_roles(cat, *readers, "agent", "applier", "override", "reset", "web")),
            ),
        ),
        never_any(
            "Deploy: cannot itself give any Lambda access to a table",
            deployer,
            z3.Or(
                z3.And(_is(ACTION, attach), z3.Not(_is(policy_arn, *baselines))),
                z3.And(_is(ACTION, "iam:putrolepolicy"), _roles(cat, *readers)),
            ),
        ),
        never_any(
            "Deploy: cannot create or empower a role outside its boundary, or remove a boundary",
            deployer,
            z3.Or(
                z3.And(
                    _is(
                        ACTION,
                        "iam:createrole",
                        "iam:putrolepolicy",
                        attach,
                        "iam:putrolepermissionsboundary",
                    ),
                    z3.Not(own_boundary),
                ),
                _is(ACTION, "iam:deleterolepermissionsboundary"),
            ),
        ),
        never_any(
            "Deploy and plan: cannot read or write table rows, read logs, write an approval, "
            "talk to the agent, call any function but reset, or open any but the page's server",
            deployer,
            z3.Or(
                contents,
                z3.And(_is(ACTION, "lambda:invokefunction"), z3.Not(functions("reset"))),
                z3.And(
                    _is(ACTION, "lambda:addpermission", "lambda:createfunctionurlconfig"),
                    z3.Not(functions("web")),
                ),
            ),
        ),
        never_any(
            "Deploy and plan: cannot add a user to the page's sign-in, change one, or see who is "
            "there",
            deployer,
            z3.Or(
                z3.PrefixOf(z3.StringVal("cognito-idp:admin"), ACTION),
                _is(
                    ACTION,
                    "cognito-idp:listusers",
                    "cognito-idp:listusersingroup",
                    "cognito-idp:createuserimportjob",
                    "cognito-idp:startuserimportjob",
                    "cognito-idp:createidentityprovider",
                    "cognito-idp:updateidentityprovider",
                ),
            ),
        ),
        never_any("Plan: cannot change anything", [plan], z3.Not(read_only)),
    ]
    return results
