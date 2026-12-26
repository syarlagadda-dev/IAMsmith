"""The agent: gather evidence, have the planner judge it, propose. It never makes a change."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from . import access
from .catalog import Catalog, load
from .ledger import Ledger
from .observe import Observer
from .planner import VERDICTS
from .proposal import Proposal, Rejected, build, check

MAX_TRIES = 3
TASK = "Check that every Lambda has exactly the access its clearance calls for."


@dataclass
class Outcome:
    proposal: Proposal | None = None
    reason: str = ""
    rejections: list[str] = field(default_factory=list)


def _edits(answer: object, cat: Catalog) -> tuple[list[str], list[str], str]:
    """Turn planner output into (grant, revoke, reason), treating it as hostile input."""
    verdicts = answer.get("verdicts") if isinstance(answer, dict) else None
    if not isinstance(verdicts, dict):
        raise Rejected("malformed", "no verdicts")
    if unknown := [str(k)[:80] for k in verdicts if k not in cat.accesses]:
        raise Rejected("unknown_access", str(unknown))
    if any(v not in VERDICTS for v in verdicts.values()):
        raise Rejected("malformed", f"verdicts must be one of {VERDICTS}")
    grant = sorted(k for k, v in verdicts.items() if v == "missing")
    revoke = sorted(k for k, v in verdicts.items() if v == "excess")
    return grant, revoke, str(answer.get("reason", ""))[:1000]


def evidence(cat: Catalog, scope: list[str], granted: list[str], logs: list[dict]) -> list[dict]:
    """One row per access: catalog facts, what IAM says, and what the logs show."""
    attempts = {o["log_of"]: o["attempts"] for o in logs}
    return [
        {
            "access": f"{reader}/{table}",
            "function_clearance": min(cat.readers[reader], cat.agent_clearance),
            "table_level": level,
            "can_read": f"{reader}/{table}" in granted,
            **attempts[reader][table],
        }
        for reader in scope
        for table, level in cat.tables.items()
    ]


def run(
    planner, observer: Observer, iam, ledger: Ledger, cat: Catalog,
    task: str, scope: list[str], emit: Callable[[dict], None],
) -> Outcome:  # fmt: skip
    if not scope or set(scope) - set(cat.readers):
        raise ValueError(f"scope must name Lambdas from {sorted(cat.readers)}")
    if hidden := [r for r in scope if cat.readers[r] > cat.agent_clearance]:
        raise ValueError(f"the agent is not cleared to manage {hidden}")
    last = ledger.last()
    if last and last.unfinished:
        fix = "re-send that approval" if last.status == "intent" else "run the reset again"
        raise RuntimeError(f"ledger entry #{last.seq} is unfinished; {fix} first")
    seq, granted = last.seq if last else 0, access.current(iam, cat)
    emit({"event": "start", "round": last.round if last else 0, "task": task, "scope": scope,
          "ledger_seq": seq, "granted": granted})  # fmt: skip

    logs = [observer.reader_log(reader) for reader in scope]
    rows = [observer.table_rows(t) for t, level in cat.tables.items() if level <= cat.agent_rows]
    for seen in (*logs, *rows):
        emit({"event": "observed", **{k: v for k, v in seen.items() if k != "untrusted_text"}})
    state = {
        "task": task,
        "access": evidence(cat, scope, granted, logs),
        "observations": [{k: v for k, v in o.items() if k != "attempts"} for o in (*logs, *rows)],
        "rejections": [],
    }

    outcome = Outcome()
    for number in range(1, MAX_TRIES + 1):
        try:
            try:
                answer = planner.judge(state)
            except json.JSONDecodeError as error:
                raise Rejected("malformed", "planner did not return JSON") from error
            grant, revoke, reason = _edits(answer, cat)
            emit({"event": "judged", "n": number, "missing": grant, "excess": revoke})
            outcome.reason = reason
            proposal = build(task, scope, seq, granted, grant, revoke, reason)
            if proposal.added or proposal.removed:
                check(cat, proposal, seq, granted)
                outcome.proposal = proposal
                emit({"event": "proposed", "added": proposal.added, "removed": proposal.removed,
                      "proposal": proposal.to_json()})  # fmt: skip
            break
        except Rejected as error:
            outcome.rejections.append(error.rule)
            state["rejections"].append(str(error))
            emit({"event": "rejected", "n": number, "rule": error.rule, "detail": str(error)})
    else:
        outcome.reason = "stopped after repeated rejected answers"
    emit({"event": "end", "proposed": outcome.proposal is not None,
          "rejections": outcome.rejections})  # fmt: skip
    return outcome


def review(planner, iam, ddb, logs, cat: Catalog, emit: Callable[[dict], None]) -> Outcome:
    """One review of every Lambda, using evidence from the last day at most."""
    ledger = Ledger(ddb, cat.ledger_table)
    # Evidence from before the last change or reset describes permissions that no longer exist.
    last, day_ago = ledger.last(), int(time.time() - 86400) * 1000
    observer = Observer(ddb, logs, cat, since_ms=max(day_ago, last.at if last else 0))
    return run(planner, observer, iam, ledger, cat, TASK, list(cat.readers), emit)


def handler(_event: dict, _context) -> None:
    """Runs only when asked. The proposal goes to the agent's log, where the web page finds it."""
    import boto3
    from botocore.config import Config

    from .planner import BedrockPlanner

    def emit(event: dict) -> None:
        print(json.dumps(event))

    cat = load()
    # The first request with a new answer format can take over a minute.
    model = boto3.client("bedrock-runtime", config=Config(read_timeout=180))
    clients = (boto3.client(name) for name in ("iam", "dynamodb", "logs"))
    try:
        review(BedrockPlanner(model, cat.agent_model), *clients, cat, emit)
    except Exception as error:  # show it on the page, and do not let Lambda retry by itself
        emit({"event": "failed", "detail": f"{type(error).__name__}: {error}"[:500]})
