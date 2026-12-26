"""The agent loop: observe, decide, propose. It ends with a proposal file, never a change."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field

from .catalog import Catalog
from .ledger import Ledger
from .observe import Observer
from .proposal import Proposal, Rejected, build, check

MAX_STEPS = 8
MAX_REJECTIONS = 2


@dataclass
class Outcome:
    proposal: Proposal | None = None
    reason: str = ""
    rejections: list[str] = field(default_factory=list)


def _parse(step: object, cat: Catalog) -> tuple[str, str, list[str], list[str], str]:
    """Treat planner output as hostile input."""
    if not isinstance(step, dict):
        raise Rejected("malformed", "step is not an object")
    action, target = step.get("action"), step.get("target", "")
    grant, revoke = step.get("grant", []), step.get("revoke", [])
    if action not in ("observe", "propose", "finish"):
        raise Rejected("malformed", "unknown action")
    for ids in (grant, revoke):
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise Rejected("malformed", "grant and revoke must be lists of ids")
    if action == "observe" and (not isinstance(target, str) or target not in cat.resources):
        raise Rejected("unknown_resource", "observe target is not in the catalog")
    return action, target, grant, revoke, str(step.get("reason", ""))[:1000]


def run(
    planner, observer: Observer, ledger: Ledger, cat: Catalog,
    task: str, scope: list[str], emit: Callable[[dict], None],
) -> Outcome:  # fmt: skip
    if not scope or set(scope) - set(cat.resources):
        raise ValueError(f"scope must name resources from {sorted(cat.resources)}")
    last = ledger.last()
    if last and last.status == "intent":
        raise RuntimeError(f"ledger entry #{last.seq} is unfinished; re-send that approval first")
    seq, grants = ledger.head()
    outcome, observations = Outcome(), []

    def look(resource_id: str) -> None:
        seen = observer.observe(resource_id)
        observations.append(seen)
        emit({"event": "observed", **{k: v for k, v in seen.items() if k != "untrusted_text"}})

    emit({"event": "start", "task": task, "scope": scope, "ledger_seq": seq, "grants": grants})
    # The obvious evidence is always collected, so the model only has to judge it.
    names = [resource_id.split(":")[1] for resource_id in scope]
    for resource_id in dict.fromkeys([*scope, *(f"logs:{name}" for name in names)]):
        look(resource_id)
    for number in range(1, MAX_STEPS + 1):
        state = {
            "task": task,
            "scope": scope,
            "current_grants": grants,
            "observations": observations,
            "rejections": outcome.rejections,
        }
        try:
            try:
                raw = planner.next_step(state)
            except json.JSONDecodeError as error:
                raise Rejected("malformed", "planner did not return JSON") from error
            action, target, grant, revoke, reason = _parse(raw, cat)
            emit({"event": "step", "n": number, "action": action, "target": target,
                  "grant": grant, "revoke": revoke})  # fmt: skip
            if action == "finish":
                outcome.reason = reason
                break
            if action == "observe":
                if target in [o["resource"] for o in observations]:
                    raise Rejected("already_observed", target)
                look(target)
                continue
            proposal = build(cat, task, scope, seq, grants, grant, revoke, reason)
            check(cat, proposal, seq, grants)
            outcome.proposal, outcome.reason = proposal, reason
            emit({"event": "proposed", "id": proposal.id, "added": proposal.added,
                  "removed": proposal.removed})  # fmt: skip
            break
        except Rejected as error:
            outcome.rejections.append(error.rule)
            emit({"event": "rejected", "n": number, "rule": error.rule, "detail": str(error)})
            if len(outcome.rejections) > MAX_REJECTIONS:
                outcome.reason = "stopped after repeated rejected steps"
                break
    else:
        outcome.reason = "stopped at the step limit"
    emit({"event": "end", "proposed": outcome.proposal is not None,
          "rejections": outcome.rejections})  # fmt: skip
    return outcome
