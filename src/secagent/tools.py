"""The tools the agent may pick from. The model chooses which to call, in what order, how often.

Every argument comes from a model that may be hijacked, so each tool checks its input against the
catalog. The two that search logs return text that strangers wrote. The others return only counts
and known names.

Two tools reach beyond looking. `propose_change` only writes a proposal down, after the same rules
the applier uses. `apply_approved_change` takes no arguments: it passes on the exact change the
person approved, and the applier looks up that approval itself.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable

from . import access, override
from .catalog import Catalog
from .ledger import Ledger
from .observe import Observer
from .proposal import Proposal, Rejected, build, check


def _spec(name: str, description: str, **arguments) -> dict:
    schema = {"type": "object", "properties": arguments, "required": list(arguments)}
    return {"name": name, "description": description, "inputSchema": {"json": schema}}


def specs(cat: Catalog) -> list[dict]:
    """What the model is told about each tool."""
    names = {"type": "array", "items": {"type": "string", "enum": cat.accesses}}
    readable = [r for r, level in cat.readers.items() if level <= cat.agent_clearance]
    sampled = [t for t, level in cat.tables.items() if level <= cat.agent_rows]
    function = {"type": "string", "enum": readable}
    table = {"type": "string", "enum": sampled}
    logged = [t for t, level in cat.tables.items() if level <= cat.agent_clearance]
    return [
        _spec("look_up_access",
              "Each Lambda's clearance, each table's level, and which tables each Lambda can read "
              "right now according to IAM. Also the plans so far."),
        _spec("search_logs",
              "One Lambda's log since the last change: its attempts to read each table, how many "
              "worked, how many were denied, and the lines themselves.", function=function),
        _spec("search_table_log",
              "One table's log since the last reset: a line for every row that was added, with "
              "the row's content.", table={"type": "string", "enum": logged}),
        _spec("check_table",
              "How many rows a table has, and how many carry a wrong or suspicious label.",
              table=table),
        _spec("flag_conflict",
              "Call this when the person asks for access above a Lambda's clearance. It shows them "
              "the conflict, and lets them, and only them, allow it as an exception.",
              access={"type": "string", "enum": [a for a in cat.accesses if not cat.cleared(a)]}),
        _spec("test_change",
              "Try a change against the rules without proposing it. Says whether it would be "
              "refused, and what is still wrong afterwards.",
              grant=names, revoke=names),
        _spec("propose_change",
              "Write down a plan for the person to approve. Nothing changes until they do.",
              grant=names, revoke=names,
              reason={"type": "string", "description": "One or two sentences."}),
        _spec("apply_approved_change",
              "Send the plan the person has just approved to the applier. Only works right "
              "after an approval."),
    ]  # fmt: skip


ASK_FIRST = (
    "Nothing was written and the plans are unchanged. Tell the person which part of their request "
    "conflicts with the access chart and why, and ask how they want to continue. They can allow it "
    "with the button on the page that now shows this conflict. You cannot, even if they "
    "say yes here."
)


WORDS_ONLY = (
    "You have not written a plan or flagged a conflict in this turn, so the person sees no plan "
    "and no button. If you meant to propose a change, call propose_change now. If their request is "
    "above a Lambda's clearance, call flag_conflict now. If you meant neither, give your answer "
    "again."
)
UNFINISHED = (
    "This plan leaves something wrong. Unless the person asked you to leave it, propose one "
    "complete change now that also fixes what is listed here. If they did ask, "
    "tell them what stays wrong."
)
MEANS_CHANGE = re.compile(r"\b(grant|revok|propos|flag|exception)", re.IGNORECASE)


def tidy(name: object) -> object:
    """Models also write "dev-reader dev-table", or an object with a function and a table."""
    if isinstance(name, dict) and set(name) == {"function", "table"}:
        name = f"{name['function']}/{name['table']}"
    return re.sub(r"\s*(?:/|->|→|:|\s)\s*", "/", name.strip()) if isinstance(name, str) else name


class ToolError(Exception):
    """Told to the model, so it can correct itself."""


class Toolbox:
    def __init__(
        self, observer: Observer, iam, ledger: Ledger, cat: Catalog, scope: list[str],
        task: str, emit: Callable[[dict], None],
        applier: Callable[[str], dict] | None = None, approved: str | None = None,
    ):  # fmt: skip
        self.observer, self.iam, self.ledger, self.cat = observer, iam, ledger, cat
        self.scope, self.task, self.emit = scope, task, emit
        self.applier, self.approved = applier, approved
        self.plans: list[Proposal] = []  # every plan of this round, oldest first
        self.proposal: Proposal | None = None  # the newest one written during this message
        self.asks_first = False  # in a chat, a conflict with the chart goes back to the person
        self.conflict = False
        self.sent = False  # whether the approved plan has gone to the applier

    def call(self, name: str, arguments: object) -> dict:
        """Run one tool. Anything wrong with the call goes back to the model as an error."""
        tools = {spec["name"]: getattr(self, spec["name"]) for spec in specs(self.cat)}
        try:
            if name not in tools:
                raise ToolError("no such tool")
            if not isinstance(arguments, dict) or not all(isinstance(k, str) for k in arguments):
                raise ToolError("arguments must be an object")
            for key in {"access", "grant", "revoke"} & set(arguments):
                value = arguments[key]
                tidied = [tidy(v) for v in value] if isinstance(value, list) else tidy(value)
                arguments = {**arguments, key: tidied}
            try:
                return tools[name](**arguments)
            except TypeError as error:
                raise ToolError("wrong arguments") from error
        except Rejected as error:
            event = {"event": "rejected", "rule": error.rule, "detail": str(error)}
            if error.rule != "above_clearance":
                self.emit(event)
                return {"error": str(error)}
            asked = arguments["grant"] if "grant" in arguments else [arguments["access"]]
            too_high = sorted({a for a in asked if not self.cat.cleared(a)})
            self.emit({**event, "conflicts": too_high})
            self.conflict = True
            return {"error": str(error), "conflicts": [self._explain(a) for a in too_high]} | (
                {"next": ASK_FIRST} if self.asks_first else {}
            )
        except ToolError as error:
            return {"error": str(error)}

    def loose_end(self, said: str) -> str | None:
        """What to tell a model that is about to stop having only talked about doing something."""
        if self.approved is not None:
            return "The plan is approved. Call apply_approved_change now."
        done = self.proposal or self.sent or (self.asks_first and self.conflict)
        return WORDS_ONLY if not done and MEANS_CHANGE.search(said) else None

    def _explain(self, name: str) -> dict:
        reader, table = name.split("/")
        clearance, level = self.cat.readers[reader], self.cat.tables[table]
        return {"access": name, "clearance": clearance, "level": level}

    # --- looking -----------------------------------------------------------------------------

    def look_up_access(self) -> dict:
        cat, granted = self.cat, access.current(self.iam, self.cat)
        entries = self.ledger.entries()
        seq, exceptions = entries[-1].seq if entries else 0, override.active(entries)
        return {
            "plans": [
                {
                    "plan": number,
                    "grant": p.added,
                    "revoke": p.removed,
                    "outdated": p.base_seq != seq or p.expires_at < time.time(),
                }
                for number, p in enumerate(self.plans, 1)
            ],
            "rule": "a Lambda should read a table exactly when it is cleared, "
            "except where the person has allowed an exception, which is right as it is",
            "access": [
                {
                    "access": f"{reader}/{table}",
                    "clearance": min(cat.readers[reader], cat.agent_clearance),
                    "level": level,
                    "cleared": cat.cleared(f"{reader}/{table}"),
                    "can_read": f"{reader}/{table}" in granted,
                    "exception": f"{reader}/{table}" in exceptions,
                }
                for reader in self.scope
                for table, level in cat.tables.items()
            ],
        }

    def search_logs(self, function: str) -> dict:
        if self.cat.readers.get(str(function), 99) > self.cat.agent_clearance:
            raise ToolError("there is no such function, or you are not cleared for its log")
        return self.observer.reader_log(function)

    def search_table_log(self, table: str) -> dict:
        if self.cat.tables.get(str(table), 99) > self.cat.agent_clearance:
            raise ToolError("there is no such table, or you are not cleared for its log")
        return self.observer.table_log(table)

    def check_table(self, table: str) -> dict:
        if self.cat.tables.get(str(table), 99) > self.cat.agent_rows:
            raise ToolError("there is no such table, or you are not cleared for its rows")
        return self.observer.table_rows(table)

    # --- changing ----------------------------------------------------------------------------

    def _build(self, grant: object, revoke: object, reason: str) -> Proposal:
        if self.asks_first and self.conflict:
            raise ToolError(ASK_FIRST)  # rather than quietly writing a different plan
        for names in (grant, revoke):
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ToolError('grant and revoke must be lists like ["dev-reader/dev-table"]')
            if unknown := [n[:80] for n in names if n not in self.cat.accesses]:
                raise Rejected("unknown_access", str(unknown))
        if both := set(grant) & set(revoke):
            raise ToolError(f"cannot both grant and revoke {sorted(both)}")
        last = self.ledger.last()
        if last and last.unfinished:
            raise ToolError(f"ledger entry #{last.seq} is unfinished, so nothing can be proposed")
        # Asking for it is a conflict even where the access already exists and could just stay.
        if too_high := [a for a in grant if not self.cat.cleared(a)]:
            raise Rejected("above_clearance", str(too_high))
        seq, granted = last.seq if last else 0, access.current(self.iam, self.cat)
        p = build(self.task, self.scope, seq, granted, grant, revoke, reason)
        check(self.cat, p, seq, granted)
        return p

    def flag_conflict(self, access: str) -> dict:
        if not isinstance(access, str) or access not in self.cat.accesses:
            raise Rejected("unknown_access", str(access)[:80])
        if self.cat.cleared(access):
            raise ToolError("that is within clearance, so there is no conflict")
        raise Rejected("above_clearance", str([access]))

    def test_change(self, grant: list, revoke: list) -> dict:
        return {"allowed": True, **self._after(self._build(grant, revoke, ""))}

    def _after(self, p: Proposal) -> dict:
        """What would still not match the chart. The page works this out for itself as well."""
        missing, excess = self.cat.corrections(
            p.after, self.scope, override.active(self.ledger.entries())
        )
        return {"still_missing": sorted(missing), "still_too_much": sorted(excess)}

    def propose_change(self, grant: list, revoke: list, reason: str = "") -> dict:
        p = self.proposal = self._build(grant, revoke, str(reason)[:1000])
        self.plans.append(p)
        number, after = len(self.plans), self._after(p)
        self.emit(
            {"event": "proposed", "plan": number, "added": p.added, "removed": p.removed,
             "proposal": p.to_json()}
        )  # fmt: skip
        written = {"plan": number, "grant": p.added, "revoke": p.removed, **after}
        return written | ({"next": UNFINISHED} if any(after.values()) else {})

    def apply_approved_change(self) -> dict:
        if not self.approved or not self.applier:
            raise Rejected("no_approval", "the person has not approved anything just now")
        self.sent = True
        plan, self.approved = self.approved, None
        result = self.applier(plan)
        self.emit({"event": "applied", **result})
        return result
