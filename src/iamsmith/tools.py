"""The tools the agent may pick from. The model chooses which to call, in what order, how often.

It cannot read a log, a table or a permission. What it knows comes from the collector, which
answers two fixed questions with names, counts and dates, so no text from a stranger gets here.
Every argument is still checked here and by the collector, because a model can be wrong.

None of the tools changes anything. `propose_change` only writes a plan down. It becomes a pull
request when a person presses Build on the page, which is done by the page's server. The agent has
neither a tool for that nor the key to GitHub.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from . import access
from .access import Access
from .catalog import Catalog
from .change import VERBS, Change, Rejected, build, check_target
from .collector import QUIET, SETTINGS

QUESTIONS = ("first_time", "unusual_volume")  # findings that only a person can settle


def _spec(name: str, description: str, optional: tuple = (), **arguments) -> dict:
    required = [a for a in arguments if a not in optional]
    schema = {"type": "object", "properties": arguments, "required": required}
    return {"name": name, "description": description, "inputSchema": {"json": schema}}


def specs(cat: Catalog) -> list[dict]:
    """What the model is told about each tool."""
    names = {"type": "array", "items": {"type": "string", "enum": cat.accesses}}
    lists = dict.fromkeys(VERBS, names)
    return [
        _spec("list_findings",
              "Have the collector go through the logs and permissions now. Gives everything that "
              "stands out, which access there is, and the plans so far with what became of their "
              "pull requests."),
        _spec("look_closer",
              "Ask the collector about one Lambda and one table: how many reads worked and how "
              "many were refused on each day, the reasons AWS gave, and whether the role allows it "
              "and the table's owner denies it.",
              function={"type": "string", "enum": list(cat.readers)},
              table={"type": "string", "enum": list(cat.tables)},
              days={"type": "integer", "minimum": 1, "maximum": SETTINGS["window_days"]}),
        _spec("test_change",
              "Try a change without proposing it. Says whether it would be refused, and what it "
              "leaves open.", VERBS, **lists),
        _spec("propose_change",
              "Write down a plan for the person to look at. `allow` gives access, and lifts the "
              "owner's deny if there is one. `remove` takes it from the Lambda's role. `deny` does "
              "that and also denies it on the table, which removing a first use or an "
              "unusual volume always does. `confirm` keeps access and notes that the "
              "person says it is intended. Nothing changes until they press Build on the plan and "
              "merge the pull request.",
              (*VERBS, "repository"), **lists,
              repository={"type": "string", "description": "Where the pull request should go: the "
                          "repository that manages every Lambda and table in the plan, as "
                          "list_findings gives it."},
              reason={"type": "string", "description": "One or two sentences."}),
    ]  # fmt: skip


# What the page's button sends.
REVIEW = "Go through what stands out right now, and propose what needs fixing."
REMINDER = "Reminder, not from the person: "  # so that nobody takes it for a new question
WORDS_ONLY = (
    REMINDER
    + "You have not written a plan in this turn, so the person sees no plan and no button. If you "
    "meant to propose a change, call propose_change now, with everything the person still wants in "
    "it, including what they just said. If you only answered a question, or what they want is in "
    "place already, give your answer again."
)
LEFT_OPEN = (
    REMINDER + 'Your last plan does not deal with {left}. The person said: "{asked}" If your '
    "answer or their words call for more than the plan holds, call propose_change now with one "
    "complete plan. If the plan is what they want, give your answer again."
)
DONE_ALREADY = (
    "Everything in this plan is in place already, so there is nothing to propose or to deploy. Do "
    "not call this again with the same lists. Tell the person that it is done, and what is still "
    "open according to list_findings."
)
OVERRULES = (
    "This plan overrules the owner of a table, who denied the access. That is fine if the person "
    "asked for it: they have the final say. Tell them so in one sentence. If they did not ask, "
    "write a new plan without it."
)
UNFINISHED = (
    "This plan leaves the entries under still_wrong unfixed. If the person said to leave one of "
    "them alone, keep it out and tell them that it stays wrong. Do not leave the others open: call "
    "look_closer for each missing access you are unsure about, decide, and then call "
    "propose_change again with one complete plan."
)
ASK = (
    "For each entry in ask_the_person_about: if the person just said that it is fine, call "
    "propose_change again with the whole plan and that access under confirm. If they said they "
    "want it gone, do the same with deny. If they said neither, ask them which it is."
)
# Asking once too often costs one step. Missing it leaves the person without a button.
MEANS_CHANGE = re.compile(
    r"\bpropos|\bplan\b|\bbuild\b|\b(allow|remove|deny|confirm)\b", re.IGNORECASE
)


def tidy(name: object) -> object:
    """Models also write "dev-reader dev-table", or an object with a function and a table."""
    if isinstance(name, dict) and set(name) == {"function", "table"}:
        name = f"{name['function']}/{name['table']}"
    return re.sub(r"\s*(?:/|->|→|:|\s)\s*", "/", name.strip()) if isinstance(name, str) else name


class ToolError(Exception):
    """Told to the model, so it can correct itself."""


class Toolbox:
    def __init__(
        self, ask_collector: Callable[[dict], dict], cat: Catalog, emit: Callable[[dict], None]
    ):
        self.ask_collector, self.cat, self.emit = ask_collector, cat, emit
        self.plans: list[Change] = []  # every plan of this round, oldest first
        self.pulls: dict[int, dict] = {}  # the newest pull request for each plan
        self.proposal: Change | None = None  # the newest one written during this message
        self.repository = ""  # where that one should go
        self.asked = ""  # what the person just wrote, to remind the model of it
        self.reminded: set[str] = set()  # what it was told already, once each per message
        self.case: dict | None = None  # the case file, once it was fetched for this message

    def call(self, name: str, arguments: object) -> dict:
        """Run one tool. Anything wrong with the call goes back to the model as an error."""
        tools = {spec["name"]: getattr(self, spec["name"]) for spec in specs(self.cat)}
        try:
            if name not in tools:
                raise ToolError("no such tool")
            if not isinstance(arguments, dict) or not all(isinstance(k, str) for k in arguments):
                raise ToolError("arguments must be an object")
            for key in set(VERBS) & set(arguments):
                value = arguments[key]
                tidied = [tidy(v) for v in value] if isinstance(value, list) else tidy(value)
                arguments = {**arguments, key: tidied}
            try:
                return tools[name](**arguments)
            except TypeError as error:
                raise ToolError("wrong arguments") from error
        except Rejected as error:
            self.emit({"event": "rejected", "rule": error.rule, "detail": str(error)})
            if error.rule == "no_change":
                return {"error": DONE_ALREADY}
            return {"error": str(error)}
        except ToolError as error:
            return {"error": str(error)}

    def loose_end(self, said: str) -> str | None:
        """What to tell a model that is about to stop having only talked about a plan."""
        if not self.proposal:
            if WORDS_ONLY in self.reminded or not MEANS_CHANGE.search(said):
                return None
            self.reminded.add(WORDS_ONLY)
            return WORDS_ONLY
        leaves = self._leaves(self.proposal)
        # A review leaves open questions to the person. After their answer, none should be left.
        left = leaves["still_wrong"] + (
            leaves["ask_the_person_about"] if self.asked != REVIEW else []
        )
        if not left or LEFT_OPEN in self.reminded:
            return None
        self.reminded.add(LEFT_OPEN)
        names = ", ".join(f"{f['function']}/{f['table']}" for f in left)
        return LEFT_OPEN.format(left=names, asked=self.asked)

    # --- looking -----------------------------------------------------------------------------

    def _case(self) -> dict:
        if self.case is None:
            self.case = self.ask_collector({"ask": "findings"})
        return self.case

    def list_findings(self) -> dict:
        self.case = None  # somebody asked, so look again
        case = self._case()
        live = access.parse(self.cat, case["access"])
        return {
            "findings": case["findings"],
            "period_in_days": case["window_days"],
            "managed_in": {
                name: found.get("repository") or found["problem"]
                for name, found in case["sources"].items()
            },
            "access": {
                "each_role_allows": case["access"]["allow"],
                "each_table_denies": case["access"]["deny"],
                "confirmed_as_intended_on": case["access"]["confirmed"],
            },
            "plans": [
                {
                    "plan": number,
                    **p.edits(),
                    "pull_request": self.pulls.get(number, {}).get("state", "none yet"),
                    "in_place": in_place(p, live),
                    "outdated": p.before != live and not in_place(p, live),
                }
                for number, p in enumerate(self.plans, 1)
            ],
        }

    def look_closer(self, function: str, table: str, days: int) -> dict:
        if f"{function}/{table}" not in self.cat.accesses:
            raise ToolError("there is no such Lambda or table")
        if type(days) is not int:
            raise ToolError("days must be a whole number")
        days = min(max(days, 1), SETTINGS["window_days"])
        question = {"ask": "activity", "function": function, "table": table, "days": days}
        return self.ask_collector(question)

    # --- planning ----------------------------------------------------------------------------

    def _build(self, lists: dict[str, object]) -> Change:
        for names in lists.values():
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ToolError('each list must look like ["dev-reader/dev-table"]')
        if not any(lists.values()):  # a real model put its change into the reason only
            raise ToolError(
                "all four lists are empty, so this is not a plan and nothing was noted. Put each "
                'access, written like "dev-reader/dev-table", under allow, remove, deny or confirm'
            )
        # "Remove it", about access that works but stands out, means that it should stay away. So
        # the table denies it too. Real models kept forgetting that.
        odd = {f"{f['function']}/{f['table']}" for f in self._case()["findings"]
               if f["kind"] in QUESTIONS}  # fmt: skip
        remove, deny = lists["remove"], lists["deny"]
        lists = lists | {
            "remove": [a for a in remove if a not in odd],
            "deny": [*deny, *(a for a in remove if a in odd)],
        }
        p = build(self.cat, access.parse(self.cat, self._case()["access"]), **lists)
        if p.confirm and self.asked == REVIEW:  # also what it lists under allow but works already
            raise ToolError(
                f"only the person can confirm {', '.join(p.confirm)}, and they have not said "
                "anything about it yet. Leave it out of every list, and ask them in your answer"
            )
        return p

    def _leaves(self, p: Change) -> dict:
        """Which findings the plan does not deal with. The page works this out for itself too."""
        named = {a for names in p.edits().values() for a in names}
        rest = [
            f
            for f in self._case()["findings"]
            if f["kind"] not in QUIET and f"{f['function']}/{f['table']}" not in named
        ]
        return {
            "overrules_the_owner": p.lifts,
            "still_wrong": [f for f in rest if f["kind"] not in QUESTIONS],
            "ask_the_person_about": [f for f in rest if f["kind"] in QUESTIONS],
        }

    def test_change(
        self, allow: list = (), remove: list = (), deny: list = (), confirm: list = ()
    ) -> dict:
        lists = {"allow": allow, "remove": remove, "deny": deny, "confirm": confirm}
        p = self._build({verb: names or [] for verb, names in lists.items()})
        return {"accepted": True, **self._leaves(p)}

    def propose_change(
        self, allow: list = (), remove: list = (), deny: list = (), confirm: list = (),
        repository: str = "", reason: str = "",
    ) -> dict:  # fmt: skip
        lists = {"allow": allow, "remove": remove, "deny": deny, "confirm": confirm}
        p = self._build({verb: names or [] for verb, names in lists.items()})
        check_target(self.cat, p, repository, self._case()["sources"])
        # Real models write the same plan several times over. It stays one plan.
        same = self.proposal == p and self.repository == repository
        self.repository = repository
        self.proposal = p
        if not same:
            self.plans.append(p)
        number, leaves = len(self.plans), self._leaves(p)
        if not same:
            before = access.to_json(self.cat, p.before)
            self.emit({"event": "proposed", "plan": number, "before": before, **p.edits(),
                       "repository": repository, "reason": str(reason)[:1000]})  # fmt: skip
        advice = [OVERRULES] if leaves["overrules_the_owner"] else []
        advice += [UNFINISHED] if leaves["still_wrong"] else []
        advice += [ASK] if leaves["ask_the_person_about"] else []
        heard = f'The person just said: "{self.asked}" '
        next_ = {"next": heard + " ".join(advice)} if advice else {}
        return {"plan": number, **p.edits(), "repository": repository, **leaves, **next_}


def in_place(p: Change, live: Access) -> bool:
    return (
        all(live.works(a) for a in p.allow)
        and not live.allow & {*p.remove, *p.deny}
        and live.deny >= set(p.deny)
        and set(live.confirmed) >= set(p.confirm)
    )
