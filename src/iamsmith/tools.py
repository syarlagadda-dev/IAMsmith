"""The tools the agent may pick from. The model chooses which to call, in what order, how often.

It cannot read a log, a table or a permission. What it knows comes from the collector, which
answers two fixed questions with names, counts and dates, so no text from a stranger gets here.
Every argument is still checked here and by the collector, because a model can be wrong.

None of the tools changes anything. `propose_change` only writes a plan down. It becomes a pull
request when a person presses Build on the page, which is done by the page's server. The agent has
neither a tool for that nor the key to GitHub.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable

from . import access
from .access import Access
from .catalog import Catalog
from .change import VERBS, Change, Rejected, build, check_target
from .collector import QUIET, SETTINGS
from .text import asks_about

QUESTIONS = ("first_time", "unusual_volume")  # findings that may be fine, or not
# Whether the person just said that something is fine, or that it should go.
SAYS_FINE = re.compile(
    r"\b(fine|ok|okay|intended|expected|supposed|legit\w*|normal|keep|confirm\w*|approved?|yes|yeah|yep"
    r"|that was me)\b",
    re.IGNORECASE,
)
SAYS_GONE = re.compile(r"\b(remove|gone|block|deny|suspicious|stop|revoke)\b", re.IGNORECASE)
# What a model says when it thinks that it has done something.
CLAIMS = re.compile(
    r"\bI(?:['’]ve| have)?\s+(?:(?:now|also|already)\s+)?(?:added|noted|confirmed|recorded|saved"
    r"|updated|removed|allowed|granted|denied|fixed|changed|applied)\b",
    re.IGNORECASE,
)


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
              "unusual volume always does. To take something out of a plan, leave it out of every "
              "list, and do not remove or deny it. `confirm` keeps access and notes that the "
              "person said it is intended, so use it only after they did. `fine` changes nothing. "
              "It tells the reader of the pull request what you judge to be harmless. "
              "Nothing changes until they press Build on the plan and "
              "merge the pull request.",
              **lists, fine=names,
              repository={"type": "string", "enum": list(cat.repositories),
                          "description": "Where the pull request should go: the "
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
REVIEW_OPEN = REMINDER + (
    "The person asked for a review, so it must end with one written plan for all that is wrong. No "
    "plan of yours deals with this yet: {left}. Call propose_change now, with a step for each of "
    "these and everything you had already. No owner denies what is missing, so if it was refused "
    "on several days, allow it. The person checks the plan before anything changes. Leave "
    "something out only if a count or a date speaks against it, and then say which."
)
DECIDED = (
    REMINDER + "The person just decided about {names}, and nothing is noted yet. Call "
    "propose_change now. Put it under confirm if they said it is fine, or under deny if they want "
    "it gone. Repeat everything from the last plan that they still want, if there is one."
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
NOTHING_WRONG = (
    "No. Every role allows what it should, and there is nothing to fix. Findings that say blocked "
    "are attempts that are refused because the owner wants that, so they need no plan."
)
SENT_ALREADY = "This plan is on the page already. Do not send it again. Give your answer now."
SEEN_ALREADY = (
    "This is plan {number}, which the person had seen when they wrote that. If their words ask for "
    "something else, call propose_change again with it. If not, say that the plan stays as it is."
)
STILL_THERE = (
    "The person wrote about {parts}, and this plan still has {steps}. If they want that left alone "
    "or left out, call propose_change again without it, and with all the rest."
)
EXACTLY = (
    "The person asked for plan {number} again, with nothing else in it. Call propose_change with "
    "exactly these lists: {edits}"
)
NO_DENY = (
    "No deny was written for {names}. It has no access anyway, and the person did not ask to deny "
    "or block it, so it is only left out of the plan. Do not say that it is denied."
)
DROPPED = (
    "Not written yet. Compared with plan {number}, this leaves out {steps}, and the person said "
    "nothing about that. Call propose_change again with everything they still want in one plan. If "
    "they did ask for less, send the same again and it is accepted."
)
THEY_NAMED = "They named plan {number}, which is {edits}."
ONLY_FINE = (
    "This changes nothing, so it needs no plan and no pull request. Nothing was noted. If you "
    "judge it to be harmless, just say so in your answer, in a few words and as your own judgement."
)
ONLY_THEY_KNOW = (
    "Far more reads than usual by {names}. Only the person can know whether that is right, so do "
    "not call it harmless. Say how many reads there were, and ask them whether it is intended."
)
OWN_JUDGEMENT = (
    "The entries under fine are your own judgement, because the person has not said so. Mention "
    "them in a few words at most, as what you think, and do not ask about them."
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
    "For each entry in stands_out_too: if the person just said that it is fine, call "
    "propose_change again with the whole plan and that access under confirm. If they said they "
    "want it gone, do the same with deny. If they said neither: about an unusual_volume, ask them. "
    "A first_time you judge yourself. If it looks harmless, say so in a few words, as your own "
    "judgement, and do not ask. Ask only if the facts are a real reason for concern."
)
# Asking once too often costs one step. Missing it leaves the person without a button.
# Whether the person wants access blocked, and not only left out of a plan.
SAYS_DENY = re.compile(
    r"\b(deny|denied|block\w*|forbid\w*|prevent\w*|ban|banned|never|stop|revoke|lock\w*|make sure"
    r"|cannot|(?:must|should|may|can) ?not|(?:mustn|shouldn|can)['’]?t)\b",
    re.IGNORECASE,
)
REDO = re.compile(
    r"\s*(?:please )?(?:redo|(?:go )?back to|return to|use) plan (\d+)\W*", re.IGNORECASE
)
PULL = re.compile(
    r"\bI(?:['’]ve| have)?\s+(?:(?:now|also|already|just)\s+)?(?:created|opened|submitted|made"
    r"|raised|sent)\s+(?:a|the)\s+(?:new\s+)?pull.request",
    re.IGNORECASE,
)
MEANS_CHANGE = re.compile(
    r"\bpropos|\bplan\b|\bpull request\b|\bbuild\b|\b(allow|remove|deny|confirm)\b", re.IGNORECASE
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
        self.plans: list[tuple[Change, str]] = []  # this round's, and the repository of each
        self.pulls: dict[int, dict] = {}  # the newest pull request for each plan
        self.proposal: Change | None = None  # the newest one written during this message
        self.number = 0  # of that one
        self.in_place_already = False  # it tried to propose what is there already
        self.fine: list[str] = []  # what the agent judges to be harmless, next to that one
        self.asked = ""  # what the person just wrote, to remind the model of it
        self.seen = 0  # how many plans there were then
        self.no_deny: list[str] = []  # denies that the model added by itself, and code left out
        self.pushed = 0  # how often it was told that a review needs a whole plan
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
            for key in {*VERBS, "fine"} & set(arguments):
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
                self.in_place_already = True
                return {"error": DONE_ALREADY}
            return {"error": str(error)}
        except ToolError as error:
            return {"error": str(error)}

    def _decided(self) -> list[str]:
        """What stands out, and the person just said of it whether it is fine."""
        told = re.sub(r"[^.!?\n]*\?", "", self.asked)  # asking whether it is fine decides nothing
        if not (SAYS_FINE.search(told) or SAYS_GONE.search(told)):
            return []
        return [
            f"{f['function']}/{f['table']}"
            for f in self._case()["findings"]
            if f["kind"] in QUESTIONS and f["function"] in told and f["table"] in told
        ]

    def loose_end(self, said: str) -> str | None:
        """What to tell a model that is about to stop having only talked about a plan."""
        if self.asked == REVIEW and self.pushed < 2 and (left := self._unplanned()):
            self.pushed += 1
            return REVIEW_OPEN.format(left="; ".join(left))
        if not self.proposal:
            decided = self._decided()  # they just settled something, which belongs in a plan
            if WORDS_ONLY in self.reminded or not (decided or MEANS_CHANGE.search(said)):
                return None
            self.reminded.add(WORDS_ONLY)
            return DECIDED.format(names=", ".join(decided)) if decided else WORDS_ONLY
        leaves = self._leaves(self.proposal, self.fine)
        answered = SAYS_FINE.search(self.asked) or SAYS_GONE.search(self.asked)
        left = leaves["still_wrong"] + (leaves["stands_out_too"] if answered else [])
        if not left or LEFT_OPEN in self.reminded:
            return None
        self.reminded.add(LEFT_OPEN)
        names = ", ".join(f"{f['function']}/{f['table']}" for f in left)
        return LEFT_OPEN.format(left=names, asked=self.asked)

    def _unplanned(self) -> list[str]:
        """What is wrong, could be fixed, and is in no plan yet."""
        edits = self.proposal.edits() if self.proposal else {}
        named = {a for names in edits.values() for a in names}
        return [
            f"{f['function']}/{f['table']} ({f['kind']}: {f['meaning']})"
            for f in self._case()["findings"]
            if f["kind"] not in QUIET | set(QUESTIONS)
            and f.get("repository")
            and f"{f['function']}/{f['table']}" not in named
        ]

    def correction(self, said: str) -> str | None:
        """What the page adds when the model leaves out something that the person must know."""
        notes = [self._untold(said), self._unasked(said)]
        return " ".join(n for n in notes if n) or None

    def _unasked(self, said: str) -> str | None:
        """Far more reads than usual always end in a question, whatever the model thinks of them."""
        if not self.proposal and self.asked != REVIEW:
            return None
        edits = self.proposal.edits() if self.proposal else {}
        named = {a for names in edits.values() for a in names}
        questions = [
            f"{f['function']} read {f['table']} {f['facts']['worked_today']} times today, compared "
            f"to {f['facts']['worked_a_day_on_average_before']} a day before. Is that intended, or "
            "should I remove it?"
            for f in self._case()["findings"]
            if f["kind"] == "unusual_volume"
            and (name := f"{f['function']}/{f['table']}") not in named
            and not asks_about(said, name)
        ]
        return " ".join(["Only you can answer this:", *questions]) if questions else None

    def _untold(self, said: str) -> str | None:
        """Whom the plan overrules, and that nothing was done. The model can only write plans."""
        if self.proposal and self.proposal.lifts and not re.search(r"overrul|overrid", said, re.I):
            return f"This plan overrules the table's owner, who denies {_and(self.proposal.lifts)}."
        if self.proposal and self.number not in self.pulls and PULL.search(said):
            return f"There is no pull request yet. Building plan {self.number} opens one."
        if self.proposal and self.no_deny and re.search(r"\b(den(y|ies|ied)|block)", said, re.I):
            return f"This plan only leaves out {_and(self.no_deny)}. It adds no deny for it."
        if self.in_place_already and not self.proposal:
            return "There is nothing left to build. The access is like that already."
        if not CLAIMS.search(said) and (self.proposal or not self._decided()):
            return None
        if not self.proposal:
            return "Nothing was saved or changed with this answer. No plan was written."
        return f"Nothing has changed yet. Plan {self.number} takes effect once you merge it."

    # --- looking -----------------------------------------------------------------------------

    def _case(self) -> dict:
        if self.case is None:
            self.case = self.ask_collector({"ask": "findings"})
        return self.case

    def list_findings(self) -> dict:
        self.case = None  # somebody asked, so look again
        case = self._case()
        live = access.parse(self.cat, case["access"])
        kinds = {f["kind"] for f in case["findings"]} - QUIET
        wrong = "Yes, see the findings." if kinds - set(QUESTIONS) else NOTHING_WRONG
        judge = " Judge for yourself whether a first use is harmless, and ask about unusual volume."
        return {
            "is_anything_wrong": wrong + (judge if kinds & set(QUESTIONS) else ""),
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
                for number, (p, _) in enumerate(self.plans, 1)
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

    def _said_fine(self, name: str) -> bool:
        """Did the person say so, now or before an earlier plan? They need not name it, but if they
        name a Lambda or a table, it must be this one."""
        if any(name in p.confirm for p, _ in self.plans):
            return True

        def names(words: str) -> set[str]:
            return {n for n in (*self.cat.readers, *self.cat.tables) if n in words}

        # Sentence by sentence, because the next one can be about something else.
        fine = [s for s in re.split(r"(?<=[.!?])\s+|\n+", self.asked) if SAYS_FINE.search(s)]
        return any((names(s) or names(self.asked)) <= set(name.split("/")) for s in fine)

    def _build(self, lists: dict[str, object], fine: object = ()) -> tuple[Change, list[str]]:
        """The plan, and what the agent judges to be harmless. That is never noted as something the
        person said, whatever the model writes."""
        for names in (*lists.values(), list(fine) if isinstance(fine, tuple) else fine):
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ToolError('each list must look like ["dev-reader/dev-table"]')
        if not any(lists.values()) and not fine:  # a real model put its change into the reason only
            last = self.plans[-1][0].edits() if self.plans else {"allow": ["dev-reader/dev-table"]}
            raise ToolError(
                "all lists are empty, so this is not a plan and nothing was noted. Only the lists "
                "count, and not what `reason` says. Send every step in allow, remove, deny or "
                f"confirm, written as in {json.dumps(last)}"
            )
        live = access.parse(self.cat, self._case()["access"])
        if unknown := set(fine) - set(self.cat.accesses):
            raise ToolError(f"there is no such access: {sorted(n[:80] for n in unknown)}")
        kept = {*lists["confirm"], *(a for a in lists["allow"] if live.works(a))}
        own = {a for a in kept if a in self.cat.accesses and not self._said_fine(a)}
        # "Remove it", about access that works but stands out, means that it should stay away. So
        # the table denies it too. Real models kept forgetting that.
        odd = {f"{f['function']}/{f['table']}" for f in self._case()["findings"]
               if f["kind"] in QUESTIONS}  # fmt: skip
        remove, deny = lists["remove"], lists["deny"]
        lists = lists | {
            "allow": [a for a in lists["allow"] if a not in own],
            "confirm": [a for a in lists["confirm"] if a not in own],
            "remove": [a for a in remove if a not in odd],
            "deny": [*deny, *(a for a in remove if a in odd)],
        }
        # "Take it out of the plan" is not "deny it". The real model kept mixing these up.
        before = {a for plan, _ in self.plans[: self.seen] for a in plan.deny}
        self.no_deny = sorted(
            a for a in set(lists["deny"]) - odd - before - live.allow - live.deny
            if a in self.cat.accesses and not SAYS_DENY.search(self.asked)
        )  # fmt: skip
        lists["deny"] = [a for a in lists["deny"] if a not in self.no_deny]
        if self.no_deny and not any(lists.values()):
            raise ToolError(NO_DENY.format(names=", ".join(self.no_deny)))
        busy = {f"{f['function']}/{f['table']}" for f in self._case()["findings"]
                if f["kind"] == "unusual_volume"}  # fmt: skip
        own |= set(fine)
        if not any(lists.values()):
            many = ONLY_THEY_KNOW.format(names=", ".join(sorted(own & busy)))
            raise ToolError(f"{ONLY_FINE} {many}" if own & busy else ONLY_FINE)
        named = {a for names in lists.values() for a in names}
        return build(self.cat, live, **lists), sorted(own - named - busy)

    def _leaves(self, p: Change, fine: list[str]) -> dict:
        """Which findings the plan does not deal with. The page works this out for itself too."""
        named = {a for names in p.edits().values() for a in names} | set(fine)
        rest = [
            f
            for f in self._case()["findings"]
            if f["kind"] not in QUIET and f"{f['function']}/{f['table']}" not in named
        ]
        return {
            "overrules_the_owner": p.lifts,
            "still_wrong": [f for f in rest if f["kind"] not in QUESTIONS],
            "stands_out_too": [f for f in rest if f["kind"] in QUESTIONS],
        }

    def test_change(
        self, allow: list = (), remove: list = (), deny: list = (), confirm: list = ()
    ) -> dict:
        lists = {"allow": allow, "remove": remove, "deny": deny, "confirm": confirm}
        p, fine = self._build({verb: names or [] for verb, names in lists.items()})
        return {"accepted": True, **self._leaves(p, fine)}

    def _number(self, p: Change, repository: str) -> int:
        """The same plan keeps its number, so the page never shows it twice. One that was merged is
        used up: if access went back to what it was, the plan is a new one."""
        wanted = (p.before, p.edits(), repository)  # not `after`, which has today's date in it
        for number, (known, where) in enumerate(self.plans, 1):
            same = (known.before, known.edits(), where) == wanted
            if same and self.pulls.get(number, {}).get("state") != "merged":
                return number
        self.plans.append((p, repository))
        return len(self.plans)

    def _doubt(self, p: Change) -> str | None:
        """What a plan does that the person may not have asked for. Said once, then it is up to the
        model. The real model once forgot the other steps of the last plan."""
        if self.asked == REVIEW:
            return None
        last = self.plans[self.seen - 1][0] if self.seen else None
        if not last or last.before != p.before or REDO.fullmatch(self.asked):
            return None
        kept = {a for names in p.edits().values() for a in names}
        steps = [f"{verb} {a}" for verb, names in last.edits().items() for a in names
                 if a not in kept and a.split("/")[0] not in self.asked]  # fmt: skip
        if not steps or DROPPED in self.reminded:
            return None
        self.reminded.add(DROPPED)
        return DROPPED.format(number=self.seen, steps=", ".join(steps))

    def propose_change(
        self, allow: list = (), remove: list = (), deny: list = (), confirm: list = (),
        fine: list = (), repository: str = "", reason: str = "",
    ) -> dict:  # fmt: skip
        lists = {"allow": allow, "remove": remove, "deny": deny, "confirm": confirm}
        p, fine = self._build({verb: names or [] for verb, names in lists.items()}, fine or [])
        # This model likes to write hyphens that do not break.
        repository = re.sub("[\u2010\u2011]", "-", str(repository)).strip()
        if not repository:
            raise ToolError("Name the repository as well. list_findings gives it as managed_in.")
        check_target(self.cat, p, repository, self._case()["sources"])
        if (again := REDO.fullmatch(self.asked)) and 0 < int(again[1]) <= self.seen:
            old = self.plans[int(again[1]) - 1][0]
            if old.before == p.before and old.edits() != p.edits():
                raise ToolError(EXACTLY.format(number=again[1], edits=json.dumps(old.edits())))
        if doubt := self._doubt(p):
            raise ToolError(doubt)
        number, leaves = self._number(p, repository), self._leaves(p, fine)
        news = (p, number, fine) != (self.proposal, self.number, self.fine)
        self.proposal, self.number, self.fine = p, number, fine
        before = access.to_json(self.cat, p.before)
        written = {"plan": number, **p.edits(), "fine": fine, "repository": repository}
        if news:  # or the same message would show it twice
            why = str(reason)[:1000]
            self.emit({"event": "proposed", "before": before, **written, "reason": why})
        advice = [] if news else [SENT_ALREADY]
        # A real model wrote the last plan again, although the person had asked for a change.
        if news and number <= self.seen and self.asked != REVIEW:
            called = [int(n) for n in re.findall(r"\bplan (\d+)", self.asked, re.IGNORECASE)]
            if number not in called:
                advice.append(SEEN_ALREADY.format(number=number))
                parts = [n for n in (*self.cat.readers, *self.cat.tables) if n in self.asked]
                steps = [f"{verb} {name}" for verb, names in p.edits().items() for name in names
                         if set(name.split("/")) & set(parts)]  # fmt: skip
                if steps:
                    about = {"parts": " and ".join(parts), "steps": ", ".join(steps)}
                    advice.append(STILL_THERE.format(**about))
            advice += [
                THEY_NAMED.format(number=n, edits=json.dumps(self.plans[n - 1][0].edits()))
                for n in called
                if n != number and 0 < n <= self.seen
            ]
        advice += [NO_DENY.format(names=", ".join(self.no_deny))] if self.no_deny else []
        advice += [OVERRULES] if leaves["overrules_the_owner"] else []
        advice += [UNFINISHED] if leaves["still_wrong"] else []
        advice += [ASK] if leaves["stands_out_too"] else []
        many = [f"{f['function']}/{f['table']}" for f in leaves["stands_out_too"]
                if f["kind"] == "unusual_volume"]  # fmt: skip
        advice += [ONLY_THEY_KNOW.format(names=", ".join(many))] if many else []
        advice += [OWN_JUDGEMENT] if fine else []
        heard = f'The person just said: "{self.asked}" '
        next_ = {"next": heard + " ".join(advice)} if advice else {}
        return {**written, **leaves, **next_}


def _and(names: Iterable[str]) -> str:
    return ", ".join("{} access to {}".format(*name.split("/")) for name in names)


def in_place(p: Change, live: Access) -> bool:
    return (
        all(live.works(a) for a in p.allow)
        and not live.allow & {*p.remove, *p.deny}
        and live.deny >= set(p.deny)
        and set(live.confirmed) >= set(p.confirm)
    )
