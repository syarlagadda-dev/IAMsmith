"""A change to who can read what: the rules for one, and the pull request it ends up in.

The rules run twice, when the agent writes a plan and again when a person presses Build on it.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from .access import Access
from .catalog import Catalog
from .text import clean

VERBS = ("allow", "remove", "deny", "confirm")


class Rejected(Exception):
    """A deterministic rule refused the change. `rule` is stable, for logs and metrics."""

    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


@dataclass(frozen=True)
class Change:
    before: Access
    after: Access
    allow: tuple[str, ...]  # the role gets it, and a deny on the table for it goes
    remove: tuple[str, ...]  # the role loses it
    deny: tuple[str, ...]  # the role loses it, and the table shuts the Lambda out
    confirm: tuple[str, ...]  # it stays, with a note that a person wants it

    @property
    def lifts(self) -> list[str]:
        """Where it overrules the owner of a table, who shut this Lambda out."""
        return [a for a in self.allow if a in self.before.deny]

    def edits(self) -> dict[str, list[str]]:
        return {verb: list(getattr(self, verb)) for verb in VERBS}


def build(cat: Catalog, before: Access, **wanted: Iterable[str]) -> Change:
    """A person may merge anything these accept, also what overrules a table's owner."""
    today = datetime.now(UTC).date().isoformat()
    sides = {verb: set(wanted.get(verb, ())) for verb in VERBS}
    named = set().union(*sides.values())
    if unknown := sorted(named - set(cat.accesses)):
        raise Rejected("unknown_access", str([name[:80] for name in unknown]))
    if len(named) != sum(map(len, sides.values())):
        raise Rejected("contradiction", "each access can be in only one of the lists")
    if idle := sorted(a for a in sides["confirm"] if not before.works(a)):
        raise Rejected("not_there", f"only access that works now can be confirmed, not {idle}")

    # Asking for what is there already is the same as saying that it is fine.
    sides["confirm"] |= {a for a in sides["allow"] if before.works(a)}
    sides["allow"] = {a for a in sides["allow"] if not before.works(a)}
    sides["confirm"] = {a for a in sides["confirm"] if before.confirmed.get(a) != today}
    sides["remove"] &= before.allow
    sides["deny"] = {a for a in sides["deny"] if a in before.allow or a not in before.deny}
    if not any(sides.values()):
        raise Rejected("no_change", "it is already like that")

    # What a person allows on purpose counts as confirmed.
    gone = sides["remove"] | sides["deny"]
    kept = {a: day for a, day in before.confirmed.items() if a not in gone}
    after = Access(
        (before.allow | sides["allow"]) - gone,
        (before.deny | sides["deny"]) - sides["allow"],
        {**kept, **dict.fromkeys(sides["allow"] | sides["confirm"], today)},
    )
    return Change(before, after, **{verb: tuple(sorted(names)) for verb, names in sides.items()})


def check_target(cat: Catalog, change: Change, repository: str, sources: dict) -> None:
    """The agent picks the repository. This makes sure that it is on the list, and that it manages
    every Lambda and table in the plan, according to what the repo finder saw."""
    if repository not in cat.repositories:
        raise Rejected("not_approved", f"the repository must be one of {list(cat.repositories)}")
    for name in sorted({part for names in change.edits().values() for a in names
                        for part in a.split("/")}):  # fmt: skip
        found = sources.get(name, {})
        if found.get("repository") != repository:
            why = found.get("repository") or found.get("problem", "not looked up yet")
            raise Rejected("wrong_repository", f"{name} is not managed there: {why}")


def sentence(verb: str, access: str) -> str:
    """The page says it in the same words, see `sentence` in site/app.js."""
    reader, table = access.split("/")
    return {
        "allow": f"Let {reader} read {table}",
        "remove": f"Remove {reader}'s access to {table}",
        "deny": f"Remove {reader}'s access to {table}, and deny it on the table so it stays away",
        "confirm": f"Leave {reader}'s access to {table} as it is, and note that you want it",
    }[verb]


def describe(
    cat: Catalog, number: int, change: Change, reason: str, sources: dict, fine: Iterable[str] = ()
) -> tuple[str, str]:
    """The title and text of the pull request. Everything but the quote is worked out here."""
    edits, after = change.edits(), change.after
    over = " (**overrules the table's owner, who denied it**)"
    lines = [f"- {sentence(verb, a)}{over if a in change.lifts else ''}"
             for verb, names in edits.items() for a in names]  # fmt: skip

    if fine := sorted(fine):
        names = ", ".join("{} reading {}".format(*a.split("/")) for a in fine)
        lines += ["", "The agent also looked at this and thinks that it is fine as it is: "
                  f"{names}. That is the agent's judgement, not yours."]  # fmt: skip

    def cell(access: str) -> str:
        if after.works(access):
            return "yes, confirmed" if access in after.confirmed else "yes"
        if access in after.allow:
            return "**allowed, but denied by the table**"
        return "denied by the table" if access in after.deny else "no"

    named = {part for names in edits.values() for a in names for part in a.split("/")}
    odd = str.maketrans("`|", "''")  # nothing that ends a code quote or a cell
    found = [f"| {name} | `{clean(sources[name]['where'], 200).translate(odd)}` |"
             for name in (*cat.readers, *cat.tables) if name in named]  # fmt: skip

    rows = [f"| {r} | " + " | ".join(cell(f"{r}/{t}") for t in cat.tables) + " |"
            for r in cat.readers]  # fmt: skip
    said = clean(reason, 600).replace("`", "'") or "-"  # as code, GitHub shows it literally
    done = {"allow": "allowed", "remove": "removed", "deny": "denied", "confirm": "confirmed"}
    title = ", ".join(f"{len(names)} {done[verb]}" for verb, names in edits.items() if names)
    body = "\n".join([
        "Somebody who is signed in pressed Build on this plan. **Merging it changes the access.**",
        "", *lines, "", "Who can read what afterwards:", "",
        "| | " + " | ".join(cat.tables) + " |", "| --- |" + " --- |" * len(cat.tables), *rows, "",
        "| Managed here | Where |", "| --- | --- |", *found, "",
        "The agent's own words, which may be wrong:", "", "```text", said, "```",
    ])  # fmt: skip
    return f"Plan {number}: {title}", body
