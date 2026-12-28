"""A change to who can read what: the rules for one, and the file and pull request it ends up in.

The rules run twice, when the agent writes a plan and again when a person presses Build on it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass

from .catalog import Catalog
from .observe import clean


class Rejected(Exception):
    """A deterministic rule refused the change. `rule` is stable, for logs and metrics."""

    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


@dataclass(frozen=True)
class Change:
    before: tuple[str, ...]  # every access in the file on main, like "dev-reader/client-table"
    after: tuple[str, ...]

    @property
    def added(self) -> list[str]:
        return sorted(set(self.after) - set(self.before))

    @property
    def removed(self) -> list[str]:
        return sorted(set(self.before) - set(self.after))


def build(
    cat: Catalog, scope: Iterable[str], before: Iterable[str],
    grant: Iterable[str], revoke: Iterable[str],
) -> Change:  # fmt: skip
    """The access chart is not one of the rules. The person may merge what goes against it."""
    before, grant, revoke = set(before), set(grant), set(revoke)
    if unknown := sorted((grant | revoke) - set(cat.accesses)):
        raise Rejected("unknown_access", str([name[:80] for name in unknown]))
    if both := sorted(grant & revoke):
        raise Rejected("contradiction", f"both granted and revoked: {both}")
    change = Change(tuple(sorted(before)), tuple(sorted((before | grant) - revoke)))
    edits = [*change.added, *change.removed]
    if not edits:
        raise Rejected("no_change", "access is already like that")
    if outside := [a for a in edits if a.split("/")[0] not in set(scope)]:
        raise Rejected("out_of_scope", str(outside))
    return change


# --- The file on main -----------------------------------------------------------------------


def read_file(cat: Catalog, text: str) -> list[str]:
    """What infra/access.json says, as a list of accesses."""
    found = sorted(f"{reader}/{table}" for reader, tables in json.loads(text).items()
                   for table in tables)  # fmt: skip
    if unknown := set(found) - set(cat.accesses):
        raise ValueError(f"unknown access in {cat.access_file}: {sorted(unknown)}")
    return found


def write_file(cat: Catalog, granted: Iterable[str]) -> str:
    granted = set(granted)
    lines = [
        f"  {json.dumps(r)}: {json.dumps(sorted(t for t in cat.tables if f'{r}/{t}' in granted))}"
        for r in cat.readers
    ]
    return "{\n" + ",\n".join(lines) + "\n}\n"


# --- The pull request -----------------------------------------------------------------------


def off_chart(cat: Catalog, change: Change) -> list[str]:
    """What it grants above a Lambda's clearance, or takes away although the Lambda is cleared."""
    return [a for a in (*change.added, *change.removed) if (a in change.after) != cat.cleared(a)]


def describe(cat: Catalog, number: int, change: Change, reason: str) -> tuple[str, str]:
    """The title and text of the pull request. Everything but the quote is worked out here."""
    odd = off_chart(cat, change)

    def line(verb: str, access: str) -> str:
        reader, table = access.split("/")
        note = "above the access chart" if verb == "Grant" else "the access chart allows this one"
        return f"- {verb} {reader} → {table}" + (f" (**{note}**)" if access in odd else "")

    lines = [line("Grant", a) for a in change.added] + [line("Revoke", a) for a in change.removed]
    left = [a for a in cat.accesses if a not in odd and (a in change.after) != cat.cleared(a)]
    if left:
        lines += ["", "Not changed, but these do not match the access chart either:", ""]
        lines += [
            f"- {a.replace('/', ' → ')} stays {'allowed' if a in change.after else 'refused'}"
            for a in left
        ]
    rows = [
        f"| {r} | "
        + " | ".join("yes" if f"{r}/{t}" in change.after else "no" for t in cat.tables)
        + " |"
        for r in cat.readers
    ]
    # The agent wrote this after reading text from strangers. As code, GitHub shows it literally.
    said = clean(reason, 600).replace("`", "'") or "-"
    edits = [f"{len(change.added)} granted"] * bool(change.added)
    edits += [f"{len(change.removed)} revoked"] * bool(change.removed)
    body = "\n".join([
        "Somebody who is signed in pressed Build on this plan. **Merging it changes the access.**",
        "", *lines, "", "Who can read what afterwards:", "",
        "| | " + " | ".join(cat.tables) + " |", "| --- |" + " --- |" * len(cat.tables), *rows, "",
        "The agent's own words, which may be wrong or manipulated:", "", "```text", said, "```",
    ])  # fmt: skip
    return f"Plan {number}: {', '.join(edits)}", body
