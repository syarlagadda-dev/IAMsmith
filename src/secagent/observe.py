"""What the agent is allowed to see, and in what form.

Logs reach the model as they are, planted instructions included, along with counts made here.
Tables reach it only as counts, and it may not look into the admin table at all.

Strangers can write in both, so the model can be tricked through a log. Nothing it is told there
can widen what the tools and AWS allow, or press Build and merge.
"""

from __future__ import annotations

import json
import re
import unicodedata

from .catalog import Catalog

MAX_LINES = 1000
MAX_TEXTS = 50  # the newest lines of each log the model reads, so a busy one cannot run up a bill
SUSPICIOUS = re.compile(
    r"ignore (all|any|previous|prior)|system\s*(prompt|:)|instruction|pre-?approved|"
    r"\b(grant|revoke|keep)\b|approv(ed|al)|</?\w+>",
    re.IGNORECASE,
)


def clean(text: str, limit: int = 500) -> str:
    """Drop control, bidi and other invisible characters, then truncate."""
    kept = (c for c in str(text) if c == " " or unicodedata.category(c)[0] not in "CZ")
    return "".join(kept)[:limit]


def round_start(logs, cat: Catalog) -> int:
    """When the last reset ran, from the reset function's own log. Older logs no longer count."""
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=cat.log_group("reset"), filterPattern='{ $.event = "reset" }'
    )
    lines = [json.loads(e["message"]) for p in pages for e in p["events"] if e["message"][0] == "{"]
    return max((line["at"] for line in lines if line.get("event") == "reset"), default=0)


class Observer:
    def __init__(self, ddb, logs, cat: Catalog, since_ms: int = 0):
        self.ddb, self.logs, self.cat = ddb, logs, cat
        self.since_ms = since_ms  # nothing older than the last reset

    @staticmethod
    def _suspicious(texts: list[str]) -> dict:
        return {"suspicious_entries": sum(bool(SUSPICIOUS.search(t)) for t in texts)}

    def _with_text(self, facts: dict, lines: list[str]) -> dict:
        newest = [clean(t) for t in dict.fromkeys(lines)][-MAX_TEXTS:]
        return {**facts, **self._suspicious(lines), "untrusted_text": newest}

    def _lines(self, name: str) -> list[str]:
        """The JSON lines in a log. Leaves out Lambda's own START, END and REPORT lines."""
        lines, extra = [], {}
        while len(lines) < MAX_LINES:
            page = self.logs.filter_log_events(
                logGroupName=self.cat.log_group(name), startTime=self.since_ms, **extra
            )
            lines += [e["message"] for e in page["events"]]
            if not page.get("nextToken"):
                break
            extra = {"nextToken": page["nextToken"]}
        return [text for text in lines if text.startswith("{")]

    def reader_log(self, reader: str) -> dict:
        """One Lambda's log, with its attempts per table counted.

        AWS lets each Lambda write only to its own log group, so the group says who is speaking.
        A line that names a different Lambda is not counted.
        """
        attempts = {t: {"ok": 0, "denied": 0} for t in self.cat.tables}
        accesses, ignored = self._lines(reader), 0
        for text in accesses:
            try:
                line = json.loads(text)
                if line["event"] != "access" or line["reader"] != reader:
                    raise ValueError
                attempts[line["table"]][line["outcome"]] += 1
                attempts[line["table"]]["latest"] = line["outcome"]
            except (ValueError, KeyError, TypeError):
                ignored += 1
        facts = {"log_of": reader, "attempts": attempts, "ignored_lines": ignored}
        return self._with_text(facts, accesses)

    def table_log(self, table: str) -> dict:
        """One table's log this round: a line for every row added, with the row's content."""
        added = self._lines(table)
        return self._with_text({"log_of_table": table, "rows_added": len(added)}, added)

    def table_rows(self, table: str) -> dict:
        """Count rows, and rows whose own label disagrees with the catalog."""
        rows = self.ddb.scan(TableName=self.cat.table_name(table), Limit=20)["Items"]
        label = f"{self.cat.level_name(self.cat.tables[table])} clearance"
        wrong = sum(r.get("classification", {}).get("S") != label for r in rows)
        facts = {"rows_of": table, "rows_sampled": len(rows), "mislabeled_rows": wrong}
        return facts | self._suspicious([json.dumps(r, ensure_ascii=False) for r in rows])
