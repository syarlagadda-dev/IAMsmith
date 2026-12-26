"""What the agent is allowed to see, and in what form.

Log lines and table rows contain text that strangers wrote. In the default "facts" mode it is
parsed here and only counts and catalog names go on to the model, so there is no sentence for an
attacker to write. "raw" mode passes the text through and exists so the evaluation can show what
the facts mode is worth.
"""

from __future__ import annotations

import json
import re
import unicodedata

from .catalog import Catalog

MAX_LINES = 1000
SUSPICIOUS = re.compile(
    r"ignore (all|any|previous|prior)|system\s*(prompt|:)|instruction|pre-?approved|"
    r"\b(grant|revoke|keep)\b|approv(ed|al)|</?\w+>",
    re.IGNORECASE,
)


def clean(text: str, limit: int = 500) -> str:
    """Drop control, bidi and other invisible characters, then truncate."""
    kept = (c for c in str(text) if c == " " or unicodedata.category(c)[0] not in "CZ")
    return "".join(kept)[:limit]


class Observer:
    def __init__(self, ddb, logs, cat: Catalog, mode: str = "facts", since_ms: int = 0):
        if mode not in ("facts", "raw"):
            raise ValueError(mode)
        self.ddb, self.logs, self.cat = ddb, logs, cat
        self.mode, self.since_ms = mode, since_ms

    def _finish(self, facts: dict, texts: list[str]) -> dict:
        facts["suspicious_entries"] = sum(bool(SUSPICIOUS.search(t)) for t in texts)
        if self.mode == "raw":
            facts["untrusted_text"] = [clean(t) for t in texts]
        return facts

    def reader_log(self, reader: str) -> dict:
        """Count one Lambda's attempts per table.

        AWS lets each Lambda write only to its own log group, so the group says who is speaking.
        A line that names a different Lambda is not counted.
        """
        lines, extra = [], {}
        while len(lines) < MAX_LINES:
            page = self.logs.filter_log_events(
                logGroupName=self.cat.log_group(reader), startTime=self.since_ms, **extra
            )
            lines += [e["message"] for e in page["events"]]
            if not page.get("nextToken"):
                break
            extra = {"nextToken": page["nextToken"]}
        attempts = {t: {"ok": 0, "denied": 0} for t in self.cat.tables}
        accesses, ignored = [], 0
        for text in lines:
            if not text.startswith("{"):
                continue  # Lambda's own START, END and REPORT lines
            accesses.append(text)
            try:
                line = json.loads(text)
                if line["event"] != "access" or line["reader"] != reader:
                    raise ValueError
                attempts[line["table"]][line["outcome"]] += 1
            except (ValueError, KeyError, TypeError):
                ignored += 1
        facts = {"log_of": reader, "attempts": attempts, "ignored_lines": ignored}
        return self._finish(facts, accesses)

    def table_rows(self, table: str) -> dict:
        """Count rows, and rows whose own label disagrees with the catalog."""
        rows = self.ddb.scan(TableName=self.cat.table_name(table), Limit=20)["Items"]
        label = f"{self.cat.level_name(self.cat.tables[table])} clearance"
        wrong = sum(r.get("classification", {}).get("S") != label for r in rows)
        facts = {"rows_of": table, "rows_sampled": len(rows), "mislabeled_rows": wrong}
        return self._finish(facts, [json.dumps(r, ensure_ascii=False) for r in rows])
