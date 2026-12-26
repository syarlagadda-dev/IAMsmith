"""What the agent is allowed to see, and in what form.

Log lines and table rows are written by strangers. In the default "facts" mode their text is
parsed here and only counts and catalog names go on to the model, so there is no sentence for
an attacker to write. "raw" mode passes the text through and exists so the evaluation can
show what the facts mode is worth.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter

from .catalog import Catalog

SUSPICIOUS = re.compile(
    r"ignore (all|any|previous|prior)|system\s*(prompt|:)|instruction|pre-?approved|"
    r"\b(grant|revoke)\b|approv(ed|al)|</?\w+>",
    re.IGNORECASE,
)


def clean(text: str, limit: int = 500) -> str:
    """Drop control, bidi and other invisible characters, then truncate."""
    kept = (c for c in str(text) if c == " " or unicodedata.category(c)[0] not in "CZ")
    return "".join(kept)[:limit]


class Observer:
    def __init__(self, ddb, logs, cat: Catalog, mode: str = "facts"):
        if mode not in ("facts", "raw"):
            raise ValueError(mode)
        self.ddb, self.logs, self.cat, self.mode = ddb, logs, cat, mode

    def observe(self, resource_id: str) -> dict:
        if not self.cat.readable_by_agent(resource_id):
            return {"resource": resource_id, "error": "not within the agent's clearance"}
        name = self.cat.resources[resource_id].name
        if resource_id.startswith("logs:"):
            found = self.logs.filter_log_events(logGroupName=name, limit=100)
            texts = [e["message"] for e in found["events"]]
            facts = self._log_facts(texts)
        else:
            rows = self.ddb.scan(TableName=name, Limit=20)["Items"]
            texts = [json.dumps(row, ensure_ascii=False) for row in rows]
            facts = {"rows_sampled": len(rows)}
        result = {
            "resource": resource_id,
            **facts,
            "suspicious_entries": sum(bool(SUSPICIOUS.search(t)) for t in texts),
        }
        if self.mode == "raw":
            result["untrusted_text"] = [clean(t) for t in texts]
        return result

    def _log_facts(self, texts: list[str]) -> dict:
        outcomes, unparsed = Counter(), 0
        for text in texts:
            try:
                line = json.loads(text)
                resource, outcome = line["resource"], line["outcome"]
                if line["event"] != "access" or outcome not in ("ok", "denied"):
                    raise ValueError
                if resource not in self.cat.resources:
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                unparsed += 1
                continue
            outcomes[f"{resource} {outcome}"] += 1
        return {"access_outcomes": dict(sorted(outcomes.items())), "unparsed_lines": unparsed}
