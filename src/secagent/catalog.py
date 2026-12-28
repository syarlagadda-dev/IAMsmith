"""The human-owned source of truth: what exists, how sensitive it is, who is cleared for it.

Labels inside table rows and log lines say similar things, but anyone who can write a row or
trigger a log line can write those. Only this file counts. Changing one means editing
catalog.json, running `secagent render` and re-running infra/bootstrap.sh by hand.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("catalog.json")


@dataclass(frozen=True)
class Catalog:
    prefix: str
    levels: dict[str, int]
    tables: dict[str, int]
    readers: dict[str, int]  # the Lambdas whose access is managed
    agent_clearance: int  # which readers' logs it may see, and the most it may hand out
    agent_rows: int  # which tables it may sample
    agent_model: str  # the one Bedrock model it may call
    start: tuple[str, ...]  # access at the start of each round, wrong on purpose

    def level_name(self, level: int) -> str:
        return next(name for name, value in self.levels.items() if value == level)

    # An access is written "reader/table", for example "dev-reader/client-table".

    @property
    def accesses(self) -> list[str]:
        return [f"{r}/{t}" for r in self.readers for t in self.tables]

    def cleared(self, access: str) -> bool:
        """Clearance is cumulative: admin reads all, dev reads dev and client, client its own."""
        reader, table = access.split("/")
        return self.tables[table] <= min(self.readers[reader], self.agent_clearance)

    def corrections(
        self, granted: Iterable[str], readers: Iterable[str], exceptions: Iterable[str] = ()
    ) -> tuple[set, set]:
        """What should change for `readers` to hold exactly their clearance: (grant, revoke).

        The person can allow exceptions. Those are left alone."""
        mine = {a for a in self.accesses if a.split("/")[0] in set(readers)}
        should = {a for a in mine if self.cleared(a)}
        return should - set(granted), (mine & set(granted)) - should - set(exceptions)

    # Physical names.

    def table_name(self, table: str) -> str:
        return f"{self.prefix}-{table}"

    def role(self, name: str) -> str:
        """Role name for a reader or for "agent", "applier" and so on. Functions share it."""
        return f"{self.prefix}-{name}"

    def log_group(self, name: str) -> str:
        """Lambda names its own groups. The agent and the tables have theirs under the prefix."""
        if name == "agent" or name in self.tables:
            return f"/{self.prefix}/{name}"
        return f"/aws/lambda/{self.role(name)}"

    @property
    def page_scope(self) -> str:
        """What a sign-in token must carry. Only the page's app client in Cognito may ask for it."""
        return f"{self.prefix}/page"

    @property
    def approvals_table(self) -> str:
        return self.table_name("approvals")

    @property
    def runtime(self) -> str:
        """The agent's name on AgentCore, which allows no dashes and adds a random ending."""
        return f"{self.prefix.replace('-', '_')}_agent"

    @property
    def runtime_logs(self) -> str:
        """Where AgentCore puts what the agent's process prints, such as a crash."""
        return f"/aws/bedrock-agentcore/runtimes/{self.runtime}-"

    def read_policy(self, table: str) -> str:
        return f"{self.prefix}-read-{table}"

    def baseline_policy(self, reader: str) -> str:
        return f"{self.prefix}-{reader}-baseline"

    @property
    def reader_boundary(self) -> str:
        return f"{self.prefix}-reader-boundary"

    @property
    def control_boundary(self) -> str:
        return f"{self.prefix}-control-boundary"

    @property
    def reset_boundary(self) -> str:
        return f"{self.prefix}-reset-boundary"

    @property
    def override_boundary(self) -> str:
        return f"{self.prefix}-override-boundary"

    @property
    def web_boundary(self) -> str:
        return f"{self.prefix}-web-boundary"

    @property
    def ledger_table(self) -> str:
        return f"{self.prefix}-ledger"


def parse(raw: dict) -> Catalog:
    levels = raw["levels"]
    reserved = {"agent", "applier", "override", "reset", "web", "plan", "deploy", "ledger"}
    if reserved & {*raw["tables"], *raw["readers"]}:
        raise ValueError(f"reserved names: {sorted(reserved)}")
    cat = Catalog(
        prefix=raw["prefix"],
        levels=levels,
        tables={t: levels[v] for t, v in raw["tables"].items()},
        readers={r: levels[v] for r, v in raw["readers"].items()},
        agent_clearance=levels[raw["agent"]["manages_up_to"]],
        agent_rows=levels[raw["agent"]["samples_rows_up_to"]],
        agent_model=raw["agent"]["model"],
        start=tuple(sorted(f"{r}/{t}" for r, tables in raw["start"].items() for t in tables)),
    )
    if unknown := set(cat.start) - set(cat.accesses):
        raise ValueError(f"unknown starting access: {sorted(unknown)}")
    return cat


def load(path: Path = DEFAULT_PATH) -> Catalog:
    return parse(json.loads(path.read_text()))
