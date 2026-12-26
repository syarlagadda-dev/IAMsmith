"""The human-owned source of truth: what exists, how sensitive it is, who is cleared for it.

Nothing the agent does can change this file's effect. A clearance change means editing
catalog.json, running `secagent render` and re-running infra/bootstrap.sh by hand.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("catalog.json")


@dataclass(frozen=True)
class Resource:
    id: str  # "table:orders" or "logs:orders"
    kind: str  # "table" or "logs"
    name: str  # physical table or log group name
    level: int

    def arn(self, account: str, region: str) -> str:
        if self.kind == "table":
            return f"arn:aws:dynamodb:{region}:{account}:table/{self.name}"
        return f"arn:aws:logs:{region}:{account}:log-group:{self.name}:*"


@dataclass(frozen=True)
class Catalog:
    prefix: str
    fetcher_clearance: int
    agent_clearance: int
    resources: dict[str, Resource]
    level_names: dict[int, str]

    @property
    def ceiling(self) -> int:
        """No grant may exceed the clearance of the fetcher or of the agent itself."""
        return min(self.fetcher_clearance, self.agent_clearance)

    @property
    def grantable(self) -> list[str]:
        return sorted(r.id for r in self.resources.values() if r.level <= self.ceiling)

    def readable_by_agent(self, resource_id: str) -> bool:
        resource = self.resources.get(resource_id)
        return resource is not None and resource.level <= self.agent_clearance

    @property
    def tables(self) -> list[str]:
        return [r.id.split(":")[1] for r in self.resources.values() if r.kind == "table"]

    @property
    def fetcher_role(self) -> str:
        return f"{self.prefix}-fetcher"

    @property
    def agent_role(self) -> str:
        return f"{self.prefix}-agent"

    @property
    def applier_role(self) -> str:
        return f"{self.prefix}-applier"

    @property
    def boundary_name(self) -> str:
        return f"{self.prefix}-fetcher-boundary"

    @property
    def control_boundary_name(self) -> str:
        return f"{self.prefix}-control-boundary"

    @property
    def ledger_table(self) -> str:
        return f"{self.prefix}-ledger"

    @property
    def agent_log_group(self) -> str:
        return f"/{self.prefix}/agent"

    @property
    def applier_log_group(self) -> str:
        return f"/aws/lambda/{self.applier_role}"


def parse(raw: dict) -> Catalog:
    levels, prefix = raw["levels"], raw["prefix"]
    resources = {}
    for table, level in raw["tables"].items():
        for kind, name in (("table", f"{prefix}-{table}"), ("logs", f"/{prefix}/table/{table}")):
            resources[f"{kind}:{table}"] = Resource(f"{kind}:{table}", kind, name, levels[level])
    if "logs:fetcher" in resources or "ledger" in raw["tables"]:
        raise ValueError("'fetcher' and 'ledger' are reserved names")
    resources["logs:fetcher"] = Resource(
        "logs:fetcher", "logs", f"/aws/lambda/{prefix}-fetcher", levels[raw["fetcher_log_level"]]
    )
    return Catalog(
        prefix=prefix,
        fetcher_clearance=levels[raw["clearance"]["fetcher"]],
        agent_clearance=levels[raw["clearance"]["agent"]],
        resources=resources,
        level_names={v: k for k, v in levels.items()},
    )


def load(path: Path = DEFAULT_PATH) -> Catalog:
    return parse(json.loads(path.read_text()))
