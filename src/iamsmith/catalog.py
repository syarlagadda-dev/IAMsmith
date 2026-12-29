"""What exists: the tables, the Lambdas that read them, and the names of everything around them.

Changing it means editing catalog.json, running `iamsmith render` and re-running
infra/bootstrap.sh by hand. Who can read what is not here, but in infra/access.tf.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("catalog.json")


@dataclass(frozen=True)
class Catalog:
    prefix: str
    repositories: tuple[str, ...]  # on GitHub, the only ones that a pull request may go to
    tables: tuple[str, ...]
    readers: tuple[str, ...]  # the Lambdas whose access is managed
    model: str  # the one Bedrock model the agent may call

    # An access is written "reader/table", for example "dev-reader/client-table".

    @property
    def accesses(self) -> list[str]:
        return [f"{r}/{t}" for r in self.readers for t in self.tables]

    # Physical names.

    def table_name(self, table: str) -> str:
        return f"{self.prefix}-{table}"

    def role(self, name: str) -> str:
        """Role name for a reader or for "agent", "web" and so on. Functions share it."""
        return f"{self.prefix}-{name}"

    def log_group(self, name: str) -> str:
        """Lambda names its own groups. The agent and the tables have theirs under the prefix."""
        if name == "agent" or name in self.tables:
            return f"/{self.prefix}/{name}"
        return f"/aws/lambda/{self.role(name)}"

    @property
    def state_table(self) -> str:
        """The collector's notes: the latest case file, what it has emailed about, and history."""
        return self.table_name("state")

    @property
    def topic(self) -> str:
        """Where alerts go. Its one subscriber is the email address given to bootstrap.sh."""
        return f"{self.prefix}-alerts"

    @property
    def page_scope(self) -> str:
        """What a sign-in token must carry. Only the page's app client in Cognito may ask for it."""
        return f"{self.prefix}/page"

    @property
    def access_file(self) -> str:
        """Who can read what. Terraform reads it, and pull requests from the page may change only
        this."""
        return "infra/access.tf"

    @property
    def github_identity(self) -> str:
        """The Parameter Store entry with the key of the GitHub App. Kept apart from the
        ones that the pipeline reads."""
        return f"/{self.prefix}-github/app"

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
    def agent_boundary(self) -> str:
        return f"{self.prefix}-agent-boundary"

    @property
    def reset_boundary(self) -> str:
        return f"{self.prefix}-reset-boundary"

    @property
    def collector_boundary(self) -> str:
        return f"{self.prefix}-collector-boundary"

    @property
    def finder_boundary(self) -> str:
        return f"{self.prefix}-repo-finder-boundary"

    @property
    def web_boundary(self) -> str:
        return f"{self.prefix}-web-boundary"


def parse(raw: dict) -> Catalog:
    reserved = {"agent", "collector", "repo-finder", "reset", "web", "plan", "deploy", "state"}
    if reserved & {*raw["tables"], *raw["readers"]}:
        raise ValueError(f"reserved names: {sorted(reserved)}")
    return Catalog(**{k: tuple(v) if isinstance(v, list) else v for k, v in raw.items()})


def load(path: Path = DEFAULT_PATH) -> Catalog:
    return parse(json.loads(path.read_text()))
