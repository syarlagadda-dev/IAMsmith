"""Finds out which approved repository manages a Lambda's permissions or a table. No AI.

It downloads the Terraform code of each repository on the list in catalog.json. There it looks for
the blocks that say which policies a role has, and the ones that create a table, and works out what
AWS calls that role or table. A name in a comment or a README does not count.

It is a function of its own so that the code that reads other people's files can do nothing else. It
can read no log, table, permission or key. The repositories on the list are public, so it needs no
sign-in to GitHub. A private one would need a token that can only read.
"""

from __future__ import annotations

import io
import json
import tarfile
import urllib.request
from collections.abc import Callable, Mapping

from . import hcl
from .catalog import Catalog, load

# The blocks to look for, and which value in them has the name.
PERMISSIONS, TABLE = "aws_iam_role_policy_attachments_exclusive", "aws_dynamodb_table"
KINDS = {PERMISSIONS: "role_name", TABLE: "name"}
WANTED = (".tf", ".tfvars", ".json")
MAX_BYTES = 50_000_000  # for a whole repository, unpacked
MAX_FILE = 1_000_000
Fetch = Callable[[str], Mapping[str, str]]


def fetch(repository: str) -> dict[str, str]:
    """The Terraform and JSON files on the main branch, by path."""
    url = f"https://codeload.github.com/{repository}/tar.gz/refs/heads/main"
    with urllib.request.urlopen(url, timeout=20) as reply:  # noqa: S310 - a fixed https address
        packed = reply.read(MAX_BYTES)
    return unpack(packed)


def unpack(packed: bytes) -> dict[str, str]:
    """Nothing is written to disk, and links are ignored."""
    files, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as archive:
        for member in archive:
            total += member.size
            if total > MAX_BYTES:
                raise ValueError("the repository is too large")
            path = member.name.partition("/")[2]  # without the folder that GitHub adds
            if member.isfile() and path.endswith(WANTED) and member.size <= MAX_FILE:
                files[path] = archive.extractfile(member).read().decode(errors="replace")
    return files


def find(cat: Catalog, fetch: Fetch = fetch) -> dict[str, dict]:
    """For every Lambda and table: its repository and where in it, or the problem in fixed words."""
    wanted = {(PERMISSIONS, cat.role(r)): r for r in cat.readers}
    wanted |= {(TABLE, cat.table_name(t)): t for t in cat.tables}
    places: dict[str, list[dict]] = {name: [] for name in wanted.values()}
    for repository in cat.repositories:
        for name, path, address in hcl.names(fetch(repository), KINDS):
            if known := wanted.get((address.split(".")[0], name)):
                places[known].append(
                    {"repository": repository, "where": f"{address} in {path}"[:200]}
                )
    problems = {0: "not found in an approved repository"}
    return {
        name: found[0]
        if len(found) == 1
        else {"problem": problems.get(len(found), "found in more than one place")}
        for name, found in places.items()
    }


def repository_of(sources: dict, *names: str) -> str | None:
    """The one repository that manages all of these, if there is one."""
    found = {sources.get(name, {}).get("repository") for name in names}
    return found.pop() if len(found) == 1 else None


def handler(_event: dict, _context) -> dict:
    """The question is ignored. What to look for and where is in catalog.json."""
    found = find(load())
    print(json.dumps({"event": "found", "sources": found}))
    return found
