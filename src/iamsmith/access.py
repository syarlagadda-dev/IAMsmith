"""Who can read what: the file on main, and what is live in AWS.

Three things decide it, and all of them are in infra/access.tf:

- allow: the tables whose read policy is attached to a Lambda's role
- deny: the Lambdas that a table's owner shuts out, in the table's own policy. A deny always wins.
- confirmed: access that a person looked at and wants, with the date, so nobody is asked again
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .catalog import Catalog

DENY_SID = "OwnerDenies"


@dataclass(frozen=True)
class Access:
    allow: frozenset[str]  # like "dev-reader/client-table"
    deny: frozenset[str]
    confirmed: dict[str, str] = field(default_factory=dict)  # access: date

    def works(self, access: str) -> bool:
        return access in self.allow and access not in self.deny


def parse(cat: Catalog, raw: object) -> Access:
    """Read what `to_json` gives. Anything unexpected is an error."""
    if not isinstance(raw, dict) or set(raw) != {"allow", "deny", "confirmed"}:
        raise ValueError("access needs allow, deny and confirmed, and nothing else")
    allow = {f"{r}/{t}" for r, tables in raw["allow"].items() for t in _names(tables)}
    deny = {f"{r}/{t}" for t, readers in raw["deny"].items() for r in _names(readers)}
    confirmed = dict(raw["confirmed"])
    if unknown := {*allow, *deny, *confirmed} - set(cat.accesses):
        raise ValueError(f"unknown access: {sorted(unknown)}")
    if not all(re.fullmatch(r"\d{4}-\d\d-\d\d", str(day)) for day in confirmed.values()):
        raise ValueError("a confirmation needs a date")
    return Access(frozenset(allow), frozenset(deny), confirmed)


def _names(value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("expected a list of names")
    return value


def to_json(cat: Catalog, a: Access) -> dict:
    return {
        "allow": {r: sorted(t for t in cat.tables if f"{r}/{t}" in a.allow) for r in cat.readers},
        "deny": {t: sorted(r for r in cat.readers if f"{r}/{t}" in a.deny) for t in cat.tables},
        "confirmed": dict(sorted(a.confirmed.items())),
    }


# --- The file ---------------------------------------------------------------------------------

HEAD = """\
# Who can read what. Pull requests from the page change only this file. Code writes it, not the AI.
# To change it by hand, keep to exactly this style. The tests check that.

# --- What each Lambda's role allows ---------------------------------------------------------
# Each list is complete, so a policy that somebody attaches by hand shows up in the next plan, and
# goes away with the next deployment.
"""
GRANTS = """
resource "aws_iam_role_policy_attachments_exclusive" "{label}" {{
  role_name = aws_iam_role.reader["{reader}"].name
  policy_arns = [
{lines}
  ]
}}
"""
DENIES_HEAD = """
# --- What each table's owner denies ---------------------------------------------------------
# These are on the tables themselves. AWS lets a deny win over whatever a role allows. The names are
# spelled out, so that the plan always shows them.
"""
TABLE_ARN = "arn:aws:dynamodb:${var.region}:${local.account_id}:table/${local.prefix}-"
DENIES = """
resource "aws_dynamodb_resource_policy" "{label}" {{
  resource_arn = aws_dynamodb_table.data["{table}"].arn
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid       = "OwnerDenies"
      Effect    = "Deny"
      Principal = "*"
      Action    = "dynamodb:*"
      Resource  = "{arn}"
      Condition = {{
        ArnEquals = {{
          "aws:PrincipalArn" = [
{lines}
          ]
        }}
      }}
    }}]
  }})
}}
"""
CONFIRMED = """
# --- What a person looked at and wants ------------------------------------------------------
# With the date, so that nobody is asked again.

locals {{
  confirmed = {{{lines}}}
}}
"""
ALLOWED_LINE = re.compile(r'^    "\$\{local\.policy_arn\}-read-([\w-]+)",$', re.MULTILINE)
DENIED_LINE = re.compile(
    r'^ {12}"arn:aws:iam::\$\{local\.account_id\}:role/\$\{local\.prefix\}-([\w-]+)",$',
    re.MULTILINE,
)
CONFIRMED_LINE = re.compile(r'^    "([\w/-]+)" += "([\d-]+)"$', re.MULTILINE)


def label(name: str) -> str:
    """What Terraform calls the block for a Lambda or a table."""
    return name.replace("-", "_")


def write_file(cat: Catalog, a: Access) -> str:
    """Terraform with one block for each Lambda and each table that denies something, and one line
    for each access, so that a pull request is easy to read."""
    says, parts = to_json(cat, a), [HEAD]
    for reader, tables in says["allow"].items():
        names = [f"{reader}-baseline", *(f"read-{t}" for t in tables)]
        lines = "\n".join(f'    "${{local.policy_arn}}-{name}",' for name in names)
        parts.append(GRANTS.format(label=label(reader), reader=reader, lines=lines))
    parts.append(DENIES_HEAD)
    for table, readers in says["deny"].items():
        role = '            "arn:aws:iam::${local.account_id}:role/${local.prefix}-'
        lines = "\n".join(f'{role}{r}",' for r in readers)
        if readers:
            parts.append(
                DENIES.format(label=label(table), table=table, arn=TABLE_ARN + table, lines=lines)
            )
    width = max(map(len, says["confirmed"]), default=0) + 2
    lines = [f"    {json.dumps(k).ljust(width)} = {json.dumps(v)}\n"
             for k, v in says["confirmed"].items()]  # fmt: skip
    parts.append(CONFIRMED.format(lines="\n" + "".join(lines) + "  " if lines else ""))
    return "".join(parts)


def read_file(cat: Catalog, text: str) -> Access:
    """The opposite. A file that says anything else, or says it differently, is an error, because
    then this could not change it without breaking something."""

    def block(kind: str, name: str) -> str:
        return text.partition(f'\nresource "{kind}" "{label(name)}" {{\n')[2].partition("\n}\n")[0]

    grants = {r: block("aws_iam_role_policy_attachments_exclusive", r) for r in cat.readers}
    denies = {t: block("aws_dynamodb_resource_policy", t) for t in cat.tables}
    notes = text.partition("\nlocals {\n")[2]
    found = parse(
        cat,
        {
            "allow": {r: ALLOWED_LINE.findall(inside) for r, inside in grants.items()},
            "deny": {t: DENIED_LINE.findall(inside) for t, inside in denies.items()},
            "confirmed": dict(CONFIRMED_LINE.findall(notes)),
        },
    )
    if write_file(cat, found) != text:
        raise ValueError(f"{cat.access_file} is not in the style that access.py writes")
    return found


# --- Live -----------------------------------------------------------------------------------


def attached(iam, cat: Catalog, name: str) -> list[str]:
    """Policy names attached to a role."""
    pages = iam.get_paginator("list_attached_role_policies").paginate(RoleName=cat.role(name))
    return [p["PolicyName"] for page in pages for p in page["AttachedPolicies"]]


def deny_policy(cat: Catalog, account: str, region: str, table: str, readers: list[str]) -> dict:
    """The policy on a table. The file above has the same one."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": DENY_SID,
                "Effect": "Deny",
                "Principal": "*",
                "Action": "dynamodb:*",
                "Resource": f"arn:aws:dynamodb:{region}:{account}:table/{cat.table_name(table)}",
                "Condition": {
                    "ArnEquals": {
                        "aws:PrincipalArn": [
                            f"arn:aws:iam::{account}:role/{cat.role(r)}" for r in sorted(readers)
                        ]
                    }
                },
            }
        ],
    }


def denied(ddb, cat: Catalog, account: str, table: str) -> tuple[set[str], bool]:
    """Which Lambdas a table shuts out, and whether its policy says only that."""
    arn = f"arn:aws:dynamodb:{ddb.meta.region_name}:{account}:table/{cat.table_name(table)}"
    try:
        policy = json.loads(ddb.get_resource_policy(ResourceArn=arn)["Policy"])
    except ddb.exceptions.ClientError as error:
        if error.response["Error"]["Code"] == "PolicyNotFoundException":
            return set(), True
        raise
    statements = policy["Statement"]
    found: set[str] = set()
    for s in statements if isinstance(statements, list) else [statements]:
        if s.get("Sid") == DENY_SID and s["Effect"] == "Deny":
            roles = s["Condition"]["ArnEquals"]["aws:PrincipalArn"]
            roles = roles if isinstance(roles, list) else [roles]
            names = {f"arn:aws:iam::{account}:role/{cat.role(r)}": r for r in cat.readers}
            found = {names[arn] for arn in roles if arn in names}
    own = deny_policy(cat, account, ddb.meta.region_name, table, sorted(found))
    return found, plain(statements) == plain(own["Statement"])


def plain(value: object) -> str:
    """AWS may return a list of one as a single value."""

    def flat(x):
        if isinstance(x, dict):
            return {k: flat(v) for k, v in x.items()}
        if isinstance(x, list):
            return flat(x[0]) if len(x) == 1 else sorted((flat(v) for v in x), key=str)
        return x

    return json.dumps(flat(value), sort_keys=True)


def current(iam, ddb, cat: Catalog, account: str, confirmed: dict[str, str]) -> Access:
    """What AWS says. The confirmations are only in the file, and come from the deployment."""
    policies = {cat.read_policy(t): t for t in cat.tables}
    allow = {
        f"{r}/{policies[name]}"
        for r in cat.readers
        for name in attached(iam, cat, r)
        if name in policies
    }
    deny = {f"{r}/{t}" for t in cat.tables for r in denied(ddb, cat, account, t)[0]}
    return Access(frozenset(allow), frozenset(deny), dict(confirmed))


def matrix(cat: Catalog, a: Access) -> str:
    """A table for people."""
    width = max(len(name) for name in (*cat.readers, *cat.tables)) + 4
    lines = ["".ljust(width) + "".join(t.ljust(width) for t in cat.tables)]
    for r in cat.readers:
        cells = []
        for t in cat.tables:
            has, shut = f"{r}/{t}" in a.allow, f"{r}/{t}" in a.deny
            cells.append(("CONFLICT" if shut else "yes") if has else "denied" if shut else "-")
        lines.append(r.ljust(width) + "".join(c.ljust(width) for c in cells))
    return "\n".join(line.rstrip() for line in lines)
