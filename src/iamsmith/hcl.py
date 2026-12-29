"""Reads just enough Terraform to know what its resources are called in AWS.

Names are rarely written out. They are built from locals, variables, JSON files and loops, as in
`name = "${local.prefix}-${each.key}"`. This works them out from the code alone. It runs nothing and
asks AWS nothing. What it cannot work out it leaves out, and it never guesses.
"""

from __future__ import annotations

import itertools
import json
import posixpath
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

BLANK = re.compile(r"(?:[ \t\r]+|#[^\n]*|//[^\n]*|/\*.*?\*/)+", re.DOTALL)
WORD = re.compile(r"[A-Za-z_][\w-]*")
NUMBER = re.compile(r"\d+(?:\.\d+)?")
HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)\n.*?\n[ \t]*\1(?=\n|$)", re.DOTALL)
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
MAX_DEPTH = 40


class Unknown(Exception):
    """Cannot be worked out from the code alone."""


Token = tuple[str, object]  # ("word" | "number" | "text" | "mark" | "odd", value)
NEWLINE: Token = ("mark", "\n")


# --- Text to tokens ---------------------------------------------------------------------------


def _text(code: str, at: int) -> tuple[list, int]:
    """A quoted string from its first character: pieces of text, and the tokens of each `${}`."""
    parts, piece = [], ""
    while at < len(code) and code[at] not in '"\n':
        if code[at] == "\\":
            piece, at = piece + ESCAPES.get(code[at + 1 : at + 2], ""), at + 2
        elif code.startswith(("$${", "%%{"), at):
            piece, at = piece + code[at + 1 : at + 3], at + 3
        elif code.startswith(("${", "%{"), at):
            inner, end = _tokens(code, at + 2, inside=True)
            parts += [piece, inner if code[at] == "$" else [("odd", "%{")]]
            piece, at = "", end
        else:
            piece, at = piece + code[at], at + 1
    if code[at : at + 1] != '"':
        raise Unknown("a string without an end")
    return [*parts, piece], at + 1


def _tokens(code: str, at: int = 0, inside: bool = False) -> tuple[list[Token], int]:
    found, depth = [], 0
    while at < len(code):
        if blank := BLANK.match(code, at):
            at = blank.end()
        elif word := WORD.match(code, at):
            found.append(("word", word[0]))
            at = word.end()
        elif number := NUMBER.match(code, at):
            found.append(("number", float(number[0]) if "." in number[0] else int(number[0])))
            at = number.end()
        elif code[at] == '"':
            parts, at = _text(code, at + 1)
            found.append(("text", parts))
        elif heredoc := HEREDOC.match(code, at):
            found.append(("odd", "<<"))
            at = heredoc.end()
        else:
            mark, at = code[at], at + 1
            if inside and mark == "}" and not depth:
                return found, at
            depth += (mark in "{[(") - (mark in "}])")
            found.append(("mark", mark))
    if inside:
        raise Unknown("a ${ without an end")
    return found, at


# --- Tokens to blocks -------------------------------------------------------------------------


@dataclass
class Block:
    """`resource "aws_iam_role" "reader" { ... }`. Values stay tokens until somebody needs them."""

    labels: list[str]
    values: dict[str, list[Token]] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)


def _until_line_ends(tokens: list[Token], at: int) -> int:
    depth = 0
    while at < len(tokens) and (depth or tokens[at] not in (NEWLINE, ("mark", "}"))):
        if tokens[at][0] == "mark":
            depth += (tokens[at][1] in "{[(") - (tokens[at][1] in "}])")
        at += 1
    return at


def _body(tokens: list[Token], at: int, into: Block) -> int:
    while at < len(tokens):
        kind, value = tokens[at]
        if (kind, value) == ("mark", "}"):
            return at + 1
        if (kind, value) == NEWLINE:
            at += 1
            continue
        if kind != "word":
            raise Unknown("not the start of a line of Terraform")
        labels, at = [value], at + 1
        while at < len(tokens) and tokens[at][0] in ("word", "text"):
            label = tokens[at][1]
            labels.append(label if isinstance(label, str) else "".join(map(str, label)))
            at += 1
        if tokens[at : at + 1] == [("mark", "=")]:
            end = _until_line_ends(tokens, at + 1)
            into.values[value], at = tokens[at + 1 : end], end
        elif tokens[at : at + 1] == [("mark", "{")]:
            into.blocks.append(block := Block(labels))
            at = _body(tokens, at + 1, block)
        else:
            raise Unknown(f"cannot read what follows {value}")
    return at


def parse(code: str) -> Block:
    file = Block([])
    try:
        _body(_tokens(code)[0], 0, file)
    except (Unknown, RecursionError):
        pass  # what came before the odd part still counts
    return file


# --- Working out values -----------------------------------------------------------------------


def _union(*sets: list) -> list:
    return sorted({item for one in sets for item in one})


FUNCTIONS = {
    "concat": lambda *lists: [x for one in lists for x in one],
    "format": lambda text, *values: text % values,
    "join": lambda by, items: by.join(items),
    "jsondecode": json.loads,
    "keys": sorted,
    "lower": str.lower,
    "merge": lambda *maps: {k: v for one in maps for k, v in one.items()},
    "replace": lambda text, old, new: text.replace(old, new),
    "setunion": _union,
    "tolist": list,
    "toset": _union,
    "upper": str.upper,
}


class Module:
    """One folder of Terraform. Modules that it calls are not followed."""

    def __init__(self, folder: str, files: Mapping[str, str]):
        self.folder, self.files = folder, files
        self.locals: dict[str, list[Token]] = {}
        self.variables: dict[str, list[Token]] = {}
        self.resources: list[tuple[str, Block]] = []
        mine = sorted(path for path in files if posixpath.dirname(path) == folder)
        for path in (p for p in mine if p.endswith(".tf")):
            for block in parse(files[path]).blocks:
                kind = block.labels[0]
                if kind == "locals":
                    self.locals |= block.values
                elif kind == "variable" and "default" in block.values:
                    self.variables[block.labels[1]] = block.values["default"]
                elif kind == "resource" and len(block.labels) == 3:
                    self.resources.append((path, block))
        for path in mine:
            if posixpath.basename(path) == "terraform.tfvars" or path.endswith(".auto.tfvars"):
                self.variables |= parse(files[path]).values

    def names(self, kinds: Mapping[str, str]) -> Iterator[tuple[str, str, str]]:
        """One value of every resource of these kinds, with the file and the address."""
        for path, block in self.resources:
            _, kind, label = block.labels
            if kinds.get(kind) not in block.values:
                continue
            for key, each in self.copies(block):
                try:
                    name = self.value(block.values[kinds[kind]], each)
                except Unknown:
                    continue
                yield str(name), path, f"{kind}.{label}{key}"

    def copies(self, block: Block) -> list[tuple[str, dict]]:
        """One entry for each resource that `for_each` or `count` makes of a block."""
        try:
            if "for_each" in block.values:
                over = self.value(block.values["for_each"], {})
                pairs = over.items() if isinstance(over, dict) else ((k, k) for k in over)
                return [(f'["{k}"]', {"each": {"key": k, "value": v}}) for k, v in pairs]
            if "count" in block.values:
                many = min(int(self.value(block.values["count"], {})), 100)
                return [(f"[{n}]", {"count": {"index": n}}) for n in range(many)]
        except (Unknown, TypeError, ValueError):
            return []
        return [("", {})]

    def value(self, tokens: list[Token], scope: dict, depth: int = 0) -> object:
        if depth > MAX_DEPTH:
            raise Unknown("goes round in circles")
        reader = _Expression(self, [t for t in tokens if t != NEWLINE], scope, depth + 1)
        try:
            found = reader.read()
        except (TypeError, ValueError, KeyError, IndexError, AttributeError) as error:
            raise Unknown(str(error)) from error
        if reader.at != len(reader.tokens):
            raise Unknown("more than this can work out")
        return found


class _Expression:
    def __init__(self, module: Module, tokens: list[Token], scope: dict, depth: int):
        self.module, self.tokens, self.scope, self.depth, self.at = module, tokens, scope, depth, 0

    def _next(self) -> Token:
        self.at += 1
        return self.tokens[self.at - 1]

    def _skip(self, mark: str) -> bool:
        there = self.tokens[self.at : self.at + 1] == [("mark", mark)]
        self.at += there
        return there

    def _must(self, mark: str) -> None:
        if not self._skip(mark):
            raise Unknown(f"no {mark} where one belongs")

    def read(self) -> object:
        kind, value = self._next()
        if kind == "number":
            found = value
        elif kind == "text":
            found = "".join(p if isinstance(p, str) else self._inside(p) for p in value)
        elif kind == "word":
            found = self._word(value)
        elif value == "[":
            found = list(self._list("]"))
        elif value == "{":
            found = self._object()
        elif value == "(":
            found = self.read()
            self._must(")")
        else:
            raise Unknown(f"cannot work out {value}")
        while True:
            if self._skip("."):
                found = found[self._next()[1]]
            elif self._skip("["):
                found = found[self.read()]
                self._must("]")
            else:
                return found

    def _inside(self, tokens: list[Token]) -> str:
        found = self.module.value(tokens, self.scope, self.depth)
        if type(found) not in (str, int, float):
            raise Unknown("not text")
        return str(found)

    def _list(self, end: str) -> Iterator[object]:
        while not self._skip(end):
            yield self.read()
            if not self._skip(","):
                self._must(end)
                return

    def _object(self) -> dict:
        found = {}
        while not self._skip("}"):
            kind, key = self._next()
            if kind == "text":
                key = "".join(p if isinstance(p, str) else self._inside(p) for p in key)
            if kind not in ("word", "text") or not (self._skip("=") or self._skip(":")):
                raise Unknown("a loop, or a key that is worked out")
            found[key] = self.read()
            self._skip(",")
        return found

    def _word(self, word: str) -> object:
        module = self.module
        if word in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[word]
        if self._skip("("):
            arguments = list(self._list(")"))
            if word == "file":
                return module.files[posixpath.normpath(arguments[0])]
            return FUNCTIONS[word](*arguments)
        if word in ("each", "count"):
            return self.scope[word]
        if word in ("local", "var", "path"):
            self._must(".")
            name = self._next()[1]
            if word == "path":
                return {"module": module.folder or "."}[name]
            known = module.locals if word == "local" else module.variables
            return module.value(known[name], {}, self.depth)
        return self._reference(word)

    def _reference(self, kind: str) -> object:
        """Such as `aws_iam_role.reader["dev-reader"].name`, if the code says what that is."""
        self._must(".")
        label, key = self._next()[1], ""
        if self._skip("["):
            wanted = self.read()
            key = f'["{wanted}"]' if isinstance(wanted, str) else f"[{wanted}]"
            self._must("]")
        self._must(".")
        value = self._next()[1]
        for _, block in self.module.resources:
            if block.labels[1:] == [kind, label] and value in block.values:
                scope = dict(self.module.copies(block))[key]
                return self.module.value(block.values[value], scope, self.depth)
        raise Unknown(f"{kind}.{label}.{value} is known only to AWS")


def names(files: Mapping[str, str], kinds: Mapping[str, str]) -> Iterator[tuple[str, str, str]]:
    """Every resource of these kinds in a repository: the value asked for, its file, its address."""
    folders = sorted({posixpath.dirname(path) for path in files if path.endswith(".tf")})
    return itertools.chain.from_iterable(Module(f, files).names(kinds) for f in folders)
