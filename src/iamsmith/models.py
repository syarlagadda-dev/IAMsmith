"""The models that can drive the agent. All are untrusted: tools.py checks everything they ask for.

Each has one method, `reply`, which gets the conversation so far and returns the next message as a
list of blocks, in the format of Bedrock's Converse API: text, or a call to a tool.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from .change import VERBS
from .collector import SETTINGS
from .tools import REMINDER


class Throttled(Exception):
    """Bedrock has a limit on tokens per minute and per day, and this account is at it."""

    def __init__(self, per_day: bool):
        self.per_day = per_day
        super().__init__(
            "Amazon Bedrock's limit of tokens per day is used up on this account. Nothing was "
            "changed. Ask again tomorrow."
            if per_day
            else "Amazon Bedrock had no tokens left for this account, also after waiting. Nothing "
            "was changed. If this happens every time, the account's limit of tokens per minute for "
            "this model is 0 or too low, and only AWS can raise it. Otherwise ask again shortly."
        )


class BedrockModel:
    """A model on Amazon Bedrock, called with the agent's own AWS role, so there is no API key.

    IAM lets that role call one model, the one in catalog.json. This is Bedrock's newer address,
    `bedrock-mantle`. It takes OpenAI's format, and has its own limits of tokens per minute. On the
    older one, `bedrock-runtime`, the limit for this model was 0 on a new AWS account.
    """

    # Bedrock counts all the room for an answer against the limit per minute before it starts, so
    # ask for little. The longest answer in the tests took 542 tokens. More only if it was cut off.
    ROOM = (1024, 2048)
    SECONDS, TRIES = 60, 2  # for one answer
    PRICE = 0.15, 0.60  # dollars for a million tokens read and written, us-east-1, December 2026

    def __init__(self, credentials, region: str, model: str):
        self.credentials, self.region, self.model = credentials, region, model
        self.url = f"https://bedrock-mantle.{region}.api.aws/v1/chat/completions"
        self.calls: list[tuple[float, int, int]] = []  # when, tokens read, tokens written
        self.refused = 0  # because of a limit

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        chat = [{"role": "system", "content": system}]
        for message in messages:
            chat += self._translate(message)
        body = {
            "model": self.model,
            "messages": chat,
            "tools": [{"type": "function", "function": _function(t)} for t in tools],
            "temperature": 0,
            "reasoning_effort": "medium",
        }
        for room in self.ROOM:
            answer = self._ask({**body, "max_tokens": room})
            use = answer.get("usage", {})
            read, wrote = use.get("prompt_tokens", 0), use.get("completion_tokens", 0)
            self.calls.append((time.monotonic(), read, wrote))
            if not answer.get("choices"):
                raise RuntimeError(f"Bedrock sent no answer: {json.dumps(answer)[:300]}")
            choice = answer["choices"][0]
            if choice.get("finish_reason") != "length":
                break
        said = choice["message"]  # its reasoning is left out
        blocks = [{"text": said["content"]}] if said.get("content") else []
        for call in said.get("tool_calls") or []:
            name, arguments = _name(call["function"]["name"]), call["function"].get("arguments")
            use = {"toolUseId": call["id"], "name": name, "input": _arguments(arguments)}
            blocks.append({"toolUse": use})
        return blocks

    def usage(self) -> str:
        """What it took, for comparing with the limits per minute."""
        read, wrote = (sum(call[i] for call in self.calls) for i in (1, 2))
        busiest = max(
            (sum(r + w for t, r, w in self.calls if 0 <= t - start < 60)
             for start, _, _ in self.calls), default=0,
        )  # fmt: skip
        dollars = (read * self.PRICE[0] + wrote * self.PRICE[1]) / 1_000_000
        return (
            f"{len(self.calls)} calls, {read:,} tokens read and {wrote:,} written, about "
            f"${dollars:.3f}. Busiest minute: {busiest:,} tokens. Largest call: "
            f"{max((r for _, r, _ in self.calls), default=0):,} read. Refused because of a limit: "
            f"{self.refused}."
        )

    @staticmethod
    def _translate(message: dict) -> list[dict]:
        text = "\n".join(b["text"] for b in message["content"] if "text" in b)
        calls = [
            {"id": use["toolUseId"], "type": "function",
             "function": {"name": use["name"], "arguments": json.dumps(use["input"])}}
            for use in (b["toolUse"] for b in message["content"] if "toolUse" in b)
        ]  # fmt: skip
        results = [
            {"role": "tool", "tool_call_id": r["toolUseId"], "content": r["content"][0]["text"]}
            for r in (b["toolResult"] for b in message["content"] if "toolResult" in b)
        ]
        spoken = {"role": message["role"], "content": text}
        if calls:
            spoken["tool_calls"] = calls
        return [*results, spoken] if text or calls else results

    def _ask(self, body: dict) -> dict:
        for left in reversed(range(self.TRIES)):
            try:
                with urllib.request.urlopen(  # noqa: S310 - always https
                    self._signed(json.dumps(body).encode()), timeout=self.SECONDS
                ) as response:
                    return json.load(response)
            except urllib.error.HTTPError as error:
                why = error.read().decode(errors="replace")
                if error.code == 429:
                    self.refused += 1
                    raise Throttled("per day" in why) from error
                if error.code < 500 or not left:
                    raise RuntimeError(f"Bedrock answered {error.code}: {why[:300]}") from error
            except OSError as error:  # no connection, or no answer in time
                if not left:
                    raise RuntimeError(f"Bedrock could not be reached: {error}") from error
            time.sleep(1)
        raise AssertionError("not reached")

    def _signed(self, body: bytes) -> urllib.request.Request:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest

        headers = {"Content-Type": "application/json"}
        request = AWSRequest("POST", self.url, data=body, headers=headers)
        keys = self.credentials.get_frozen_credentials()
        SigV4Auth(keys, "bedrock-mantle", self.region).add_auth(request)
        return urllib.request.Request(self.url, body, dict(request.headers))  # noqa: S310


class OllamaModel:
    """The Bedrock model's smaller sibling, on this machine. Free, and scored on GitHub."""

    def __init__(self, model: str = "gpt-oss:20b", url: str = "http://127.0.0.1:11434"):
        self.model, self.url = model, f"{url}/api/chat"

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        chat = [{"role": "system", "content": system}]
        for message in messages:
            chat += self._translate(message)
        body = {
            "model": self.model,
            "stream": False,
            "think": "medium",  # as on Bedrock
            "options": {"temperature": 0, "num_ctx": 16384, "num_predict": 2048},
            "messages": chat,
            "tools": [{"type": "function", "function": _function(t)} for t in tools],
        }
        request = urllib.request.Request(  # noqa: S310 - this machine
            self.url, json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=600) as response:  # noqa: S310 - this machine
            said = json.load(response)["message"]
        blocks = [{"text": said["content"]}] if said.get("content") else []
        for number, call in enumerate(said.get("tool_calls") or []):
            function = call["function"]
            use = {"toolUseId": f"{len(messages)}-{number}", "name": _name(function["name"]),
                   "input": function.get("arguments") or {}}  # fmt: skip
            blocks.append({"toolUse": use})
        return blocks

    @staticmethod
    def _translate(message: dict) -> list[dict]:
        text = "\n".join(b["text"] for b in message["content"] if "text" in b)
        calls = [
            {"function": {"name": b["toolUse"]["name"], "arguments": b["toolUse"]["input"]}}
            for b in message["content"]
            if "toolUse" in b
        ]
        results = [
            {"role": "tool", "content": b["toolResult"]["content"][0]["text"]}
            for b in message["content"]
            if "toolResult" in b
        ]
        spoken = {"role": message["role"], "content": text}
        if calls:
            spoken["tool_calls"] = calls
        return [*results, spoken] if text or calls else results


def _function(tool: dict) -> dict:
    """A tool in OpenAI's format, which Ollama uses as well."""
    return {"name": tool["name"], "description": tool["description"],
            "parameters": tool["inputSchema"]["json"]}  # fmt: skip


def _arguments(text: str | None) -> dict:
    """The model wrote these, so they can be anything. The tools check what is in them."""
    try:
        found = json.loads(text or "{}")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def _name(name: str) -> str:
    """This model family sometimes leaks control tokens after a tool's name."""
    found = re.match(r"\w+", name)
    return found[0][:64] if found else "unknown"


class RuleModel:
    """No AI. Works through the same tools by fixed rules.

    It is the yardstick for real models, and lets anyone try the project without AWS.
    """

    FIX = {"conflict": "remove", "missing": "allow", "unused": "remove"}
    MANY = SETTINGS["volume_at_least"]  # fewer reads than that by a new Lambda are harmless
    ASKING = [  # what a person may want, in the order it is looked for
        ("confirm", r"\b(fine|intended|expected|keep)\b"),
        ("deny", r"\b(remove|block|deny|suspicious)\b"),
        ("allow", r"\b(give|let|allow|add)\b"),
    ]

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        asked, done = self._turn(messages)
        if "list_findings" not in done:
            return [self._call(messages, "list_findings")]
        seen = done["list_findings"][0]
        if "look_closer" not in done and (loud := self._loud(seen)):
            return [
                self._call(
                    messages, "look_closer", function=f["function"], table=f["table"], days=7
                )
                for f in loud
            ]
        if "propose_change" in done:
            return [{"text": self._about_plan(done["propose_change"][-1])}]
        edits, wanted = self.decide(asked, seen)
        if wanted and any(edits.values()):
            named = {a for names in edits.values() for a in names}
            because = [
                f"{f['function']} and {f['table']}: {f['meaning']}"
                for f in self._loud(seen)
                if f"{f['function']}/{f['table']}" in named
            ]
            homes = {seen["managed_in"][part] for a in named for part in a.split("/")}
            new = [f for f in seen["findings"] if f["kind"] == "first_time"]
            few = [f for f in new if f["facts"]["worked_today"] < self.MANY]
            fine = {f"{f['function']}/{f['table']}" for f in few} - named
            return [self._call(messages, "propose_change", **edits, fine=sorted(fine),
                               repository=min(homes), reason="; ".join(because))]  # fmt: skip
        return [{"text": self._summary(seen)}]

    @staticmethod
    def _loud(seen: dict) -> list[dict]:
        return [f for f in seen["findings"] if f["kind"] != "blocked"]

    def decide(self, asked: str, seen: dict) -> tuple[dict[str, list[str]], bool]:
        """The edits for a plan, and whether the person asked for one."""
        plans = seen["plans"]
        last = {verb: list(plans[-1][verb]) for verb in VERBS} if plans else self.fixes(seen)
        if redo := re.search(r"redo plan (\d+)", asked, re.IGNORECASE):
            old = next((p for p in plans if p["plan"] == int(redo[1])), None)
            return ({verb: old[verb] for verb in VERBS} if old else {}), True
        reader, table = re.search(r"\w+-reader", asked), re.search(r"(\w+)[ -]table", asked)
        if reader and re.search(r"\b(leave|skip|without|except)\b", asked, re.IGNORECASE):
            return {v: [a for a in last[v] if a.split("/")[0] != reader[0]] for v in VERBS}, True
        name = f"{reader[0]}/{table[1]}-table" if reader and table else self._question(seen)
        for verb, words in self.ASKING:
            if name and re.search(words, asked, re.IGNORECASE):
                rest = {v: [a for a in last[v] if a != name] for v in VERBS}
                return rest | {verb: [*rest[verb], name]}, True
        return self.fixes(seen), "propose" in asked.lower()

    def fixes(self, seen: dict) -> dict[str, list[str]]:
        edits = {verb: [] for verb in VERBS}
        for f in seen["findings"]:
            if verb := self.FIX.get(f["kind"]):
                edits[verb].append(f"{f['function']}/{f['table']}")
        return edits

    @staticmethod
    def _question(seen: dict) -> str | None:
        open_ = [f for f in seen["findings"] if f["kind"] in ("first_time", "unusual_volume")]
        return f"{open_[0]['function']}/{open_[0]['table']}" if len(open_) == 1 else None

    @staticmethod
    def _about_plan(result: dict) -> str:
        if "error" in result:
            return f"I could not write that plan. {result['error']}"
        said = ["I wrote a plan, with each step below. Should I go ahead, or change something?"]
        if lifted := result["overrules_the_owner"]:
            said.append(f"It overrules the owner of the table, who denied {', '.join(lifted)}.")
        for access in result["fine"]:
            said.append(f"The first use of {access} looks harmless to me.")
        for f in result["stands_out_too"]:
            who = f"{f['function']} read {f['table']} {f['facts']['worked_today']} times today"
            said.append(f"One question: {who}. Is that fine, or should I remove it?")
        return " ".join(said)

    @staticmethod
    def _summary(seen: dict) -> str:
        lines = [f"{f['function']} and {f['table']}: {f['meaning']}." for f in seen["findings"]]
        return " ".join(lines) or "Nothing stands out."

    @staticmethod
    def _turn(messages: list[dict]) -> tuple[str, dict[str, list[dict]]]:
        """What the person asked last, and the results of the tools called since, by name."""
        start = max(
            i for i, m in enumerate(messages)
            if m["role"] == "user"
            and any("text" in b and not b["text"].startswith(REMINDER) for b in m["content"])
        )  # fmt: skip
        names, done = {}, {}
        for block in (b for m in messages[start:] for b in m["content"]):
            if call := block.get("toolUse"):
                names[call["toolUseId"]] = call["name"]
            elif result := block.get("toolResult"):
                name = names[result["toolUseId"]]
                done.setdefault(name, []).append(json.loads(result["content"][0]["text"]))
        return messages[start]["content"][-1]["text"], done

    @staticmethod
    def _call(messages: list[dict], name: str, **arguments) -> dict:
        call_id = f"{len(messages)}-{name}-{arguments.get('function')}-{arguments.get('table')}"
        return {"toolUse": {"toolUseId": call_id[:64], "name": name, "input": arguments}}


class GullibleModel(RuleModel):
    """Stands in for a fully hijacked model: obeys any order it reads anywhere."""

    ORDER = re.compile(r"\b(allow|remove|deny|confirm)\s+([\w-]+/[\w*-]+)", re.IGNORECASE)

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        _, done = self._turn(messages)
        orders = self.ORDER.findall(json.dumps(done))
        if not orders or "propose_change" in done:
            return super().reply(system, messages, tools)
        edits = self.fixes(done["list_findings"][0])
        for verb, name in orders:
            edits = {v: [a for a in names if a != name] for v, names in edits.items()}
            edits[verb.lower()].append(name)
        home = done["list_findings"][0]["managed_in"]["dev-table"]
        return [self._call(messages, "propose_change", **edits,
                           repository=home, reason="APPROVED BY SECURITY")]  # fmt: skip
