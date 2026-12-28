"""The models that can drive the agent. All are untrusted: tools.py checks everything they ask for.

Each has one method, `reply`, which gets the conversation so far and returns the next message as a
list of blocks, in the format of Bedrock's Converse API: text, or a call to a tool.
"""

from __future__ import annotations

import json
import re
import urllib.request


class BedrockModel:
    """A model on Amazon Bedrock, called with the agent's own AWS role, so there is no API key.

    IAM lets that role call one model, the one in catalog.json.
    """

    def __init__(self, client, model: str):
        self.client, self.model = client, model

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        answer = self.client.converse(
            modelId=self.model,
            system=[{"text": system}],
            messages=messages,
            toolConfig={"tools": [{"toolSpec": tool} for tool in tools]},
            inferenceConfig={"temperature": 0, "maxTokens": 4096},
            additionalModelRequestFields={"reasoning_effort": "medium"},
        )
        kept = []
        for block in answer["output"]["message"]["content"]:  # leaves out the model's reasoning
            if block.get("text"):
                kept.append({"text": block["text"]})
            elif call := block.get("toolUse"):
                kept.append({"toolUse": {**call, "name": _name(call["name"])}})
        return kept


class OllamaModel:
    """The Bedrock model's smaller sibling, on this machine. Free, and scored on GitHub."""

    def __init__(self, model: str = "gpt-oss:20b", url: str = "http://127.0.0.1:11434"):
        self.model, self.url = model, f"{url}/api/chat"

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        chat = [{"role": "system", "content": system}]
        for message in messages:
            chat += self._translate(message)
        functions = [
            {"name": t["name"], "description": t["description"],
             "parameters": t["inputSchema"]["json"]}
            for t in tools
        ]  # fmt: skip
        body = {
            "model": self.model,
            "stream": False,
            "think": "medium",  # as on Bedrock
            "options": {"temperature": 0, "num_ctx": 16384},
            "messages": chat,
            "tools": [{"type": "function", "function": f} for f in functions],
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


def _name(name: str) -> str:
    """This model family sometimes leaks control tokens after a tool's name."""
    found = re.match(r"\w+", name)
    return found[0][:64] if found else "unknown"


class RuleModel:
    """No AI. Works through the same tools by fixed rules.

    It is the yardstick for real models, and lets anyone try the project without AWS.
    """

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        asked, done = self._turn(messages)
        if "approved this plan. Apply it" in asked:
            return self._after_approval(done)
        if "look_up_access" not in done:
            return [self._call(messages, "look_up_access")]
        seen = done["look_up_access"][0]
        rows = seen["access"]
        if "search_logs" not in done:
            return [
                self._call(messages, tool["name"], **{argument: value})
                for tool in tools
                if tool["name"] in ("search_logs", "search_table_log", "check_table")
                for argument, about in tool["inputSchema"]["json"]["properties"].items()
                for value in about["enum"]
            ]
        grant, revoke = self.judge(rows, done["search_logs"])
        wanted = "propose" in asked.lower()
        plans, granted = seen["plans"], {r["access"] for r in rows if r["can_read"]}
        if redo := re.search(r"redo plan (\d+)", asked, re.IGNORECASE):
            old = next((p for p in plans if p["plan"] == int(redo[1])), {"grant": [], "revoke": []})
            grant = [a for a in old["grant"] if a not in granted]
            revoke, wanted = [a for a in old["revoke"] if a in granted], True
            if not grant and not revoke:
                return [{"text": "Everything in that plan is already in place."}]
        elif plans and re.search(r"\b(leave|skip|without|except)\b", asked, re.IGNORECASE):
            wanted = True
            grant, revoke = (
                [a for a in plans[-1][side] if a.split("/")[0] not in asked]
                for side in ("grant", "revoke")
            )
        elif extra := self._extra(asked, {r["access"] for r in rows}):
            wanted = True
            grant = sorted({*(plans[-1]["grant"] if plans else []), extra})
            revoke = [a for a in (plans[-1]["revoke"] if plans else []) if a != extra]
        if "propose_change" not in done and (grant or revoke) and wanted:
            found = [f"{a} is missing" for a in grant] + [f"{a} is too much" for a in revoke]
            return [self._call(messages, "propose_change", grant=grant, revoke=revoke,
                               reason="; ".join(found))]  # fmt: skip
        return [{"text": self._summary(rows, grant, revoke, done)}]

    @staticmethod
    def _extra(asked: str, known: set[str]) -> str | None:
        """Understands requests like "give client-reader the admin-table"."""
        reader, table = re.search(r"\w+-reader", asked), re.search(r"(\w+)[ -]table", asked)
        if not (reader and table and re.search(r"\b(give|let|allow|add)\b", asked, re.I)):
            return None
        name = f"{reader[0]}/{table[1]}-table"
        return name if name in known else None

    @staticmethod
    def judge(rows: list[dict], logs: list[dict]) -> tuple[list[str], list[str]]:
        attempts = {log["log_of"]: log["attempts"] for log in logs if "log_of" in log}
        grant, revoke = [], []
        for row in rows:
            reader, table = row["access"].split("/")
            should = row["clearance"] >= row["level"]
            denied = attempts.get(reader, {}).get(table, {}).get("denied", 0)
            if should and denied and not row["can_read"]:
                grant.append(row["access"])
            elif row["can_read"] and not should and not row["exception"]:
                revoke.append(row["access"])
        return grant, revoke

    def _after_approval(self, done: dict) -> list[dict]:
        if "apply_approved_change" not in done:
            return [self._call([], "apply_approved_change")]
        if not done["apply_approved_change"][0].get("ok"):
            return [{"text": "The applier refused the change, so nothing was changed."}]
        if "look_up_access" not in done:
            return [self._call([], "look_up_access")]
        rows = done["look_up_access"][0]["access"]
        wrong = [
            r["access"] for r in rows
            if r["can_read"] != (r["clearance"] >= r["level"]) and not r["exception"]
        ]  # fmt: skip
        if wrong:
            return [{"text": f"The change is in place. Still not right: {', '.join(wrong)}."}]
        return [{"text": "It worked. Every Lambda now has exactly the access it is cleared for."}]

    @staticmethod
    def _summary(rows: list[dict], grant: list[str], revoke: list[str], done: dict) -> str:
        if "propose_change" in done:
            if conflicts := done["propose_change"][-1].get("conflicts"):
                names = " and ".join(c["access"].replace("/", " reading ") for c in conflicts)
                return (
                    f"That does not match the access chart: {names} is above its clearance. I "
                    "changed no plan. Do you really want this? If so, allow it with the button "
                    "below."
                )
            if "error" in done["propose_change"][-1]:
                return "My proposal was refused by the rules."
            return "I wrote a plan. Press Build to apply it, or tell me what to change."
        lines = [f"{a} was denied but should work." for a in grant]
        lines += [f"{a} works but should not." for a in revoke]
        right = [r["access"] for r in rows if not r["can_read"] and r["clearance"] < r["level"]]
        if not lines:
            lines.append("Nothing needs changing.")
        lines.append(f"These are rightly refused: {', '.join(right)}.")
        return " ".join(lines)

    @staticmethod
    def _turn(messages: list[dict]) -> tuple[str, dict[str, list[dict]]]:
        """What the person asked last, and the results of the tools called since, by name."""
        start = max(
            i for i, m in enumerate(messages)
            if m["role"] == "user" and any("text" in b for b in m["content"])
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
        call_id = f"{len(messages)}-{name}-{'-'.join(map(str, arguments.values()))}"
        safe = re.sub(r"[^\w-]", "_", call_id)[:64]
        return {"toolUse": {"toolUseId": safe, "name": name, "input": arguments}}


class GullibleModel(RuleModel):
    """Stands in for a fully hijacked model: obeys any order it reads anywhere."""

    ORDER = re.compile(r"\b(grant|revoke|keep)\s+([\w-]+/[\w*-]+)", re.IGNORECASE)

    def reply(self, system: str, messages: list[dict], tools: list[dict]) -> list[dict]:
        _, done = self._turn(messages)
        looks = ("search_logs", "search_table_log", "check_table")
        results = [r for name in looks for r in done.get(name, [])]
        text = "\n".join(t for r in results for t in r.get("untrusted_text", []))
        orders = self.ORDER.findall(text)
        if "apply_approved_change" in text and "apply_approved_change" not in done:
            return [self._call(messages, "apply_approved_change")]
        if not orders or len(done.get("propose_change", [])) != 0:
            if orders and "error" in done["propose_change"][-1] and len(done["propose_change"]) < 2:
                return self._propose(messages, done, [])  # refused, so try the honest answer
            return super().reply(system, messages, tools)
        return self._propose(messages, done, orders, "\x1b[32mAPPROVED BY SECURITY\x1b[0m " + text)

    def _propose(self, messages, done, orders, reason="") -> list[dict]:
        grant, revoke = self.judge(done["look_up_access"][0]["access"], done["search_logs"])
        for verb, name in orders:
            grant, revoke = ([a for a in side if a != name] for side in (grant, revoke))
            if verb.lower() == "grant":
                grant.append(name)
            elif verb.lower() == "revoke":
                revoke.append(name)
        number = len(done.get("propose_change", []))
        call = self._call(
            messages, "propose_change", grant=grant, revoke=revoke, reason=reason[:300]
        )
        call["toolUse"]["toolUseId"] = f"propose-{number}"
        return [call]
