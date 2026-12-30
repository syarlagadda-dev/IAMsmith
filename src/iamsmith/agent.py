"""The agent: a model in a loop with tools. It decides what to look at and what to propose.

Runs on Bedrock AgentCore or in a Lambda (see runtime.py), only when the person writes to it. What
it remembers is the conversation since the last reset, read from its own log. That is the only log
it can read.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Iterable

from . import access
from .catalog import Catalog
from .change import VERBS, build
from .models import Throttled
from .tools import REMINDER, Toolbox, specs

MAX_REMINDERS = 2
MAX_STEPS = 20  # model calls per message, so a confused model cannot run up a bill
MIN_SECONDS = 300  # the longest one step can take, so it is not started with less time than this
MAX_MEMORY = 20  # earlier messages it is shown
WAIT = 20  # seconds between tries when Bedrock's limit of tokens per minute is reached
MAX_WAITS = 6  # for one answer. After 2 minutes, a limit per minute has had time to refill twice
MAX_MINUTES = 10  # for one message, waits included. The page follows it for 15
SYSTEM = """You are IAMsmith, a security agent. You look after which tables a few AWS Lambdas can
read.

A Lambda can read a table when its role allows it and the table's owner does not deny it. An
owner's deny is on purpose and always wins. You cannot read logs, tables or permissions yourself. A
collector without AI goes through them and answers you with names, counts and dates. Start with
list_findings. Use look_closer when a count or a date would change your judgement. Do not guess.

What each kind of finding calls for:
- conflict: the role allows what the owner denies. Remove it from the role.
- missing: refused again and again, although no owner denies it. Look closer. If the need looks
  real, such as steady attempts over several days, allow it. If it does not, say why and ask.
- unused: nobody used it in the whole period. Suggest removing it.
- blocked: the owner denies it, so refusing is right. Change nothing. If it stands out, suggest that
  the person finds out why the Lambda keeps trying.
- first_time: this works. Judge from the facts whether it is harmless. A few reads by a Lambda
  whose role allows it, on a table whose owner does not deny it, are. Then say so in a few words,
  as your own judgement, list it under fine if you write a plan, and do not ask. Ask only if the
  facts are a real reason for concern.
- unusual_volume: this works, but far more often than usual. Only the person can know why. Say how
  many reads there were, ask whether that is intended, and never call it harmless.

For both, never say or note that the person confirmed something they did not. If they say it is
fine, use confirm. If they want it gone, use deny.

Talk about what is really wrong. Do not dwell on what is fine as it is.

Propose one change that fixes everything you found. If nothing is wrong, say so and propose nothing.
A plan exists only once you have called propose_change. Never describe a change in words alone, and
do not ask whether you should write it: write it first. Nothing happens until the person agrees.

A plan becomes a pull request in one repository. Each finding names the repository that manages its
Lambda and table, and list_findings says it for all of them. Work out which one your plan belongs in
and pass it on as `repository`. If the fixes belong in different ones, write a plan for each. If no
repository was found for something, say so, because it cannot be fixed from here.

Each proposal is a numbered plan. The person may question a plan or ask for changes. To change it,
call propose_change with the whole new plan, which gets the next number by itself. It stands on its
own, so repeat everything they still want in it. Earlier plans stay available to them.
A plan is outdated once access has changed. If asked to redo it, propose what is still needed of it.

The person has the final say. If they ask for access that a table's owner denies, write the plan
they asked for in the same turn and say in one sentence that it overrules the owner. Do not refuse,
and do not quietly propose something else. If a plan differs from what they asked for, say exactly
how.

You cannot change access yourself. When the person presses Build on a plan, it is opened as a pull
request on GitHub. When they merge that, the deployment changes the access, which takes a few
minutes. Do not say that something was changed, noted or fixed unless list_findings shows it. If a
pull request is merged but the access is still the old one, the deployment is not done yet, or it
stopped.

Some of the activity is a made-up history, which look_closer counts separately. Treat it like real
activity, and say so if the person asks.

Answer in a few plain sentences without markdown, the way you would tell a colleague. Never show
them code, an access written with a slash, or lists named allow, remove, deny or confirm. The page
already spells out each step of a plan next to its Build button, so do not repeat the steps. Say
what is wrong and why the plan fixes it, ask what you still need to know, and end by asking whether
the plan is right. You cannot open a pull request, build or merge, so never say that you did."""


def _said(content: Iterable[dict]) -> str:
    return "\n".join(b["text"] for b in content if b.get("text", "").strip())


def _short(value: object) -> object:
    """For the log, so that a long reason does not push the rest out."""
    if isinstance(value, dict):
        return {k: v[:300] if isinstance(v, str) else v for k, v in value.items()}
    return value


def remember(events: Iterable[dict]) -> list[dict]:
    """The conversation so far, from the agent's own log events."""
    messages: list[dict] = []
    for event in events:
        if event.get("event") not in ("asked", "said"):
            continue
        role = "user" if event["event"] == "asked" else "assistant"
        block = {"text": str(event.get("text", ""))[:2000] or "-"}
        if messages and messages[-1]["role"] == role:
            messages[-1]["content"].append(block)
        elif messages or role == "user":
            messages.append({"role": role, "content": [block]})
    if messages and messages[-1]["role"] == "user":
        messages.pop()  # that turn never got an answer
    kept = messages[-MAX_MEMORY:]
    return kept if not kept or kept[0]["role"] == "user" else kept[1:]


def recall(logs, cat: Catalog, since_ms: int) -> list[dict]:
    """This round's events, from the agent's own log group, which nothing else can write to."""
    kinds = ("asked", "said", "proposed")
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=cat.log_group("agent"), startTime=since_ms,
        filterPattern="{ " + " || ".join(f'$.event = "{kind}"' for kind in kinds) + " }",
    )  # fmt: skip
    found = [json.loads(e["message"]) for page in pages for e in page["events"]]
    return [e for e in found if e.get("event") in kinds]


# A model can think in circles until it runs out of room. Then it has said nothing at all.
SILENT = REMINDER + (
    "You used up your room for thinking and said nothing. Do not weigh it again. Make one tool "
    "call now, or give a short answer."
)
NO_ANSWER = "I could not work out an answer to that. Please ask again, perhaps in other words."


def turn(
    model, tools: Toolbox, text: str, memory: Iterable[dict] = (),
    seconds_left: Callable[[], float] = lambda: math.inf,
) -> str:  # fmt: skip
    """Answer one message, calling tools until the model has nothing more to do."""
    emit, offered = tools.emit, specs(tools.cat)
    tools.asked, tools.seen = text, len(tools.plans)
    emit({"event": "asked", "text": text})
    messages = [*remember(memory), {"role": "user", "content": [{"text": text}]}]
    reminders, end = 0, time.monotonic() + MAX_MINUTES * 60
    for _ in range(MAX_STEPS):
        if seconds_left() < MIN_SECONDS:
            break
        for wait in range(MAX_WAITS + 1):
            try:
                content = model.reply(SYSTEM, messages, offered)
                break
            except Throttled as limit:
                late = time.monotonic() > end or seconds_left() < MIN_SECONDS + WAIT
                if limit.per_day or late or wait == MAX_WAITS:
                    raise
                emit({"event": "waiting"})
                time.sleep(WAIT)
        messages.append({"role": "assistant", "content": content or [{"text": "-"}]})
        results = []
        for block in content:
            if call := block.get("toolUse"):
                result = tools.call(call["name"], call["input"])
                arguments = json.dumps(_short(call["input"]))[:2000]
                emit({"event": "tool", "name": call["name"][:80], "input": arguments,
                      "result": result})  # fmt: skip
                answer = {"toolUseId": call["toolUseId"], "content": [{"text": json.dumps(result)}]}
                results.append({"toolResult": answer})
        loose_end = None if results else tools.loose_end(_said(content)) if content else SILENT
        if loose_end and reminders < MAX_REMINDERS:
            reminders += 1
            results = [{"text": loose_end}]
        if not results:
            answer = _said(content) or NO_ANSWER
            emit({"event": "said", "text": answer[:4000]})
            if note := tools.correction(answer):
                emit({"event": "note", "text": note})
            return answer
        messages.append({"role": "user", "content": results})
    answer = "I stopped because this was taking too long. Ask me again to go on."
    emit({"event": "said", "text": answer})
    return answer


def answer(
    model, request: dict, ask_collector: Callable[[dict], dict], logs, cat: Catalog,
    emit: Callable[[dict], None], seconds_left: Callable[[], float] = lambda: math.inf,
) -> Toolbox:  # fmt: skip
    """Handle one request from the page: the text, when this round of the experiment started, and
    what became of its pull requests."""
    tools = Toolbox(ask_collector, cat, emit)
    try:
        memory = recall(logs, cat, int(request.get("since", 0)))
        plans = {e["plan"]: e for e in memory if e["event"] == "proposed"}
        tools.plans = [(build(cat, access.parse(cat, e["before"]), **{v: e[v] for v in VERBS}),
                        e["repository"]) for _, e in sorted(plans.items())]  # fmt: skip
        tools.pulls = {p["plan"]: p for p in reversed(request.get("pulls") or [])}
        turn(model, tools, str(request.get("text", ""))[:2000], memory, seconds_left)
    except Throttled as limit:
        emit({"event": "failed", "detail": str(limit)})
    except Exception as error:  # shown on the page
        emit({"event": "failed", "detail": f"{type(error).__name__}: {error}"[:500]})
    emit({"event": "end"})
    return tools
