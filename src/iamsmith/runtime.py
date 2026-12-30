"""Where the agent runs: on Bedrock AgentCore (`main`) or in a Lambda (`handler`).

infra/agent.tf picks one. The agent is the same in both, and remembers only what is in its log.

AgentCore speaks plain HTTP to the agent's process on port 8080. Every session gets its own small
virtual machine, and the page starts a new session after every reset, so no process carries anything
from one round of the experiment to the next.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import agent
from .catalog import Catalog, load

MAX_BODY = 100_000


def server(answer: Callable[[dict], None], address: tuple[str, int]) -> ThreadingHTTPServer:
    """Take one request at a time and answer it in the background. The page follows along."""
    working, since = threading.Lock(), time.time()

    def work(request: dict) -> None:
        nonlocal since
        try:
            answer(request)
        finally:
            since = time.time()
            working.release()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/ping":
                return self._send(404, {"error": "not_found"})
            # "Busy" keeps AgentCore from ending the session while the agent is still working.
            status = "HealthyBusy" if working.locked() else "Healthy"
            self._send(200, {"status": status, "time_of_last_update": int(since)})

        def do_POST(self):
            nonlocal since
            size = int(self.headers.get("Content-Length", 0))
            if self.path != "/invocations" or size > MAX_BODY:
                return self._send(404, {"error": "not_found"})
            try:
                request = json.loads(self.rfile.read(size))
            except ValueError:
                request = None
            if not isinstance(request, dict):
                return self._send(400, {"error": "malformed"})
            if not working.acquire(blocking=False):
                return self._send(200, {"ok": False, "error": "busy"})
            since = time.time()
            threading.Thread(target=work, args=[request], daemon=True).start()
            self._send(200, {"ok": True})

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    return ThreadingHTTPServer(address, Handler)


class OwnLog:
    """Writes every step to the agent's log group, where the page and the agent find it."""

    def __init__(self, logs, cat: Catalog, stream: str = ""):
        self.logs, self.where = logs, {"logGroupName": cat.log_group("agent")}
        self.where["logStreamName"] = stream or uuid.uuid4().hex
        logs.create_log_stream(**self.where)

    def __call__(self, event: dict) -> None:
        line = {"timestamp": int(time.time() * 1000), "message": json.dumps(event)}
        self.logs.put_log_events(**self.where, logEvents=[line])


def _connect(cat: Catalog):
    """The model, the logs and the collector, all with the agent's own role."""
    import boto3

    from .models import BedrockModel

    session = boto3.Session()  # a new one, so that it looks up the role's keys now
    model = BedrockModel(session.get_credentials(), session.region_name, cat.model)
    functions = session.client("lambda")

    def ask_collector(question: dict) -> dict:
        payload = json.dumps(question).encode()
        reply = functions.invoke(FunctionName=cat.role("collector"), Payload=payload)
        if "FunctionError" in reply:
            raise RuntimeError("the collector failed. Its log says why")
        return json.loads(reply["Payload"].read())

    return model, session.client("logs"), ask_collector


def main() -> None:
    """On AgentCore.

    It starts this once, takes a snapshot, and begins every session from that copy. Whatever is made
    before the first message is old and shared by all sessions, so connect for each message.
    """
    cat = load()

    def answer(request: dict) -> None:
        model, logs, ask_collector = _connect(cat)
        agent.answer(model, request, ask_collector, logs, cat, OwnLog(logs, cat))

    server(answer, ("0.0.0.0", 8080)).serve_forever()  # noqa: S104 - inside its own machine


def handler(request: dict, context) -> None:
    """In a Lambda, which the page's server starts in the background once for every message.

    Lambda may deliver a request twice, and tries again after a crash. Every turn of the
    conversation has its own log stream, and CloudWatch lets only one of them create it.
    """
    cat = load()
    model, logs, ask_collector = _connect(cat)
    try:
        emit = OwnLog(logs, cat, f"{int(request['since'])}/{int(request['turn'])}")
    except logs.exceptions.ResourceAlreadyExistsException:
        print(json.dumps({"event": "already_started", "turn": request["turn"]}))
        return

    def seconds_left() -> float:
        return context.get_remaining_time_in_millis() / 1000

    agent.answer(model, request, ask_collector, logs, cat, emit, seconds_left)
