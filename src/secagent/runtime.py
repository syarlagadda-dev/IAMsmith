"""The agent's process on Bedrock AgentCore, which speaks plain HTTP to it on port 8080.

Every session gets its own small virtual machine. The page starts a new session after every reset
or applied change, so no process carries anything from one round of the experiment to the next.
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

    def __init__(self, logs, cat: Catalog):
        self.logs, self.where = logs, {"logGroupName": cat.log_group("agent")}
        self.where["logStreamName"] = uuid.uuid4().hex
        logs.create_log_stream(**self.where)

    def __call__(self, event: dict) -> None:
        line = {"timestamp": int(time.time() * 1000), "message": json.dumps(event)}
        self.logs.put_log_events(**self.where, logEvents=[line])


def main() -> None:
    import boto3
    from botocore.config import Config

    from .models import BedrockModel

    cat = load()
    patient = Config(read_timeout=180)
    model = BedrockModel(boto3.client("bedrock-runtime", config=patient), cat.agent_model)
    iam, ddb, logs, functions = (boto3.client(n) for n in ("iam", "dynamodb", "logs", "lambda"))
    emit = OwnLog(logs, cat)

    def applier(call: dict) -> dict:
        reply = functions.invoke(
            FunctionName=cat.role("applier"), Payload=json.dumps(call).encode()
        )
        if "FunctionError" in reply:
            return {
                "ok": False,
                "rule": "failed",
                "detail": "the change did not finish, so send the same again",
            }
        return json.loads(reply["Payload"].read())

    def answer(request: dict) -> None:
        agent.answer(model, request, iam, ddb, logs, cat, emit, applier)

    server(answer, ("0.0.0.0", 8080)).serve_forever()  # noqa: S104 - inside its own machine
