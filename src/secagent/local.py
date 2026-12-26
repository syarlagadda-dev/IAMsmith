"""The web page on this machine, against the simulated AWS account. Needs the dev dependencies."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .catalog import DEFAULT_PATH, Catalog
from .sim import World

SITE = Path(__file__).parents[2] / "site"
FILES = {
    "/": (SITE / "index.html", "text/html"),
    "/app.js": (SITE / "app.js", "text/javascript"),
    "/style.css": (SITE / "style.css", "text/css"),
    "/catalog.json": (DEFAULT_PATH, "application/json"),
}


def server(world: World, port: int = 0) -> HTTPServer:
    web = world.web()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in FILES:
                return self._api("GET")
            path, kind = FILES[self.path]
            self._send(200, kind, path.read_bytes())

        def do_POST(self):
            self._api("POST")

        def _api(self, method: str) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            session = self.headers.get("x-secagent-session", "")
            status, answer = web.respond(method, self.path, session, body)
            self._send(status, "application/json", json.dumps(answer).encode())

        def _send(self, status: int, kind: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    return HTTPServer(("127.0.0.1", port), Handler)


def serve(cat: Catalog, model) -> int:
    with World(cat, planted=True, model=model) as world:
        running = server(world, 8000)
        threading.Thread(target=running.serve_forever, daemon=True).start()
        print("Open http://localhost:8000 and create a passkey.")
        print("Then paste the command it shows here, instead of in CloudShell. Ctrl+C stops.")
        try:
            while True:
                if found := re.search(r"\{.*\}", input()):
                    world.set_passkey(found[0])
                    print("Passkey set. Go back to the page and sign in.")
        except (KeyboardInterrupt, EOFError):
            running.shutdown()
    return 0
