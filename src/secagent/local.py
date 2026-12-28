"""The web page on this machine, against the simulated AWS account and a stand-in for GitHub.

Needs the dev dependencies.
"""

from __future__ import annotations

import hashlib
import html
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from .catalog import DEFAULT_PATH, Catalog
from .signin import encode
from .sim import World

SITE = Path(__file__).parents[2] / "site"
FILES = {
    "/app.js": (SITE / "app.js", "text/javascript"),
    "/style.css": (SITE / "style.css", "text/css"),
    "/catalog.json": (DEFAULT_PATH, "application/json"),
}
LOGIN = """<!doctype html><title>Sign in</title><h1>Sign in</h1>
<p>This stands in for Amazon Cognito. Any email and password work here.</p>
<form method="post"><label>Email <input name="email" type="email" required></label>
<label>Password <input name="password" type="password" required></label>
<button>Sign in</button></form>"""
PULL = """<!doctype html><title>Plan on GitHub</title><h1>{title}</h1>
<p>This stands in for the pull request on GitHub, where the checks would run first.</p>
<pre>{body}</pre><h2>New access file</h2><pre>{file}</pre>{end}"""
MERGE = '<form method="post"><button>Merge pull request</button></form>'


def pull_page(world: World, number: int) -> str:
    pull = world.github.pull(number)
    texts = {
        "title": pull["title"],
        "body": pull["body"],
        "file": world.github.file(pull["head"]["sha"]),
    }
    state = "Merged." if pull["merged_at"] else "Closed."
    end = MERGE if pull["state"] == "open" else f"<p>{state}</p>"
    return PULL.format(end=end, **{k: html.escape(v) for k, v in texts.items()})


def server(world: World, port: int = 0) -> HTTPServer:
    web, codes = world.web(), {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                # Terraform fills in the same two values.
                text = (SITE / "index.html").read_text()
                text = text.replace("${sign_in}", f"http://{self.headers['Host']}/cognito")
                return self._send(200, "text/html", text.replace("${client_id}", "page").encode())
            if path == "/cognito/oauth2/authorize":
                return self._send(200, "text/html", LOGIN.encode())
            if path == "/cognito/logout":
                return self._go("/")
            if path.startswith("/github/pull/"):
                return self._send(
                    200, "text/html", pull_page(world, int(path.split("/")[-1])).encode()
                )
            if path not in FILES:
                return self._api("GET", "")
            file, kind = FILES[path]
            self._send(200, kind, file.read_bytes())

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            url = urlsplit(self.path)
            if url.path.startswith("/github/pull/"):
                world.merge(int(url.path.split("/")[-1]))
                return self._go(url.path)
            if url.path == "/cognito/oauth2/authorize":
                asked = dict(parse_qsl(url.query))
                code = secrets.token_urlsafe()
                codes[code] = asked["code_challenge"]
                return self._go("/?" + urlencode({"code": code, "state": asked["state"]}))
            if url.path == "/cognito/oauth2/token":
                sent = dict(parse_qsl(body))
                proof = encode(hashlib.sha256(sent["code_verifier"].encode()).digest())
                good = codes.pop(sent["code"], None) == proof
                answer = {"access_token": world.session()} if good else {"error": "invalid_grant"}
                return self._send(
                    200 if good else 400, "application/json", json.dumps(answer).encode()
                )
            self._api("POST", body)

        def _go(self, where: str) -> None:
            self.send_response(303)
            self.send_header("Location", where)
            self.end_headers()

        def _api(self, method: str, body: str) -> None:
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
        print("Open http://localhost:8000 and sign in with any email and password. Ctrl+C stops.")
        try:
            running.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
