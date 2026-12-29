"""The project's own identity on GitHub, and the one thing it does there: opening pull requests.

It signs in as a GitHub App, installed on the approved repositories only. The App can push branches
and open pull requests. It has no right to edit workflows, and the rule on main asks for a person's
approval, so it can neither merge nor change what happens after a merge.

Only the page's server may read the App's key, and it opens a pull request only when somebody who is
signed in presses Build. The agent cannot open one, because AWS does not let it near the key.
"""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from . import access
from .access import Access
from .catalog import Catalog
from .signin import encode

API = "https://api.github.com"
BRANCHES = "agent/"  # every branch the App makes starts with this
Send = Callable[[str, str, str, dict | None], tuple[int, object]]


class GitHubError(Exception):
    pass


class Moved(Exception):
    """Main no longer says what the plan started from."""


def send(method: str, path: str, token: str, body: dict | None) -> tuple[int, object]:
    request = urllib.request.Request(  # noqa: S310 - a fixed https address
        API + path,
        None if body is None else json.dumps(body).encode(),
        {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "iamsmith",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:  # noqa: S310 - as above
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, None
    except urllib.error.URLError as error:
        raise GitHubError("GitHub could not be reached") from error


class GitHub:
    """One approved repository. `identity` returns the App's client id and private key."""

    def __init__(
        self, cat: Catalog, repository: str, identity: Callable[[], dict[str, str]],
        send: Send = send, keep_seconds: float = 10,
    ):  # fmt: skip
        self.cat, self.identity, self.send = cat, identity, send
        self.repository, self.home = repository, f"/repos/{repository}"
        self._token, self._until = "", 0.0
        self.keep_seconds, self._seen, self._seen_at = keep_seconds, None, 0.0

    # --- signing in --------------------------------------------------------------------------

    def _proof(self) -> str:
        """A short note signed with the App's key, which GitHub swaps for a token."""
        who, now = self.identity(), int(time.time())
        key = serialization.load_pem_private_key(who["private_key"].encode(), None)
        said = {"iss": who["client_id"], "iat": now - 60, "exp": now + 300}
        parts = ({"alg": "RS256", "typ": "JWT"}, said)
        text = ".".join(encode(json.dumps(part).encode()) for part in parts)
        signature = key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{text}.{encode(signature)}"

    def _sign_in(self) -> str:
        """The token lasts an hour, works on this repository only, and can do two things."""
        if time.time() > self._until:
            proof = self._proof()
            found = self._call("GET", f"{self.home}/installation", token=proof)
            wanted = {
                "repositories": [self.repository.split("/")[1]],
                "permissions": {"contents": "write", "pull_requests": "write"},
            }
            path = f"/app/installations/{found['id']}/access_tokens"
            self._token = self._call("POST", path, wanted, proof)["token"]
            self._until = time.time() + 3000
        return self._token

    def _call(self, method: str, path: str, body: dict | None = None, token: str = ""):
        status, answer = self.send(method, path, token or self._sign_in(), body)
        if status >= 300:
            raise GitHubError(f"GitHub answered {status} to {method} {path.split('?')[0]}")
        return answer

    # --- looking -----------------------------------------------------------------------------

    def _access(self, ref: str) -> Access:
        found = self._call("GET", f"{self.home}/contents/{self.cat.access_file}?ref={ref}")
        try:
            return access.read_file(self.cat, base64.b64decode(found["content"]).decode())
        except ValueError as error:
            raise GitHubError(str(error)) from error

    def look(self) -> tuple[Access, list[dict]]:
        """Who can read what according to main, and the App's pull requests, newest first."""
        if not self._seen or time.monotonic() - self._seen_at > self.keep_seconds:
            self._seen = self._access("main"), self._pulls()
            self._seen_at = time.monotonic()
        return self._seen

    def _pulls(self) -> list[dict]:
        found = self._call("GET", f"{self.home}/pulls?state=all&base=main&per_page=50")
        return [
            {
                "number": p["number"],
                "plan": int(number[1]) if (number := re.match(r"Plan (\d+):", p["title"])) else 0,
                "state": "merged" if p["merged_at"] else p["state"],
                "opened_ms": _ms(p["created_at"]),
                "url": p["html_url"],
                "branch": p["head"]["ref"],
            }
            for p in found
            if p["user"]["type"] == "Bot" and p["head"]["ref"].startswith(BRANCHES)
        ]

    # --- proposing ---------------------------------------------------------------------------

    def propose(self, before: Access, after: Access, title: str, body: str) -> dict:
        """Open a pull request that takes the access file from `before` to `after`.

        It is always one commit on top of main that changes one file. An older one of the App's
        that is still open makes way for it, so there is never a choice of two to merge.
        """
        parent = self._call("GET", f"{self.home}/git/ref/heads/main")["object"]["sha"]
        if self._access(parent) != before:
            raise Moved
        base = self._call("GET", f"{self.home}/git/commits/{parent}")["tree"]["sha"]
        file = {"path": self.cat.access_file, "mode": "100644", "type": "blob",
                "content": access.write_file(self.cat, after)}  # fmt: skip
        tree = self._call("POST", f"{self.home}/git/trees", {"base_tree": base, "tree": [file]})
        note = {"message": title, "tree": tree["sha"], "parents": [parent]}
        commit = self._call("POST", f"{self.home}/git/commits", note)["sha"]
        branch = f"{BRANCHES}access-{commit[:12]}"
        ref = {"ref": f"refs/heads/{branch}", "sha": commit}
        self._call("POST", f"{self.home}/git/refs", ref)
        wanted = {"title": title, "body": body, "head": branch, "base": "main"}
        new = self._call("POST", f"{self.home}/pulls", wanted)
        for old in self._pulls():
            if old["state"] == "open" and old["number"] != new["number"]:
                self._call("PATCH", f"{self.home}/pulls/{old['number']}", {"state": "closed"})
                self._call("DELETE", f"{self.home}/git/refs/heads/{old['branch']}")
        self._seen = None
        return {"number": new["number"], "url": new["html_url"]}


def _ms(when: str) -> int:
    return int(datetime.fromisoformat(when).timestamp() * 1000)
