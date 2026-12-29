"""Checks who is on the page: a token from this project's Amazon Cognito user pool (OpenID Connect).

A valid token means a person who was invited to the pool and knows their password. The page's server
checks it on every request and never passes it on, so the agent and the model cannot see or use it.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.request
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

FETCH_EVERY = 300  # seconds, so that made-up key names cannot cause a flood of requests


class NotSignedIn(Exception):
    pass


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def fetch_keys(issuer: str) -> dict:
    """The public keys the user pool signs with. Anyone may read them."""
    if not issuer.startswith("https://"):
        raise ValueError("the issuer must be an https address")
    with urllib.request.urlopen(f"{issuer}/.well-known/jwks.json", timeout=5) as reply:  # noqa: S310
        return json.load(reply)


class SignIn:
    def __init__(self, issuer: str, scope: str, fetch: Callable[[str], dict] = fetch_keys):
        self.issuer, self.scope, self.fetch = issuer, scope, fetch
        self.keys: dict[str, rsa.RSAPublicKey] = {}
        self.fetched = float("-inf")

    def check(self, token: str) -> str:
        """The person's id, if this pool issued `token`, for this page, and it has not expired."""
        try:
            head, body, signature = token.split(".")
            header = json.loads(decode(head))
            if header["alg"] != "RS256":  # never let the token pick how it is checked
                raise NotSignedIn("unexpected algorithm")
            signed = f"{head}.{body}".encode()
            key = self._key(str(header["kid"]))
            key.verify(decode(signature), signed, padding.PKCS1v15(), hashes.SHA256())
            claims = json.loads(decode(body))
            if claims["iss"] != self.issuer or claims["token_use"] != "access":  # noqa: S105
                raise NotSignedIn("not an access token from this user pool")
            # Only this page's app client may ask for this scope, so it says who the token is for.
            if self.scope not in claims["scope"].split():
                raise NotSignedIn("not for this page")
            if time.time() >= int(claims["exp"]):
                raise NotSignedIn("expired")
            return str(claims["sub"])
        except InvalidSignature as error:
            raise NotSignedIn("wrong signature") from error
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise NotSignedIn("malformed token") from error

    def _key(self, name: str) -> rsa.RSAPublicKey:
        if name not in self.keys and time.monotonic() - self.fetched > FETCH_EVERY:
            self.fetched = time.monotonic()
            self.keys = {k["kid"]: self._read(k) for k in self.fetch(self.issuer)["keys"]}
        if name not in self.keys:
            raise NotSignedIn("unknown key")
        return self.keys[name]

    @staticmethod
    def _read(key: dict) -> rsa.RSAPublicKey:
        e, n = (int.from_bytes(decode(key[part])) for part in ("e", "n"))
        return rsa.RSAPublicNumbers(e, n).public_key()
