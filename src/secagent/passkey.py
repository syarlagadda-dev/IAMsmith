"""Checks that a person approved something with their passkey (WebAuthn).

The private key never leaves the person's device, which asks for a fingerprint, face or PIN each
time. The project stores only the public half, in a parameter that the person sets by hand from
CloudShell. No role in the project can write that parameter.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

PRESENT_AND_VERIFIED = 0b101  # someone was there, and passed the fingerprint, face or PIN check


class NotApproved(Exception):
    pass


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


@dataclass(frozen=True)
class Passkey:
    origin: str  # the one page it works on, like "https://d111111abcdef8.cloudfront.net"
    key: str  # public key, DER, base64url

    @classmethod
    def parse(cls, text: str) -> Passkey:
        raw = json.loads(text)
        return cls(str(raw["origin"]), str(raw["key"]))

    def check(self, approval: str, statement: bytes) -> None:
        """Raise unless `approval` is this passkey's signature over `statement`."""
        try:
            raw = json.loads(approval)
            data, client, signature = (decode(raw[k]) for k in ("data", "client", "signature"))
            said = json.loads(client)
            site = hashlib.sha256((urlsplit(self.origin).hostname or "").encode()).digest()
            wanted = {
                "type": "webauthn.get",
                "challenge": encode(hashlib.sha256(statement).digest()),
                "origin": self.origin,
            }
            if {k: said.get(k) for k in wanted} != wanted or said.get("crossOrigin"):
                raise NotApproved("signed for something else")
            if data[:32] != site or data[32] & PRESENT_AND_VERIFIED != PRESENT_AND_VERIFIED:
                raise NotApproved("the device did not check who was there")
            self._verify(signature, data + hashlib.sha256(client).digest())
        except (InvalidSignature, UnsupportedAlgorithm) as error:
            raise NotApproved("wrong key") from error
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as error:
            raise NotApproved("malformed approval") from error

    def _verify(self, signature: bytes, message: bytes) -> None:
        key = load_der_public_key(decode(self.key))
        if isinstance(key, ec.EllipticCurvePublicKey):  # most devices
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):  # some Windows PCs
            key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise NotApproved("unsupported kind of key")


def load(ssm, name: str) -> Passkey | None:
    try:
        return Passkey.parse(ssm.get_parameter(Name=name)["Parameter"]["Value"])
    except ssm.exceptions.ParameterNotFound:
        return None
