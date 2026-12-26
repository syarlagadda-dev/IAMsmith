import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secagent import catalog
from secagent.cli import public_hex
from secagent.proposal import build, sign
from secagent.sim import World


@pytest.fixture
def cat():
    return catalog.load()


@pytest.fixture
def world(cat):
    with World(cat) as w:
        yield w


class Approver:
    """Sushi's side: holds the key, signs proposals."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = public_hex(self.key)

    def propose(self, world, grant=(), revoke=()):
        last = world.ledger.last()
        seq, readers = last.seq if last else 0, list(world.cat.readers)
        return build("t", readers, seq, world.access(), grant, revoke, "r")

    def change(self, world, grant=(), revoke=()):
        """Build, sign and apply a change in one go."""
        p = self.propose(world, grant, revoke)
        return p, self.apply(world, p)

    def apply(self, world, p):
        return world.apply(self.public, p.to_json(), sign(p, self.key))


@pytest.fixture
def approver():
    return Approver()
