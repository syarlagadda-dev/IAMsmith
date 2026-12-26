import pytest

from secagent import catalog
from secagent.proposal import build
from secagent.sim import Device, World


@pytest.fixture
def cat():
    return catalog.load()


@pytest.fixture
def world(cat):
    with World(cat) as w:
        yield w


class Approver:
    """Sushi's side: holds the passkey, signs proposals."""

    def __init__(self, world):
        self.device = Device()
        self.public = self.device.public
        world.trust(self.device)

    def propose(self, world, grant=(), revoke=()):
        last = world.ledger.last()
        seq, readers = last.seq if last else 0, list(world.cat.readers)
        return build("t", readers, seq, world.access(), grant, revoke, "r")

    def change(self, world, grant=(), revoke=()):
        """Build, sign and apply a change in one go."""
        p = self.propose(world, grant, revoke)
        return p, self.apply(world, p)

    def apply(self, world, p):
        return world.apply(p.to_json(), self.device.approve(p))


@pytest.fixture
def approver(world):
    return Approver(world)
