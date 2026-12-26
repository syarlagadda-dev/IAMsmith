import pytest

from secagent import catalog
from secagent.proposal import build
from secagent.sim import World


@pytest.fixture
def cat():
    return catalog.load()


@pytest.fixture
def world(cat):
    with World(cat) as w:
        yield w


class Approver:
    """The person: decides on proposals and presses Build."""

    def propose(self, world, grant=(), revoke=()):
        last = world.ledger.last()
        seq, readers = last.seq if last else 0, list(world.cat.readers)
        return build("t", readers, seq, world.access(), grant, revoke, "r")

    def change(self, world, grant=(), revoke=()):
        """Propose, approve and apply a change in one go."""
        p = self.propose(world, grant, revoke)
        return p, self.apply(world, p)

    def apply(self, world, p):
        world.approve(p.to_json())
        return world.apply(p.to_json())


@pytest.fixture
def approver():
    return Approver()
