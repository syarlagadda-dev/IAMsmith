import pytest

from secagent import catalog
from secagent.sim import World


@pytest.fixture
def cat():
    return catalog.load()


@pytest.fixture
def world(cat):
    with World(cat) as w:
        yield w
