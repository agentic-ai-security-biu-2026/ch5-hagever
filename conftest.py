import urllib.request

import pytest


@pytest.fixture(autouse=True)
def _fresh_urllib_opener():
    """twin/api.py installs a global urllib opener with the test proxy; drop it so it cannot leak into later tests."""
    yield
    urllib.request.install_opener(None)
