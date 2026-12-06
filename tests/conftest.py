"""Pytest configuration ensuring every backend test file passes both in full suite and standalone."""
import os
import sys
from pathlib import Path

import pytest

_SRC = str((Path(__file__).resolve().parent.parent / 'src'))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

os.environ.setdefault('VPNAAS_API_KEY', 'test-key')
os.environ.setdefault('VPNAAS_DRY_RUN', '1')
os.environ.setdefault('VPNAAS_DB', ':memory:')


@pytest.fixture(autouse=True)
def _reset_auth_rate_limiter():
    """Keep per-IP auth rate limiter clean between tests."""
    import auth
    auth.reset_rate_limit()
    yield
    auth.reset_rate_limit()
