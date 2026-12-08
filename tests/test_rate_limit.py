import pytest
from fastapi import HTTPException

from sentinel.rate_limit import InMemoryRateLimiter


def test_rate_limiter_rejects_requests_over_limit() -> None:
    limiter = InMemoryRateLimiter(limit=2, window_seconds=60)
    limiter.check("client-1")
    limiter.check("client-1")

    with pytest.raises(HTTPException) as error:
        limiter.check("client-1")

    assert error.value.status_code == 429


def test_rate_limits_are_isolated_by_identity() -> None:
    limiter = InMemoryRateLimiter(limit=1, window_seconds=60)
    limiter.check("client-1")
    limiter.check("client-2")
