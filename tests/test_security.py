import pytest
from fastapi import HTTPException

from sentinel.security import generate_api_key, hash_api_key, require_admin, require_scope


def test_generated_keys_are_unique() -> None:
    first = generate_api_key()
    second = generate_api_key()
    assert first.startswith("sn_")
    assert first != second


def test_key_hash_is_deterministic_and_not_plaintext() -> None:
    raw_key = generate_api_key()
    digest = hash_api_key(raw_key)
    assert digest == hash_api_key(raw_key)
    assert digest != raw_key
    assert len(digest) == 64


def test_admin_token_validation() -> None:
    require_admin("correct-secret-value", "correct-secret-value")
    with pytest.raises(HTTPException) as error:
        require_admin("wrong-secret-value", "correct-secret-value")
    assert error.value.status_code == 401


def test_scope_authorization() -> None:
    require_scope(["read"], "read")
    require_scope(["admin"], "write")
    with pytest.raises(HTTPException) as error:
        require_scope(["read"], "write")
    assert error.value.status_code == 403
