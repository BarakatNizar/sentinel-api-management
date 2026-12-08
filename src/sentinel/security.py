import hashlib
import secrets

from fastapi import HTTPException, status


def generate_api_key() -> str:
    return f"sn_{secrets.token_urlsafe(32)}"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def require_admin(provided_token: str | None, expected_token: str) -> None:
    if not provided_token or not secrets.compare_digest(provided_token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator credentials.",
        )


def require_scope(granted_scopes: list[str], required_scope: str) -> None:
    if required_scope not in granted_scopes and "admin" not in granted_scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The API key does not have the required scope.",
        )
