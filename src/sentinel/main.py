from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from sentinel.config import get_settings
from sentinel.rate_limit import InMemoryRateLimiter
from sentinel.security import generate_api_key, hash_api_key, require_admin, require_scope
from sentinel.store import Store

settings = get_settings()
store = Store(settings.database_path)
rate_limiter = InMemoryRateLimiter(settings.rate_limit_per_minute)

app = FastAPI(
    title="Sentinel API Management",
    description="API-key lifecycle management, scoped access, and audit logging.",
    version="0.1.0",
)


class CreateKeyRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    scopes: list[str] = Field(min_length=1, max_length=10)


def admin_guard(
    token: Annotated[str | None, Header(alias="X-Admin-Token")] = None,
) -> None:
    if settings.admin_token == "change-me-before-use":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Configure SENTINEL_ADMIN_TOKEN before using admin endpoints.",
        )
    require_admin(token, settings.admin_token)


def authenticate_api_key(
    raw_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> dict:
    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="An API key is required.",
        )

    identity = store.get_key_by_hash(hash_api_key(raw_key))
    if identity is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The API key is invalid or revoked.",
        )

    rate_limiter.check(identity["id"])
    return identity


@app.get("/health", tags=["Operations"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/admin/keys", dependencies=[Depends(admin_guard)], tags=["Key management"])
def create_key(request: CreateKeyRequest) -> dict:
    allowed_scopes = {"read", "write", "admin"}
    if not set(request.scopes).issubset(allowed_scopes):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Scopes must be selected from: read, write, admin.",
        )

    raw_key = generate_api_key()
    metadata = store.create_key(request.name, hash_api_key(raw_key), request.scopes)
    return {
        **metadata,
        "api_key": raw_key,
        "warning": "Copy this key now. It cannot be retrieved again.",
    }


@app.get("/api/v1/admin/keys", dependencies=[Depends(admin_guard)], tags=["Key management"])
def list_keys() -> list[dict]:
    return store.list_keys()


@app.post(
    "/api/v1/admin/keys/{key_id}/revoke",
    dependencies=[Depends(admin_guard)],
    tags=["Key management"],
)
def revoke_key(key_id: str) -> dict[str, str]:
    if not store.revoke_key(key_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active API key not found.",
        )
    return {"status": "revoked", "key_id": key_id}


@app.get("/api/v1/admin/audit", dependencies=[Depends(admin_guard)], tags=["Audit"])
def list_audit_events(limit: int = 100) -> list[dict]:
    if not 1 <= limit <= 500:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Limit must be between 1 and 500.",
        )
    return store.list_audit_events(limit)


@app.get("/api/v1/managed/ping", tags=["Managed API"])
def managed_ping(
    identity: Annotated[dict, Depends(authenticate_api_key)],
) -> dict[str, str]:
    require_scope(identity["scopes"], "read")
    store.audit("api.request", identity["id"], {"route": "/api/v1/managed/ping"})
    return {"message": "Authenticated request accepted.", "client": identity["name"]}
