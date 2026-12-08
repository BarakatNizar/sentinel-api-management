# Sentinel — Secure API Management Platform

Sentinel is a lightweight API management service focused on API-key lifecycle management, scoped access, request auditing, and per-key rate limiting.

The initial version is a deliberately small control-plane/API example. It uses SQLite for local persistence and an in-memory rate limiter for a single application process.

## Initial scope

- Admin-protected API-key creation, listing, and revocation.
- Random API keys shown only once at creation time.
- SHA-256 digests stored instead of raw API keys.
- API-key authentication for protected endpoints.
- Role/scope-based authorization.
- Per-key request rate limiting.
- Audit events for key lifecycle and protected API access.
- Automated tests for key hashing and authorization behavior.

## Technology

- Python 3.11+
- FastAPI and Pydantic
- SQLite via Python standard library
- Pytest and Ruff

## Project layout

```text
.
├── src/sentinel/
│   ├── main.py
│   ├── config.py
│   ├── security.py
│   ├── store.py
│   └── rate_limit.py
├── tests/
├── .env.example
├── pyproject.toml
└── README.md
```

## Getting started

```bash
git clone https://github.com/BarakatNizar/sentinel-api-management.git
cd sentinel-api-management
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
```

Set a long, unique admin token before starting the service:

```env
SENTINEL_ADMIN_TOKEN=replace-with-a-long-random-secret
SENTINEL_DATABASE_PATH=./sentinel.db
SENTINEL_RATE_LIMIT_PER_MINUTE=60
```

Generate a secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start the API:

```bash
uvicorn sentinel.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for interactive API documentation.

## API overview

Admin endpoints require the `X-Admin-Token` header:

- `POST /api/v1/admin/keys` — create an API key.
- `GET /api/v1/admin/keys` — list key metadata.
- `POST /api/v1/admin/keys/{key_id}/revoke` — revoke a key.

Client endpoints require the `X-API-Key` header:

- `GET /api/v1/managed/ping` — example protected endpoint requiring the `read` scope.

A newly created raw API key is returned once. Store it securely; Sentinel persists only its hash.

## Development

```bash
pytest
ruff check .
ruff format --check .
```

## Security notes and limitations

- The admin token is a bootstrap mechanism for local development and must be replaced with a managed identity system before production use.
- API keys are stored as SHA-256 digests; raw keys are not recoverable from the database.
- The initial rate limiter is process-local and resets on restart. It is not suitable for multi-worker or distributed deployments.
- SQLite is used to keep the initial project self-contained. A production deployment should use a managed database and migrations.
- Deploy behind HTTPS, protect secrets, configure trusted proxy handling, and add operational monitoring before exposing the service publicly.

## Roadmap

- Persistent distributed rate limiting.
- API products, plans, quotas, and usage analytics.
- Key expiration and rotation workflows.
- More granular scopes and service identities.
- PostgreSQL persistence and schema migrations.
- OpenTelemetry traces and metrics.

## Author

[BarakatNizar](https://github.com/BarakatNizar)
