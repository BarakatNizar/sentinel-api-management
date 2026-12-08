import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4


class Store:
    def __init__(self, database_path: str) -> None:
        self.database_path = database_path
        if database_path != ":memory:":
            Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def session(self):
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.session() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    scopes_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    subject_id TEXT,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def create_key(self, name: str, key_hash: str, scopes: list[str]) -> dict:
        key_id = str(uuid4())
        created_at = datetime.now(UTC).isoformat()
        with self.session() as connection:
            connection.execute(
                """
                INSERT INTO api_keys (id, name, key_hash, scopes_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key_id, name, key_hash, json.dumps(scopes), created_at),
            )
        self.audit("api_key.created", key_id, {"name": name, "scopes": scopes})
        return {
            "id": key_id,
            "name": name,
            "scopes": scopes,
            "created_at": created_at,
            "revoked_at": None,
        }

    def get_key_by_hash(self, key_hash: str) -> dict | None:
        with self.session() as connection:
            row = connection.execute(
                "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
                (key_hash,),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "scopes": json.loads(row["scopes_json"]),
        }

    def list_keys(self) -> list[dict]:
        with self.session() as connection:
            rows = connection.execute(
                """
                SELECT id, name, scopes_json, created_at, revoked_at
                FROM api_keys ORDER BY created_at DESC
                """
            ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "scopes": json.loads(row["scopes_json"]),
                "created_at": row["created_at"],
                "revoked_at": row["revoked_at"],
            }
            for row in rows
        ]

    def revoke_key(self, key_id: str) -> bool:
        revoked_at = datetime.now(UTC).isoformat()
        with self.session() as connection:
            cursor = connection.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (revoked_at, key_id),
            )
        if cursor.rowcount:
            self.audit("api_key.revoked", key_id, {})
            return True
        return False

    def audit(self, event_type: str, subject_id: str | None, details: dict) -> None:
        with self.session() as connection:
            connection.execute(
                """
                INSERT INTO audit_events (id, event_type, subject_id, details_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()),
                    event_type,
                    subject_id,
                    json.dumps(details),
                    datetime.now(UTC).isoformat(),
                ),
            )

    def list_audit_events(self, limit: int = 100) -> list[dict]:
        with self.session() as connection:
            rows = connection.execute(
                """
                SELECT id, event_type, subject_id, details_json, created_at
                FROM audit_events ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "event_type": row["event_type"],
                "subject_id": row["subject_id"],
                "details": json.loads(row["details_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
