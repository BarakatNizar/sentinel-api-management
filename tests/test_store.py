from sentinel.security import generate_api_key, hash_api_key
from sentinel.store import Store


def test_key_lifecycle_and_audit_trail(tmp_path) -> None:
    store = Store(str(tmp_path / "sentinel-test.db"))
    raw_key = generate_api_key()

    created = store.create_key("integration-client", hash_api_key(raw_key), ["read"])
    assert created["name"] == "integration-client"
    assert store.get_key_by_hash(hash_api_key(raw_key))["id"] == created["id"]

    assert store.revoke_key(created["id"]) is True
    assert store.get_key_by_hash(hash_api_key(raw_key)) is None
    assert store.revoke_key(created["id"]) is False

    events = store.list_audit_events()
    assert [event["event_type"] for event in events] == [
        "api_key.revoked",
        "api_key.created",
    ]
