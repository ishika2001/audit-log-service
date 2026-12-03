from app.db import connect


def test_health_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "database": "up"}


def test_schema_created(settings, client):
    with connect(settings.database_url) as conn:
        cols = {r["column_name"] for r in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name='audit_records'")}
    assert {"seq", "event_id", "prev_hash", "content_hash", "hash", "archived_at"} <= cols


def test_health_returns_503_when_db_down(client, monkeypatch):
    monkeypatch.setattr("app.main.ping", lambda url: False)
    assert client.get("/health").status_code == 503