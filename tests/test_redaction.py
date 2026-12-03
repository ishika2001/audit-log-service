import psycopg

from .helpers import db_exec, make_event, write


def _sensitive(client):
    ev = make_event(resourceType="CLIENT_ACCOUNT", resourceId="acct-9",
                    payload={"accountNumber": "1234-5678", "action": "VIEW"},
                    sensitiveFields=["accountNumber"])
    return client.post("/audit/events", json=ev).json()


def _redact(client, event_id, fields):
    return client.post(f"/audit/events/{event_id}/redact", json={"fields": fields})


def test_sensitive_field_is_stored_with_a_commitment(client):
    rec = _sensitive(client)
    assert rec["payload"]["accountNumber"] == "1234-5678"
    assert list(rec["commitments"]) == ["accountNumber"]
    assert len(rec["commitments"]["accountNumber"]) == 64


def test_redaction_removes_value_and_keeps_chain_valid(client):
    rec = _sensitive(client)
    write(client)  # a later record must still link correctly
    out = _redact(client, rec["eventId"], ["accountNumber"]).json()
    assert out["payload"]["accountNumber"] is None
    assert out["payload"]["action"] == "VIEW"          # non-sensitive data untouched
    assert out["redactedFields"] == ["accountNumber"]
    assert out["hash"] == rec["hash"] and out["contentHash"] == rec["contentHash"]  # hashes unchanged
    assert client.get("/audit/verify").json()["intact"] is True


def test_redacted_value_and_salt_are_gone_from_the_database(client, settings):
    rec = _sensitive(client)
    _redact(client, rec["eventId"], ["accountNumber"])
    with psycopg.connect(settings.database_url) as conn:
        payload, salts = conn.execute("SELECT payload, salts FROM audit_records WHERE seq=1").fetchone()
    assert "1234-5678" not in payload and salts == "{}"


def test_editing_an_unredacted_sensitive_value_is_detected(client, settings):
    _sensitive(client)
    db_exec(settings, """UPDATE audit_records SET payload='{"accountNumber":"9999","action":"VIEW"}'""")
    f = client.get("/audit/verify").json()["firstViolation"]
    assert f["violationType"] == "SENSITIVE_FIELD_MISMATCH" and f["seq"] == 1


def test_redaction_is_idempotent(client):
    rec = _sensitive(client)
    for _ in range(2):
        assert _redact(client, rec["eventId"], ["accountNumber"]).status_code == 200
    assert client.get("/audit/verify").json()["intact"]


def test_cannot_redact_a_field_not_declared_sensitive(client):
    rec = _sensitive(client)
    assert _redact(client, rec["eventId"], ["action"]).status_code == 400


def test_redact_unknown_event_returns_404(client):
    assert _redact(client, "does-not-exist", ["x"]).status_code == 404


def test_declaring_a_missing_field_sensitive_is_rejected(client):
    assert client.post("/audit/events", json=make_event(sensitiveFields=["nope"])).status_code == 400


def test_redacted_record_still_found_by_queries(client):
    rec = _sensitive(client)
    _redact(client, rec["eventId"], ["accountNumber"])
    items = client.get("/audit/events", params={"resourceId": "acct-9"}).json()["items"]
    assert len(items) == 1 and items[0]["payload"]["accountNumber"] is None
