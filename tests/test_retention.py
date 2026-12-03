from datetime import timedelta

from app.service import utcnow

from .helpers import db_exec, write


def _old(service, days, event_type="OLD"):
    return service.append(event_type, "a", "T", "r", {}, timestamp=utcnow() - timedelta(days=days))


def test_retention_archives_only_records_older_than_window(client, service):
    _old(service, 100)          # older than 30 days -> archived
    _old(service, 40)           # older than 30 days -> archived
    _old(service, 5, "RECENT")  # inside window -> stays active
    assert client.post("/audit/retention/run").json()["archived"] == 2
    active = client.get("/audit/events").json()["items"]
    assert [i["eventType"] for i in active] == ["RECENT"]


def test_archived_records_visible_with_include_archived(client, service):
    _old(service, 100)
    write(client)
    client.post("/audit/retention/run")
    everything = client.get("/audit/events", params={"includeArchived": True}).json()["items"]
    assert len(everything) == 2
    assert [i["archived"] for i in everything] == [True, False]


def test_verify_has_no_false_positive_after_archiving(client, service):
    _old(service, 100)
    _old(service, 60)
    write(client, 2)
    client.post("/audit/retention/run")
    v = client.get("/audit/verify").json()
    assert v["intact"] is True
    assert v["recordsChecked"] == 4 and v["archivedRecordsChecked"] == 2


def test_retention_is_idempotent(client, service):
    _old(service, 100)
    assert client.post("/audit/retention/run").json()["archived"] == 1
    assert client.post("/audit/retention/run").json()["archived"] == 0


def test_retention_reports_configuration(client):
    r = client.post("/audit/retention/run").json()
    assert r["retentionDays"] == 30 and r["archived"] == 0


def test_tampering_with_archived_record_is_still_detected(client, service, settings):
    _old(service, 100)
    write(client)
    client.post("/audit/retention/run")
    db_exec(settings, "UPDATE audit_records SET actor_id='x' WHERE seq=1")
    assert client.get("/audit/verify").json()["firstViolation"]["seq"] == 1
