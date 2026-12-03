from .helpers import db_exec, make_event


def _access(client, actor, acct="acct-1", event_type="ACCOUNT_DATA_ACCESSED"):
    client.post("/audit/events", json=make_event(actorId=actor, resourceType="CLIENT_ACCOUNT",
                                                 resourceId=acct, eventType=event_type))


def _report(client, **params):
    return client.get("/audit/reports/account-access", params=params).json()


def test_report_summarises_access_per_actor(client):
    _access(client, "advisor-1")
    _access(client, "advisor-1")
    _access(client, "support-7")
    _access(client, "advisor-1", acct="acct-2")  # another account must not appear
    r = _report(client, resourceId="acct-1")
    assert r["totalEvents"] == 3
    assert [(a["actorId"], a["eventCount"]) for a in r["actors"]] == [("advisor-1", 2), ("support-7", 1)]
    assert r["resource"] == {"resourceType": "CLIENT_ACCOUNT", "resourceId": "acct-1"}
    assert len(r["events"]) == 3 and r["integrity"]["chainIntact"] is True


def test_report_ignores_other_resource_types(client):
    client.post("/audit/events", json=make_event(resourceType="DOCUMENT", resourceId="acct-1"))
    assert _report(client, resourceId="acct-1")["totalEvents"] == 0


def test_report_event_type_filter(client):
    _access(client, "a")
    _access(client, "b", event_type="ACCOUNT_UPDATED")
    r = _report(client, resourceId="acct-1", eventType="ACCOUNT_UPDATED")
    assert r["totalEvents"] == 1 and r["actors"][0]["actorId"] == "b"


def test_report_time_range(client):
    _access(client, "a")
    first = _report(client, resourceId="acct-1")["events"][0]["timestamp"]
    assert _report(client, resourceId="acct-1", **{"from": first})["totalEvents"] == 1
    assert _report(client, resourceId="acct-1", to="2000-01-01T00:00:00Z")["totalEvents"] == 0


def test_report_flags_a_broken_chain(client, settings):
    _access(client, "a")
    db_exec(settings, "UPDATE audit_records SET actor_id='x' WHERE seq=1")
    r = _report(client, resourceId="acct-1")
    assert r["integrity"]["chainIntact"] is False
    assert r["integrity"]["firstViolation"]["seq"] == 1


def test_report_requires_resource_id(client):
    assert client.get("/audit/reports/account-access").status_code == 422
