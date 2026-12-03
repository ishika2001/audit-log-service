from .helpers import write


def _items(client, **params):
    return client.get("/audit/events", params=params).json()["items"]


def test_filter_by_actor(client):
    write(client, actorId="alice")
    write(client, actorId="bob")
    assert len(_items(client, actorId="alice")) == 1
    assert _items(client, actorId="nobody") == []


def test_filter_by_resource_type_and_id(client):
    write(client, resourceType="ACCOUNT", resourceId="a1")
    write(client, resourceType="ACCOUNT", resourceId="a2")
    write(client, resourceType="DOC", resourceId="d1")
    assert len(_items(client, resourceType="ACCOUNT")) == 2
    assert len(_items(client, resourceType="ACCOUNT", resourceId="a2")) == 1


def test_filter_by_event_type(client):
    write(client, eventType="VIEW")
    write(client, eventType="UPDATE")
    assert len(_items(client, eventType="VIEW")) == 1


def test_filters_combine_with_and(client):
    write(client, actorId="alice", resourceType="ACCOUNT", resourceId="a1", eventType="VIEW")
    write(client, actorId="alice", resourceType="DOC", resourceId="d1", eventType="VIEW")
    write(client, actorId="bob", resourceType="DOC", resourceId="d1", eventType="VIEW")
    assert len(_items(client, actorId="alice", eventType="VIEW", resourceType="DOC", resourceId="d1")) == 1


def test_time_range(client):
    a, b, c = write(client, 3)
    assert [i["seq"] for i in _items(client, **{"from": b["timestamp"], "to": b["timestamp"]})] == [2]
    assert len(_items(client, **{"from": a["timestamp"]})) == 3
    assert len(_items(client, to=a["timestamp"])) == 1
    assert client.get("/audit/events", params={"from": c["timestamp"], "to": a["timestamp"]}).status_code == 400


def test_results_are_ordered_by_seq(client):
    write(client, 5)
    seqs = [i["seq"] for i in _items(client)]
    assert seqs == sorted(seqs)


def test_pagination_returns_every_record_exactly_once(client):
    write(client, 7)
    seen, cursor, pages = [], None, 0
    while True:
        params = {"limit": 3, **({"cursor": cursor} if cursor else {})}
        page = client.get("/audit/events", params=params).json()
        seen += [i["seq"] for i in page["items"]]
        cursor, pages = page["nextCursor"], pages + 1
        if cursor is None:
            break
    assert seen == list(range(1, 8)) and pages == 3


def test_pagination_with_filter(client):
    for i in range(6):
        write(client, actorId="alice" if i % 2 == 0 else "bob")
    page = client.get("/audit/events", params={"actorId": "alice", "limit": 2}).json()
    assert len(page["items"]) == 2 and page["nextCursor"] is not None
    rest = client.get("/audit/events", params={"actorId": "alice", "limit": 2, "cursor": page["nextCursor"]}).json()
    assert len(rest["items"]) == 1 and rest["nextCursor"] is None


def test_limit_validation(client):
    assert client.get("/audit/events", params={"limit": 0}).status_code == 422
    assert client.get("/audit/events", params={"limit": 501}).status_code == 422


def test_sql_injection_attempt_is_just_a_value(client):
    write(client)
    assert _items(client, actorId="x' OR '1'='1") == []
