from concurrent.futures import ThreadPoolExecutor

from app import hashing

from .helpers import make_event, write


def test_write_returns_chained_record(client):
    r1, r2 = write(client, 2)
    assert r1["seq"] == 1 and r2["seq"] == 2
    assert r1["prevHash"] == hashing.GENESIS_HASH
    assert r2["prevHash"] == r1["hash"]
    assert r1["timestamp"].endswith("Z")
    assert r1["payload"] == {"ip": "10.0.0.1"}


def test_stored_hashes_match_recomputation(client):
    r = write(client)[0]
    content = hashing.content_fields(r["seq"], r["eventId"], r["eventType"], r["actorId"],
                                     r["resourceType"], r["resourceId"], r["timestamp"], r["payload"], {})
    assert r["contentHash"] == hashing.content_hash(content)
    assert r["hash"] == hashing.record_hash(r["prevHash"], r["contentHash"])


def test_caller_supplied_timestamp_rejected(client):
    r = client.post("/audit/events", json=make_event(timestamp="2020-01-01T00:00:00Z"))
    assert r.status_code == 422


def test_missing_required_field_rejected(client):
    bad = make_event()
    del bad["actorId"]
    assert client.post("/audit/events", json=bad).status_code == 422


def test_empty_string_field_rejected(client):
    assert client.post("/audit/events", json=make_event(eventType="")).status_code == 422


def test_no_update_or_delete_routes(client):
    e = write(client)[0]
    for method in ("put", "patch", "delete"):
        assert getattr(client, method)(f"/audit/events/{e['eventId']}").status_code in (404, 405)
    assert client.delete("/audit/events").status_code == 405


def test_concurrent_appends_form_one_unbroken_chain(service):
    with ThreadPoolExecutor(max_workers=10) as pool:
        records = list(pool.map(lambda i: service.append("E", "a", "T", "r", {"i": i}), range(30)))
    by_seq = sorted(records, key=lambda r: r["seq"])
    assert [r["seq"] for r in by_seq] == list(range(1, 31))  # no gaps, no duplicates
    for prev, cur in zip(by_seq, by_seq[1:], strict=False):
        assert cur["prevHash"] == prev["hash"]  # no forks
